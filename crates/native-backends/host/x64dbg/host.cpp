#include <Windows.h>
#include <Psapi.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <exception>
#include <filesystem>
#include <functional>
#include <io.h>
#include <iterator>
#include <crtdbg.h>
#include <limits>
#include <memory>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>
#include <nlohmann/json.hpp>
#include "bridge/bridgemain.h"
#include "dbg/_dbgfunctions.h"

using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
static constexpr size_t MaxFrame = 8 * 1024 * 1024;
static constexpr size_t MaxMemory = 1024 * 1024;
static constexpr size_t MaxItems = 4096;
static HANDLE protocolOutput;
static std::mutex outputMutex;
static std::mutex queueMutex;
static std::condition_variable queueChanged;
static std::deque<Json> requests;
static std::deque<std::function<void()>> callbacks;
static std::deque<Json> events;
static uint64_t lostEvents = 0;
static std::atomic<bool> inputClosed{false};
static std::atomic<bool> stopping{false};
static std::atomic<bool> watchdogDone{false};
static std::atomic<bool> cleaningUp{false};
static std::atomic<bool> contextReady{false};
static std::atomic<bool> targetStarting{false};
static std::atomic<bool> launchInitialized{false};
static std::atomic<bool> loopStopped{false};
static std::atomic<bool> cancelled{false};
static std::atomic<uint64_t> pauseGeneration{0};
static std::atomic<uint64_t> activeDeadline{0};
static DWORD hostThread;
static int exitStatus = 0;
static Json lastLaunch;
using DumpWriter = BOOL(__cdecl*)(HANDLE, DWORD, HANDLE, bool);
static DumpWriter dumpWriter;

struct Failure : std::runtime_error {
    std::string code;
    Failure(std::string value, std::string message) : std::runtime_error(message), code(std::move(value)) {}
};

static void require(bool condition, const std::string& message) {
    if(!condition) throw Failure("target", message);
}

static uint64_t ticks() {
    return GetTickCount64();
}

static std::wstring wide(const std::string& text) {
    if(text.find('\0') != std::string::npos) throw Failure("invalid_parameter", "Embedded NUL is forbidden");
    if(text.empty()) return {};
    int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), int(text.size()), nullptr, 0);
    if(!size) throw Failure("invalid_parameter", "Invalid UTF-8");
    std::wstring result(size, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), int(text.size()), result.data(), size);
    return result;
}

static std::string narrow(const wchar_t* text) {
    if(!text || !*text) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), size, nullptr, nullptr);
    result.pop_back();
    return result;
}

static std::string text(const Json& value, const char* key, size_t limit = 4096) {
    if(!value.contains(key) || !value.at(key).is_string()) throw Failure("invalid_parameter", std::string("Missing string: ") + key);
    auto result = value.at(key).get<std::string>();
    if(result.size() > limit || result.find('\0') != std::string::npos) throw Failure("invalid_parameter", std::string("Invalid string: ") + key);
    return result;
}

static uint64_t number(const Json& value, const char* key, uint64_t fallback, uint64_t limit) {
    if(!value.contains(key) || value.at(key).is_null()) return fallback;
    const auto& item = value.at(key);
    if(!item.is_number_unsigned() && !(item.is_number_integer() && item.get<int64_t>() >= 0)) throw Failure("invalid_parameter", std::string("Invalid unsigned number: ") + key);
    auto result = item.get<uint64_t>();
    if(result > limit) throw Failure("invalid_parameter", std::string("Number exceeds limit: ") + key);
    return result;
}

static duint address(const std::string& value) {
    auto offset = value.rfind("0x", 0) == 0 || value.rfind("0X", 0) == 0 ? 2u : 0u;
    if(offset == value.size() || value.size() - offset > sizeof(duint) * 2) throw Failure("invalid_parameter", "Invalid hexadecimal address");
    duint result = 0;
    for(size_t index = offset; index < value.size(); ++index) {
        auto c = value[index];
        unsigned digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 16;
        if(digit == 16) throw Failure("invalid_parameter", "Invalid hexadecimal address");
        result = (result << 4) | digit;
    }
    return result;
}

static duint address(const Json& arguments) {
    return address(text(arguments, "address", sizeof(duint) * 2 + 2));
}

static std::string hex(duint value) {
    char buffer[32];
    sprintf_s(buffer, "0x%llx", static_cast<unsigned long long>(value));
    return buffer;
}

static void range(duint start, size_t size) {
    if(size > MaxMemory || (size && size - 1 > std::numeric_limits<duint>::max() - start)) throw Failure("invalid_parameter", "Memory range exceeds 1 MiB or overflows");
}

static void send(Json record) {
    auto value = record.dump(-1, ' ', false, Json::error_handler_t::replace);
    if(value.size() + 1 > MaxFrame) throw Failure("target", "Response exceeds 8 MiB");
    value.push_back('\n');
    std::lock_guard<std::mutex> lock(outputMutex);
    size_t offset = 0;
    while(offset < value.size()) {
        DWORD written = 0;
        if(!WriteFile(protocolOutput, value.data() + offset, DWORD(value.size() - offset), &written, nullptr) || !written) {
            inputClosed = true;
            return;
        }
        offset += written;
    }
}

static void event(Json record) {
    std::lock_guard<std::mutex> lock(queueMutex);
    if(events.size() == 128) { events.pop_front(); ++lostEvents; }
    events.push_back(std::move(record));
    queueChanged.notify_one();
}

static void pump() {
    for(size_t count = 0; count < 256; ++count) {
        std::function<void()> callback;
        Json next;
        {
            std::lock_guard<std::mutex> lock(queueMutex);
            if(!callbacks.empty()) { callback = std::move(callbacks.front()); callbacks.pop_front(); }
            else if(!events.empty()) { next = std::move(events.front()); events.pop_front(); }
            else if(lostEvents) { next = {{"event", "events_lost"}, {"count", lostEvents}}; lostEvents = 0; }
            else break;
        }
        if(callback) callback(); else send(std::move(next));
    }
}

static bool readableStop();

static Json status() {
    bool debugging = DbgIsDebugging();
    bool ready = readableStop();
    Json result = {{"attached", debugging}, {"running", debugging && DbgIsRunning()}, {"state", !debugging ? "detached" : DbgIsRunning() ? "running" : ready ? "stopped" : targetStarting ? "initializing" : "stopping"}, {"stop_confirmed", ready}};
    if(debugging && ready) { result["pid"] = DbgGetProcessId(); result["tid"] = GetThreadId(DbgGetThreadHandle()); }
    return result;
}

static bool readableStop() {
    if(!DbgIsDebugging() || DbgIsRunning() || !contextReady) return false;
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    return DbgGetThreadHandle() && GetThreadContext(DbgGetThreadHandle(), &context) != FALSE;
}

static void attached(bool stopped = true) {
    if(!DbgIsDebugging()) throw Failure("target", "No target is attached");
    if(stopped && !readableStop()) throw Failure("target", "Operation requires a stopped target with readable context");
}

static void command(const std::string& value) {
    require(DbgCmdExecDirect(value.c_str()), "x64dbg rejected the owned operation");
}

static void motion(const std::string& value) {
    bool previous = contextReady.exchange(false);
    try { command(value); }
    catch(...) { contextReady = previous; throw; }
}

struct StartingTarget {
    StartingTarget() { targetStarting = true; contextReady = false; }
    ~StartingTarget() { targetStarting = false; queueChanged.notify_all(); }
};

static std::string quote(const std::string& value) {
    if(value.size() > 1023 || value.find('\0') != std::string::npos || value.find('\r') != std::string::npos || value.find('\n') != std::string::npos) throw Failure("invalid_parameter", "Debugger argument exceeds 1023 bytes or contains control delimiters");
    std::vector<char> buffer(value.size() * 2 + 4);
    require(DbgFunctions()->CommandEscape(value.c_str(), buffer.data(), buffer.size()), "Cannot encode debugger argument");
    return std::string("\"") + buffer.data() + "\"";
}

static Clock::time_point deadline(const Json& arguments) {
    return Clock::now() + std::chrono::milliseconds(number(arguments, "timeout_ms", 5000, 60000));
}

static bool recoverStop(bool pumpCallbacks, uint64_t generation, Clock::time_point end) {
    if((!DbgIsDebugging() && !targetStarting) || readableStop()) return true;
    bool requested = false;
    auto fallbackAt = Clock::now() + std::chrono::seconds(2);
    bool retried = false;
    for(;;) {
        if(pumpCallbacks) pump();
        if((!DbgIsDebugging() && !targetStarting) || (pauseGeneration >= generation && readableStop())) return true;
        if(Clock::now() >= end) return false;
        if(!requested && DbgIsDebugging() && DbgIsRunning()) { if(!DbgCmdExec("pause")) return false; requested = true; }
        if(requested && !retried && Clock::now() >= fallbackAt) { DbgCmdExec("pause"); retried = true; }
        std::unique_lock<std::mutex> lock(queueMutex);
        queueChanged.wait_for(lock, std::chrono::milliseconds(5));
    }
}

static void until(const std::function<bool()>& predicate, Clock::time_point end) {
    while(!predicate()) {
        pump();
        if(inputClosed && !cleaningUp) throw Failure("cancelled", "Protocol input closed; target cleanup required");
        if(cancelled.exchange(false) && !cleaningUp) {
            if(!recoverStop(true, pauseGeneration.load(), Clock::now() + std::chrono::milliseconds(2500))) {
                inputClosed = true;
                throw Failure("target", "Cancellation could not confirm a target stop; worker shutdown required");
            }
            throw Failure("cancelled", "Operation cancelled; target stop or exit confirmed");
        }
        if(Clock::now() >= end) {
            if(cleaningUp) throw Failure("timeout", "Target detach timed out");
            if(!recoverStop(true, pauseGeneration.load(), Clock::now() + std::chrono::milliseconds(2500))) {
                inputClosed = true;
                throw Failure("target", "Operation timed out and target-stop recovery failed; worker shutdown required");
            }
            throw Failure("timeout", "Operation timed out; target stop or exit confirmed");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    pump();
}

static void waitStopped(uint64_t generation, Clock::time_point end, bool allowExit = true) {
    until([=] { return (pauseGeneration > generation && readableStop()) || (allowExit ? !DbgIsDebugging() : loopStopped.load()); }, end);
}

static void detach(Clock::time_point end) {
    if(!DbgIsDebugging()) return;
    if(DbgIsRunning()) {
        auto generation = pauseGeneration.load();
        command("pause");
        waitStopped(generation, end);
    }
    if(DbgIsDebugging()) {
        command("detach");
        until([] { return !DbgIsDebugging(); }, end);
    }
}

static std::string windowsArgument(const std::string& value) {
    std::string result = "\"";
    size_t slashes = 0;
    for(char ch : value) {
        if(ch == '\\') { ++slashes; continue; }
        if(ch == '\"') result.append(slashes * 2 + 1, '\\');
        else result.append(slashes, '\\');
        slashes = 0;
        result += ch;
    }
    result.append(slashes * 2, '\\');
    result += '\"';
    return result;
}

struct Environment {
    std::map<std::wstring, std::pair<bool, std::wstring>> previous;
    void set(const Json& variables) {
        if(!variables.is_object() || variables.size() > 128) throw Failure("invalid_parameter", "env must contain at most 128 variables");
        for(auto iterator = variables.begin(); iterator != variables.end(); ++iterator) {
            if(iterator.key().empty() || iterator.key().find('=') != std::string::npos || !iterator.value().is_string()) throw Failure("invalid_parameter", "Invalid environment entry");
            auto key = wide(iterator.key());
            auto value = wide(iterator.value().get<std::string>());
            for(const auto& entry : previous) if(_wcsicmp(entry.first.c_str(), key.c_str()) == 0) throw Failure("invalid_parameter", "Duplicate environment variable name");
            if(key.size() + value.size() > 16384) throw Failure("invalid_parameter", "Environment entry is too large");
            SetLastError(ERROR_SUCCESS);
            DWORD size = GetEnvironmentVariableW(key.c_str(), nullptr, 0);
            bool exists = size || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
            std::wstring old(size, L'\0');
            if(size) { GetEnvironmentVariableW(key.c_str(), old.data(), size); old.resize(size - 1); }
            previous.emplace(key, std::make_pair(exists, std::move(old)));
            require(SetEnvironmentVariableW(key.c_str(), value.c_str()) != FALSE, "Cannot set target environment");
        }
    }
    ~Environment() { for(auto& entry : previous) SetEnvironmentVariableW(entry.first.c_str(), entry.second.first ? entry.second.second.c_str() : nullptr); }
};

static Json launch(const Json& arguments) {
    if(DbgIsDebugging()) throw Failure("target", "Detach or terminate the current target before launching");
    auto program = text(arguments, "program", 1023);
    auto executable = std::filesystem::path(wide(program));
    auto extension = executable.extension().wstring();
    if(!executable.is_absolute() || _wcsicmp(extension.c_str(), L".exe") != 0) throw Failure("invalid_parameter", "launch requires an absolute .exe path");
    std::string commandLine;
    if(arguments.contains("args")) {
        if(!arguments.at("args").is_array() || arguments.at("args").size() > 256) throw Failure("invalid_parameter", "args must contain at most 256 strings");
        for(auto& value : arguments.at("args")) {
            if(!value.is_string()) throw Failure("invalid_parameter", "args must contain strings");
            if(!commandLine.empty()) commandLine += ' ';
            commandLine += windowsArgument(value.get<std::string>());
        }
    }
    auto cwd = arguments.contains("cwd") && !arguments.at("cwd").is_null() ? text(arguments, "cwd", 1023) : narrow(executable.parent_path().c_str());
    auto encoded = "init " + quote(program) + "," + quote(commandLine) + "," + quote(cwd);
    Environment environment;
    environment.set(arguments.value("env", Json::object()));
    launchInitialized = false;
    loopStopped = false;
    StartingTarget transition;
    auto generation = pauseGeneration.load();
    command(encoded);
    require(DbgIsDebugging() || launchInitialized.load(), "Target launch failed; inspect retained debugger diagnostics");
    try {
        waitStopped(generation, deadline(arguments), false);
        require(DbgIsDebugging() && readableStop(), "Target launch did not establish a debug session");
    } catch(...) {
        if(!loopStopped.load()) {
            DbgCmdExecDirect("StopDebug");
            auto cleanupEnd = Clock::now() + std::chrono::milliseconds(500);
            while((DbgIsDebugging() || (launchInitialized.load() && !loopStopped.load())) && Clock::now() < cleanupEnd) {
                pump();
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        }
        throw;
    }
    lastLaunch = arguments;
    return status();
}

static std::vector<uint8_t> readMemory(duint start, size_t size) {
    range(start, size);
    std::vector<uint8_t> result(size);
    if(size) require(DbgMemRead(start, result.data(), duint(size)), "Target memory read failed");
    return result;
}

static std::vector<uint8_t> bytes(const Json& arguments, const char* key) {
    if(!arguments.contains(key) || !arguments.at(key).is_array() || arguments.at(key).size() > MaxMemory) throw Failure("invalid_parameter", "Expected byte array of at most 1 MiB");
    std::vector<uint8_t> result;
    result.reserve(arguments.at(key).size());
    for(const auto& value : arguments.at(key)) {
        if((!value.is_number_unsigned() && !value.is_number_integer()) || value.get<int64_t>() < 0 || value.get<uint64_t>() > 255) throw Failure("invalid_parameter", "Byte is outside 0..255");
        result.push_back(value.get<uint8_t>());
    }
    return result;
}

struct Breakpoint {
    duint location;
    BPXTYPE type;
    uint64_t passCount;
    std::string condition;
};
static std::map<std::string, Breakpoint> ownedBreakpoints;

static std::string breakpointId(BPXTYPE type, duint location) {
    return std::string(type == bp_normal ? "code:" : "hardware:") + hex(location);
}

static void breakpointCondition(const Breakpoint& breakpoint) {
    BP_REF reference{};
    require(DbgFunctions()->BpRefVa(&reference, breakpoint.type, breakpoint.location), "Breakpoint no longer exists");
    auto condition = breakpoint.condition;
    if(breakpoint.passCount > 1) {
        condition = "$breakpointcounter >= ." + std::to_string(breakpoint.passCount) + (condition.empty() ? "" : " && (" + condition + ")");
    }
    if(condition.size() >= MAX_CONDITIONAL_EXPR_SIZE) throw Failure("invalid_parameter", "Combined breakpoint condition exceeds 255 bytes");
    require(DbgFunctions()->BpSetFieldText(&reference, bpf_breakcondition, condition.c_str()), "Cannot set breakpoint condition");
}

static Json listBreakpoints() {
    BPMAP list{};
    DbgGetBpList(bp_none, &list);
    std::unique_ptr<void, decltype(&BridgeFree)> memory(list.bp, BridgeFree);
    Json result = Json::array();
    for(int index = 0; index < list.count && result.size() < MaxItems; ++index) {
        auto& breakpoint = list.bp[index];
        auto id = breakpointId(breakpoint.type, breakpoint.addr);
        result.push_back({{"id", id}, {"address", hex(breakpoint.addr)}, {"kind", breakpoint.type == bp_normal ? "code" : "hardware"}, {"enabled", breakpoint.enabled}, {"one_shot", breakpoint.singleshoot}, {"hit_count", breakpoint.hitCount}, {"condition", breakpoint.breakCondition}, {"owned", ownedBreakpoints.count(id) != 0}});
    }
    return {{"breakpoints", result}, {"truncated", list.count > int(result.size())}};
}

static Json dispatch(const std::string& operation, const Json& arguments) {
    auto end = deadline(arguments);
    if(operation == "status") return status();
    if(operation == "launch") return launch(arguments);
    if(operation == "attach") {
        require(!DbgIsDebugging(), "Detach the existing target before attaching");
        auto pid = number(arguments, "pid", 0, MAXDWORD);
        if(!pid) throw Failure("invalid_parameter", "pid must be nonzero");
        launchInitialized = false;
        loopStopped = false;
        auto generation = pauseGeneration.load();
        StartingTarget transition;
        command("attach " + hex(duint(pid)));
        require(DbgIsDebugging() || launchInitialized.load(), "Target attach failed; inspect retained debugger diagnostics");
        waitStopped(generation, end, false);
        require(DbgIsDebugging() && readableStop() && DbgGetProcessId() == pid, "Attach did not establish the requested process");
        lastLaunch = nullptr;
        return status();
    }
    if(operation == "detach") { detach(end); ownedBreakpoints.clear(); return status(); }
    if(operation == "shutdown") { detach(end); stopping = true; return {{"detached", true}, {"shutdown", true}}; }
    if(operation == "wait") {
        attached(false);
        if(DbgIsRunning()) waitStopped(pauseGeneration.load(), end);
        return status();
    }
    if(operation == "terminate") {
        attached(false);
        command("StopDebug");
        until([] { return !DbgIsDebugging(); }, end);
        ownedBreakpoints.clear();
        return status();
    }
    if(operation == "restart") {
        if(lastLaunch.is_null()) throw Failure("not_supported", "Only a target launched by this host can be restarted");
        auto saved = lastLaunch;
        saved["timeout_ms"] = number(arguments, "timeout_ms", 5000, 60000);
        if(DbgIsDebugging()) command("StopDebug");
        until([] { return !DbgIsDebugging(); }, end);
        ownedBreakpoints.clear();
        return launch(saved);
    }
    if(operation == "resume") { attached(); motion("run"); return {{"accepted", true}}; }
    if(operation == "step") {
        attached();
        auto mode = text(arguments, "mode", 16);
        auto step = mode == "into" || mode == "branch" ? "StepInto" : mode == "over" ? "StepOver" : mode == "out" ? "StepOut" : nullptr;
        if(!step) throw Failure("invalid_parameter", "Unknown step mode");
        do {
            auto generation = pauseGeneration.load();
            motion(step);
            waitStopped(generation, end);
            if(!DbgIsDebugging() || mode != "branch") break;
            DISASM_INSTR instruction{};
            DbgDisasmAt(DbgValFromString("cip"), &instruction);
            if(instruction.type == instr_branch) break;
            if(Clock::now() >= end) throw Failure("timeout", "Branch step timed out");
        } while(true);
        return status();
    }
    if(operation == "run_until") {
        attached();
        auto location = address(arguments);
        if(DbgGetBpxTypeAt(location) & bp_normal) throw Failure("target", "run_until would replace an existing code breakpoint");
        auto generation = pauseGeneration.load();
        command("bp " + hex(location) + ",ss");
        try { motion("run"); waitStopped(generation, end); }
        catch(const std::exception& error) {
            auto original = std::current_exception();
            if(DbgIsDebugging() && DbgIsRunning()) {
                DbgCmdExec("pause");
                auto cleanupEnd = Clock::now() + std::chrono::seconds(1);
                while(DbgIsDebugging() && DbgIsRunning() && Clock::now() < cleanupEnd) { pump(); std::this_thread::sleep_for(std::chrono::milliseconds(5)); }
            }
            if(DbgIsDebugging() && DbgIsRunning()) {
                inputClosed = true;
                throw Failure("target", std::string(error.what()) + "; temporary breakpoint cleanup could not pause the target; session shutdown required");
            }
            if(DbgIsDebugging() && (DbgGetBpxTypeAt(location) & bp_normal)) command("bc " + hex(location));
            std::rethrow_exception(original);
        }
        if(DbgIsDebugging() && (DbgGetBpxTypeAt(location) & bp_normal)) command("bc " + hex(location));
        auto result = status();
        result["reached"] = DbgIsDebugging() && DbgValFromString("cip") == location;
        return result;
    }
    if(operation == "resolve_type") {
        auto name = text(arguments, "type_name", 255);
        Json nodes = Json::array();
        TYPEVISITDATA visit{};
        visit.typeName = name.c_str();
        visit.maxPtrDepth = 0;
        visit.maxExpandDepth = 4;
        visit.maxExpandArray = 16;
        visit.userdata = &nodes;
        visit.callback = [](void* parent, const TYPEDESCRIPTOR* type, void* userdata) -> void* {
            auto& output = *static_cast<Json*>(userdata);
            if(output.size() >= MaxItems) return nullptr;
            auto id = output.size() + 1;
            output.push_back({{"id", id}, {"parent", reinterpret_cast<uintptr_t>(parent)}, {"name", type->name ? type->name : ""}, {"type_name", type->typeName ? type->typeName : ""}, {"offset", hex(type->offset)}, {"size_bits", type->sizeBits}, {"bit_offset", type->bitOffset}});
            return reinterpret_cast<void*>(id);
        };
        require(DbgTypeVisit(&visit), "Type is absent from the x64dbg type database");
        return {{"nodes", nodes}, {"truncated", nodes.size() == MaxItems}};
    }
    attached();
    if(operation == "read_memory") {
        auto location = address(arguments);
        auto size = number(arguments, "size", 0, MaxMemory);
        return {{"address", hex(location)}, {"data", readMemory(location, size)}, {"size", size}};
    }
    if(operation == "write_memory") {
        auto location = address(arguments);
        auto data = bytes(arguments, "data");
        range(location, data.size());
        if(!data.empty()) require(DbgMemWrite(location, data.data(), duint(data.size())), "Target memory write failed");
        return {{"written", data.size()}};
    }
    if(operation == "get_registers") {
        Json result = Json::object();
#ifdef _WIN64
        const char* registers[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "eflags", "dr0", "dr1", "dr2", "dr3", "dr6", "dr7"};
#else
        const char* registers[] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags", "dr0", "dr1", "dr2", "dr3", "dr6", "dr7"};
#endif
        for(auto name : registers) { bool success = false; auto value = DbgEval(name, &success); require(success, "Cannot read register"); result[name] = hex(value); }
        return {{"registers", result}};
    }
    if(operation == "register_write") {
        auto name = text(arguments, "name", 16);
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char ch) { return char(std::tolower(ch)); });
        const std::string allowed = "|rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip|cip|csp|eflags|dr0|dr1|dr2|dr3|dr6|dr7|";
        if(name.empty() || allowed.find("|" + name + "|") == std::string::npos) throw Failure("invalid_parameter", "Unsupported general or debug register");
        auto value = address(text(arguments, "value", 18));
        require(DbgValSetScalar(name.c_str(), value), "Register write failed");
        return {{"name", name}, {"value", hex(value)}};
    }
    if(operation == "evaluate" || operation == "lookup_symbol") {
        auto expression = text(arguments, operation == "evaluate" ? "expression" : "symbol", 1023);
        bool success = false;
        auto value = DbgEval(expression.c_str(), &success);
        require(success, "Expression or symbol cannot be resolved");
        return {{"value", hex(value)}};
    }
    if(operation == "symbol_at") {
        auto location = address(arguments);
        SYMBOLINFOCPP symbol;
        require(DbgGetSymbolInfoAt(location, &symbol), "No symbol at address");
        const char* name = (symbol.undecoratedSymbol && symbol.undecoratedSymbol[0])
            ? symbol.undecoratedSymbol
            : (symbol.decoratedSymbol && symbol.decoratedSymbol[0]) ? symbol.decoratedSymbol : "";
        return {{"address", hex(symbol.addr)}, {"name", name}};
    }
    if(operation == "stack_trace") {
        auto maximum = number(arguments, "max_frames", 64, 512);
        DBGCALLSTACK stack{};
        DbgFunctions()->GetCallStackEx(&stack, false);
        std::unique_ptr<void, decltype(&BridgeFree)> memory(stack.entries, BridgeFree);
        Json frames = Json::array();
        for(int index = 0; index < stack.total && frames.size() < maximum; ++index) {
            auto& frame = stack.entries[index];
            frames.push_back({{"index", index}, {"stack_pointer", hex(frame.addr)}, {"instruction_pointer", hex(frame.from)}, {"return_address", hex(frame.to)}, {"description", frame.comment}});
        }
        return {{"frames", frames}, {"truncated", stack.total > int(frames.size())}};
    }
    if(operation == "list_threads") {
        THREADLIST list{};
        DbgGetThreadList(&list);
        std::unique_ptr<void, decltype(&BridgeFree)> memory(list.list, BridgeFree);
        Json threads = Json::array();
        for(int index = 0; index < list.count && threads.size() < MaxItems; ++index) {
            auto& thread = list.list[index];
            threads.push_back({{"tid", thread.BasicInfo.ThreadId}, {"name", thread.BasicInfo.threadName}, {"instruction_pointer", hex(thread.ThreadCip)}, {"selected", index == list.CurrentThread}, {"suspend_count", thread.SuspendCount}});
        }
        return {{"threads", threads}, {"truncated", list.count > int(threads.size())}};
    }
    if(operation == "thread_select") {
        auto tid = number(arguments, "tid", 0, MAXDWORD);
        if(!tid) throw Failure("invalid_parameter", "tid must be nonzero");
        command("switchthread " + hex(duint(tid)) + ",silent");
        require(GetThreadId(DbgGetThreadHandle()) == tid, "Selected thread did not change");
        return status();
    }
    if(operation == "list_modules") {
        std::vector<HMODULE> handles(MaxItems);
        DWORD needed = 0;
        require(EnumProcessModulesEx(DbgGetProcessHandle(), handles.data(), DWORD(handles.size() * sizeof(HMODULE)), &needed, LIST_MODULES_ALL) != FALSE, "Module enumeration failed");
        Json modules = Json::array();
        for(size_t index = 0; index < std::min(handles.size(), size_t(needed / sizeof(HMODULE))); ++index) {
            MODULEINFO info{};
            wchar_t path[32768]{};
            require(GetModuleInformation(DbgGetProcessHandle(), handles[index], &info, sizeof(info)) != FALSE, "Module information failed");
            require(GetModuleFileNameExW(DbgGetProcessHandle(), handles[index], path, DWORD(std::size(path))) != 0, "Module path failed");
            modules.push_back({{"base", hex(duint(info.lpBaseOfDll))}, {"size", info.SizeOfImage}, {"entry", hex(duint(info.EntryPoint))}, {"path", narrow(path)}});
        }
        return {{"modules", modules}, {"truncated", needed > handles.size() * sizeof(HMODULE)}};
    }
    if(operation == "disassemble") {
        auto location = address(arguments);
        auto count = number(arguments, "count", 16, 512);
        Json instructions = Json::array();
        for(uint64_t index = 0; index < count; ++index) {
            require(DbgMemIsValidReadPtr(location), "Instruction address is not readable");
            DISASM_INSTR instruction{};
            DbgDisasmAt(location, &instruction);
            require(instruction.instr_size > 0 && instruction.instr_size <= 15, "Instruction decode failed");
            instructions.push_back({{"address", hex(location)}, {"size", instruction.instr_size}, {"instruction", instruction.instruction}, {"data", readMemory(location, instruction.instr_size)}});
            range(location, instruction.instr_size + 1);
            location += instruction.instr_size;
        }
        return {{"instructions", instructions}};
    }
    if(operation == "breakpoint_create") {
        duint location;
        if(arguments.contains("address") && !arguments.at("address").is_null()) location = address(arguments);
        else { auto expression = text(arguments, "expression", 1023); bool success = false; location = DbgEval(expression.c_str(), &success); require(success, "Breakpoint expression cannot be resolved"); }
        auto kind = arguments.value("kind", std::string("code"));
        auto type = kind == "code" ? bp_normal : bp_hardware;
        auto size = number(arguments, "data_size", 1, sizeof(duint));
        if(kind != "code" && kind != "write" && kind != "read_write" && kind != "execute") throw Failure("invalid_parameter", "Unsupported breakpoint kind");
        if(type == bp_hardware && arguments.value("one_shot", false)) throw Failure("not_supported", "Hardware one-shot breakpoints are not supported by the upstream engine");
        if(kind == "execute" && size != 1) throw Failure("invalid_parameter", "Execute breakpoint size must be one");
        if(!size || (size & (size - 1)) || location % size) throw Failure("invalid_parameter", "Hardware breakpoint size or alignment is invalid");
        if(DbgGetBpxTypeAt(location) & type) throw Failure("target", "A breakpoint of this kind already exists");
        auto pass = number(arguments, "pass_count", 1, MAXDWORD);
        if(!pass) throw Failure("invalid_parameter", "pass_count must be positive");
        auto condition = arguments.contains("condition") && !arguments.at("condition").is_null() ? text(arguments, "condition", 200) : "";
        if(type == bp_normal) command("bp " + hex(location) + (arguments.value("one_shot", false) ? ",ss" : ""));
        else command("bphws " + hex(location) + "," + (kind == "write" ? "w" : kind == "read_write" ? "rw" : "x") + "," + hex(duint(size)));
        auto id = breakpointId(type, location);
        Breakpoint breakpoint{location, type, pass, condition};
        try {
            breakpointCondition(breakpoint);
            ownedBreakpoints.emplace(id, breakpoint);
        } catch(...) { DbgCmdExecDirect(((type == bp_normal ? "bc " : "bphwc ") + hex(location)).c_str()); throw; }
        return {{"id", id}, {"address", hex(location)}, {"kind", kind}};
    }
    if(operation == "list_breakpoints") return listBreakpoints();
    if(operation == "breakpoint_update" || operation == "remove_breakpoint") {
        auto id = text(arguments, "id", 64);
        auto found = ownedBreakpoints.find(id);
        if(found == ownedBreakpoints.end()) throw Failure("invalid_parameter", "Unknown owned breakpoint id");
        auto value = found->second;
        BP_REF reference{};
        require(DbgFunctions()->BpRefVa(&reference, value.type, value.location), "Breakpoint no longer exists");
        if(operation == "remove_breakpoint") { command((value.type == bp_normal ? "bc " : "bphwc ") + hex(value.location)); ownedBreakpoints.erase(found); return {{"removed", true}}; }
        if(arguments.contains("pass_count") && !arguments.at("pass_count").is_null()) { value.passCount = number(arguments, "pass_count", 1, MAXDWORD); if(!value.passCount) throw Failure("invalid_parameter", "pass_count must be positive"); }
        if(arguments.contains("condition") && !arguments.at("condition").is_null()) value.condition = text(arguments, "condition", 200);
        breakpointCondition(value);
        if(arguments.contains("enabled") && !arguments.at("enabled").is_null()) command(std::string(value.type == bp_normal ? (arguments.at("enabled").get<bool>() ? "bpe " : "bpd ") : (arguments.at("enabled").get<bool>() ? "bphwe " : "bphwd ")) + hex(value.location));
        found->second = value;
        return {{"id", id}, {"updated", true}};
    }
    if(operation == "memory_query") {
        auto location = address(arguments);
        MEMORY_BASIC_INFORMATION info{};
        require(VirtualQueryEx(DbgGetProcessHandle(), reinterpret_cast<void*>(location), &info, sizeof(info)) != 0, "Memory query failed");
        return {{"base", hex(duint(info.BaseAddress))}, {"allocation_base", hex(duint(info.AllocationBase))}, {"size", info.RegionSize}, {"state", info.State}, {"protect", info.Protect}, {"allocation_protect", info.AllocationProtect}, {"type", info.Type}};
    }
    if(operation == "memory_search") {
        auto location = address(arguments);
        auto size = number(arguments, "size", 0, MaxMemory);
        auto pattern = bytes(arguments, "pattern");
        if(pattern.empty()) throw Failure("invalid_parameter", "Search pattern cannot be empty");
        auto maximum = number(arguments, "max_results", 256, MaxItems);
        auto data = readMemory(location, size);
        Json matches = Json::array();
        auto cursor = data.begin();
        bool truncated = false;
        while(cursor != data.end()) {
            cursor = std::search(cursor, data.end(), pattern.begin(), pattern.end());
            if(cursor == data.end()) break;
            if(matches.size() == maximum) { truncated = true; break; }
            matches.push_back(hex(location + duint(cursor - data.begin())));
            ++cursor;
        }
        return {{"addresses", matches}, {"truncated", truncated}};
    }
    if(operation == "memory_export" || operation == "dump_write") {
        auto path = wide(text(arguments, "path", 32767));
        if(!std::filesystem::path(path).is_absolute()) throw Failure("invalid_parameter", "Output path must be absolute");
        HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        require(file != INVALID_HANDLE_VALUE, "Cannot create output file; existing files are preserved");
        bool success = false;
        size_t written = 0;
        try {
            if(operation == "memory_export") {
                auto data = readMemory(address(arguments), number(arguments, "size", 0, MaxMemory));
                DWORD count = 0;
                success = data.empty() || (WriteFile(file, data.data(), DWORD(data.size()), &count, nullptr) && count == data.size());
                written = count;
            } else {
                success = dumpWriter(DbgGetProcessHandle(), DbgGetProcessId(), file, arguments.value("full", false)) != FALSE;
            }
        } catch(...) { CloseHandle(file); DeleteFileW(path.c_str()); throw; }
        CloseHandle(file);
        if(!success) { DeleteFileW(path.c_str()); throw Failure("target", "Output write failed; partial output removed"); }
        return {{"path", narrow(path.c_str())}, {"written", written}, {"completed", true}};
    }
    throw Failure("not_supported", "Unsupported x64dbg operation");
}

static void accept(Json request) {
    auto id = request.at("id").get<uint64_t>();
    auto operation = text(request, "op", 64);
    if(operation == "break" || operation == "cancel") {
        if(operation == "cancel") cancelled = true;
        bool debugging = DbgIsDebugging();
        if(operation == "break" && !debugging) { send({{"id", id}, {"error", {{"code", "target"}, {"message", "No target is attached"}}}}); return; }
        bool confirmed = recoverStop(false, pauseGeneration.load(), Clock::now() + std::chrono::milliseconds(2500));
        if(confirmed) { auto result = status(); result["stop_confirmed"] = true; result["cancelled"] = operation == "cancel"; send({{"id", id}, {"result", result}}); }
        else { inputClosed = true; send({{"id", id}, {"error", {{"code", "target"}, {"message", "Cannot confirm target stop; worker shutdown required"}}}}); }
        return;
    }
    std::lock_guard<std::mutex> lock(queueMutex);
    if(requests.size() == 32) send({{"id", id}, {"error", {{"code", "target"}, {"message", "Host request queue is full"}}}});
    else requests.push_back(std::move(request));
    queueChanged.notify_one();
}

static void readInput() {
    char buffer[4096];
    std::string partial;
    while(!stopping) {
        DWORD count = 0;
        if(!ReadFile(GetStdHandle(STD_INPUT_HANDLE), buffer, sizeof(buffer), &count, nullptr) || !count) break;
        for(DWORD index = 0; index < count; ++index) {
            if(buffer[index] == '\n') {
                try { accept(Json::parse(partial)); }
                catch(const std::exception& error) { event({{"event", "protocol_error"}, {"message", std::string(error.what()).substr(0, 1024)}}); inputClosed = true; break; }
                partial.clear();
            } else {
                partial.push_back(buffer[index]);
                if(partial.size() >= MaxFrame) { inputClosed = true; break; }
            }
        }
        if(inputClosed) break;
    }
    inputClosed = true;
    queueChanged.notify_one();
}

extern "C" __declspec(dllexport) HMODULE LoadLibraryCheckedW(const wchar_t* name, bool allowFailure) {
    auto path = std::filesystem::path(name);
    if(!path.is_absolute()) {
        wchar_t executable[32768]{};
        GetModuleFileNameW(nullptr, executable, DWORD(std::size(executable)));
        path = std::filesystem::path(executable).parent_path() / path;
    }
    auto module = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if(!module && !allowFailure) fprintf(stderr, "Required x64dbg runtime library failed to load: %lu\n", GetLastError());
    return module;
}

extern "C" __declspec(dllexport) HMODULE LoadLibraryCheckedA(const char* name, bool allowFailure) {
    return LoadLibraryCheckedW(wide(name).c_str(), allowFailure);
}

extern "C" __declspec(dllexport) const char* _gui_translate_text(const char* source) { return source; }

extern "C" __declspec(dllexport) void* _gui_sendmessage(GUIMSG type, void* first, void* second) {
    if(type == GUI_EXECUTE_ON_GUI_THREAD) {
        if(GetCurrentThreadId() == hostThread) reinterpret_cast<GUICALLBACKEX>(first)(second);
        else {
            std::lock_guard<std::mutex> lock(queueMutex);
            if(callbacks.size() >= MaxItems) ExitProcess(74);
            callbacks.push_back([=] { reinterpret_cast<GUICALLBACKEX>(first)(second); });
            queueChanged.notify_one();
        }
    } else if(type == GUI_SET_DEBUG_STATE) {
        auto state = DBGSTATE(reinterpret_cast<uintptr_t>(first));
        contextReady = state == paused;
        if(state == initialized) { launchInitialized = true; queueChanged.notify_all(); }
        if(state == stopped) { loopStopped = true; queueChanged.notify_all(); }
        if(state == paused) ++pauseGeneration;
        event({{"event", "state"}, {"state", state == paused ? "stopped" : state == running ? "running" : state == stopped ? "detached" : "initialized"}, {"stop_confirmed", state == paused && readableStop()}});
    } else if(type == GUI_ADD_MSG_TO_LOG || type == GUI_ADD_MSG_TO_LOG_HTML || type == GUI_SYMBOL_LOG_ADD) {
        if(first) event({{"event", type == GUI_SYMBOL_LOG_ADD ? "symbol_output" : "debugger_output"}, {"text", std::string(static_cast<const char*>(first), strnlen_s(static_cast<const char*>(first), 4096))}});
    } else if(type == GUI_GET_MAIN_THREAD_ID) return reinterpret_cast<void*>(uintptr_t(hostThread));
    else if(type == GUI_IS_LOG_ENABLED) return reinterpret_cast<void*>(1);
    else if(type == GUI_SCRIPT_MSGYN) return nullptr;
    else if(type == GUI_CLOSE_APPLICATION) inputClosed = true;
    else if(type == GUI_SYMBOL_UPDATE_MODULE_LIST) BridgeFree(second);
    return nullptr;
}

extern "C" __declspec(dllexport) int _gui_guiinit(int, char**) {
    auto error = DbgInitBlocking();
    if(error) { fprintf(stderr, "x64dbg initialization failed: %.1024s\n", error); return exitStatus = 2; }
    send({{"hello", "umbra-x64dbg-headless"}, {"protocol", 1}, {"headless", BridgeIsHeadless()}, {"runtime_contract", 1}, {"revision", "d85dcf730d2008371777bd85c4005125f5b9545b"}, {"pointer_bits", sizeof(duint) * 8}});
    std::thread input(readInput);
    std::thread watchdog([] {
        while(!watchdogDone) {
            auto end = activeDeadline.load();
            if(end && ticks() > end) { fputs("x64dbg host hard deadline expired\n", stderr); ExitProcess(75); }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    });
    while(!stopping && !inputClosed) {
        pump();
        Json request;
        {
            std::unique_lock<std::mutex> lock(queueMutex);
            if(requests.empty()) { queueChanged.wait_for(lock, std::chrono::milliseconds(10)); continue; }
            request = std::move(requests.front());
            requests.pop_front();
        }
        auto id = request.at("id");
        try {
            const auto& arguments = request.at("arguments");
            if(!arguments.is_object()) throw Failure("invalid_parameter", "arguments must be an object");
            activeDeadline = ticks() + number(arguments, "timeout_ms", 5000, 60000) + 3500;
            cancelled = false;
            auto result = dispatch(text(request, "op", 64), arguments);
            send({{"id", id}, {"result", std::move(result)}});
        } catch(const Failure& error) { send({{"id", id}, {"error", {{"code", error.code}, {"message", error.what()}}}, {"status", status()}}); }
        catch(const std::exception& error) { send({{"id", id}, {"error", {{"code", "invalid_parameter"}, {"message", std::string(error.what()).substr(0, 1024)}}}, {"status", status()}}); }
        activeDeadline = 0;
    }
    cleaningUp = true;
    activeDeadline = ticks() + 3000;
    try { detach(Clock::now() + std::chrono::seconds(2)); }
    catch(const std::exception& error) { fprintf(stderr, "Target detach failed: %.1024s\n", error.what()); exitStatus = 3; }
    if(DbgIsDebugging()) ExitProcess(76);
    DbgExit();
    watchdogDone = true;
    stopping = true;
    CancelSynchronousIo(input.native_handle());
    if(input.joinable()) input.join();
    if(watchdog.joinable()) watchdog.join();
    return exitStatus;
}

static bool runtimeContract(HMODULE module) {
    if(!module) return false;
    auto contract = reinterpret_cast<unsigned int(*)()>(GetProcAddress(module, "UmbraHeadlessContract"));
#ifndef _WIN64
    if(!contract) contract = reinterpret_cast<unsigned int(*)()>(GetProcAddress(module, "_UmbraHeadlessContract"));
#endif
    return contract && contract() == 1;
}

int wmain(int argc, wchar_t**) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    _set_error_mode(_OUT_TO_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, _CRTDBG_FILE_STDERR);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if(argc != 1) { fputs("The owned host accepts protocol requests only; command-line debugger arguments are forbidden\n", stderr); return 1; }
    hostThread = GetCurrentThreadId();
    require(DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_OUTPUT_HANDLE), GetCurrentProcess(), &protocolOutput, 0, FALSE, DUPLICATE_SAME_ACCESS) != FALSE, "Cannot reserve protocol output");
    _dup2(_fileno(stderr), _fileno(stdout));
    SetStdHandle(STD_OUTPUT_HANDLE, GetStdHandle(STD_ERROR_HANDLE));
    SetHandleInformation(GetStdHandle(STD_INPUT_HANDLE), HANDLE_FLAG_INHERIT, 0);
#ifdef _WIN64
    auto bridge = GetModuleHandleW(L"x64bridge.dll");
    const wchar_t* debuggerName = L"x64dbg.dll";
#else
    auto bridge = GetModuleHandleW(L"x32bridge.dll");
    const wchar_t* debuggerName = L"x32dbg.dll";
#endif
    if(!runtimeContract(bridge)) { fputs("Runtime lacks the required Umbra headless contract; prepare and rebuild the pinned source\n", stderr); return 1; }
    wchar_t temporary[MAX_PATH]{};
    wchar_t unique[MAX_PATH]{};
    if(!GetTempPathW(MAX_PATH, temporary) || !GetTempFileNameW(temporary, L"ubx", 0, unique)) return 1;
    DeleteFileW(unique);
    if(!CreateDirectoryW(unique, nullptr)) return 1;
    BRIDGE_CONFIG config{};
    config.hGuiModule = GetModuleHandleW(nullptr);
    config.szUserDirectory = unique;
    auto error = BridgeInit(&config);
    if(error) { fprintf(stderr, "BridgeInit failed: %.1024s\n", narrow(error).c_str()); return 1; }
    if(!BridgeIsHeadless() || !runtimeContract(GetModuleHandleW(debuggerName))) { fputs("Debugger runtime lacks the required headless contract\n", stderr); return 1; }
    dumpWriter = reinterpret_cast<DumpWriter>(GetProcAddress(GetModuleHandleW(debuggerName), "UmbraWriteDump"));
#ifndef _WIN64
    if(!dumpWriter) dumpWriter = reinterpret_cast<DumpWriter>(GetProcAddress(GetModuleHandleW(debuggerName), "_UmbraWriteDump"));
#endif
    if(!dumpWriter) { fputs("Debugger runtime lacks the synchronized native dump writer\n", stderr); return 1; }
    BridgeSettingSetUint("Misc", "CheckForAntiCheatDrivers", 0);
    BridgeSettingSetUint("Engine", "NoConsoleWindow", 1);
    error = BridgeStart();
    if(error) { fprintf(stderr, "BridgeStart failed: %.1024s\n", narrow(error).c_str()); exitStatus = 1; }
    CloseHandle(protocolOutput);
    std::error_code cleanupError;
    std::filesystem::remove_all(std::filesystem::path(unique), cleanupError);
    return exitStatus;
}
