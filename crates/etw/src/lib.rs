use common::{DebugError, Result};
use models::{EtwEvent, EtwResult};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::Etw;

use ferrisetw::{parser::Parser, provider::Provider, trace::UserTrace};

fn is_valid_guid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &c) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

fn format_guid(g: &windows::core::GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

fn enumerate_registered_providers() -> Result<Vec<(String, String)>> {
    let mut size: u32 = 0;
    let first = unsafe { Etw::TdhEnumerateProviders(None, &mut size) };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != ERROR_SUCCESS.0 {
        return Err(DebugError::Target {
            message: format!("TdhEnumerateProviders failed with status {first}"),
        });
    }
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut words = Vec::<u64>::new();
    for _ in 0..3 {
        let len_words = (size as usize).div_ceil(8);
        words.resize(len_words.max(1), 0);
        let status = unsafe {
            Etw::TdhEnumerateProviders(
                Some(words.as_mut_ptr() as *mut Etw::PROVIDER_ENUMERATION_INFO),
                &mut size,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        if status != ERROR_SUCCESS.0 {
            return Err(DebugError::Target {
                message: format!("TdhEnumerateProviders failed with status {status}"),
            });
        }

        let buf_ptr = words.as_ptr() as *const u8;
        let buf_len = words.len() * std::mem::size_of::<u64>();
        if buf_len < std::mem::size_of::<Etw::PROVIDER_ENUMERATION_INFO>() {
            return Ok(Vec::new());
        }
        let info = unsafe { &*(buf_ptr as *const Etw::PROVIDER_ENUMERATION_INFO) };
        let count = info.NumberOfProviders as usize;
        let array_offset =
            std::mem::offset_of!(Etw::PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray);
        let entry_size = std::mem::size_of::<Etw::TRACE_PROVIDER_INFO>();
        let max_entries = buf_len.saturating_sub(array_offset) / entry_size;
        let entries = unsafe {
            std::slice::from_raw_parts(info.TraceProviderInfoArray.as_ptr(), count.min(max_entries))
        };
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let off = entry.ProviderNameOffset as usize;
            if off == 0 || off >= buf_len {
                continue;
            }
            let remaining = (buf_len - off) / 2;
            let wide_ptr = unsafe { buf_ptr.add(off) as *const u16 };
            let slice = unsafe { std::slice::from_raw_parts(wide_ptr, remaining) };
            let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let provider_name = String::from_utf16_lossy(&slice[..nul_pos]);
            if !provider_name.trim().is_empty() {
                out.push((provider_name, format_guid(&entry.ProviderGuid)));
            }
        }
        return Ok(out);
    }

    Err(DebugError::Target {
        message: "TdhEnumerateProviders did not stabilize after 3 buffer growth attempts"
            .to_string(),
    })
}

fn resolve_registered_provider_guid(name: &str) -> Option<String> {
    let needle = name.trim();
    if needle.is_empty() {
        return None;
    }
    let providers = enumerate_registered_providers().ok()?;
    for (provider_name, guid) in providers {
        if provider_name.eq_ignore_ascii_case(needle) {
            return Some(guid);
        }
    }
    None
}

pub fn list_providers(
    filter: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<serde_json::Value> {
    if limit == 0 || limit > 500 {
        return Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and 500, got {limit}"),
        });
    }
    let normalized_filter = match filter {
        Some(raw) => {
            if raw.contains('\0') {
                return Err(DebugError::InvalidParameter {
                    message: "filter contains NUL byte".to_string(),
                });
            }
            let trimmed = raw.trim();
            if trimmed.len() > 512 {
                return Err(DebugError::InvalidParameter {
                    message: "filter exceeds 512 byte limit".to_string(),
                });
            }
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        }
        None => None,
    };

    let mut seen = std::collections::BTreeSet::new();
    let mut all = Vec::new();
    for (name, guid) in enumerate_registered_providers()? {
        let key = (name.to_ascii_lowercase(), guid.clone());
        if seen.insert(key) {
            all.push((name, guid));
        }
    }
    for (name, guid) in [
        (
            "Microsoft-Windows-Kernel-Process",
            "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716",
        ),
        (
            "Microsoft-Windows-Kernel-File",
            "edd08927-9cc4-4e65-b970-c2560fb5c289",
        ),
        (
            "Microsoft-Windows-Kernel-Registry",
            "70eb4f03-c1de-4f73-a051-33d13d5413bd",
        ),
        (
            "Microsoft-Windows-Kernel-Network",
            "7dd42a49-5329-4832-8dfd-43d979153a88",
        ),
        (
            "Microsoft-Windows-DNS-Client",
            "1c95126e-7eea-49a9-a3fe-a378b03ddb4d",
        ),
    ] {
        let key = (name.to_ascii_lowercase(), guid.to_string());
        if seen.insert(key) {
            all.push((name.to_string(), guid.to_string()));
        }
    }

    all.sort_by(|a, b| {
        a.0.to_ascii_lowercase()
            .cmp(&b.0.to_ascii_lowercase())
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });

    let filtered: Vec<(String, String)> = all
        .into_iter()
        .filter(|(name, guid)| {
            if let Some(ref needle) = normalized_filter {
                name.to_ascii_lowercase().contains(needle)
                    || guid.to_ascii_lowercase().contains(needle)
            } else {
                true
            }
        })
        .collect();

    let total = filtered.len();
    let page: Vec<serde_json::Value> = filtered
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(name, guid)| serde_json::json!({ "name": name, "guid": guid }))
        .collect();
    let has_more = offset.saturating_add(page.len()) < total;

    Ok(serde_json::json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "providers": page,
    }))
}

fn resolve_provider_guid(name: &str) -> Option<String> {
    let map: HashMap<&str, &str> = [
        (
            "Microsoft-Windows-Kernel-Process",
            "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716",
        ),
        (
            "Microsoft-Windows-Kernel-File",
            "edd08927-9cc4-4e65-b970-c2560fb5c289",
        ),
        (
            "Microsoft-Windows-Kernel-Registry",
            "70eb4f03-c1de-4f73-a051-33d13d5413bd",
        ),
        (
            "Microsoft-Windows-Kernel-Network",
            "7dd42a49-5329-4832-8dfd-43d979153a88",
        ),
        (
            "Microsoft-Windows-DNS-Client",
            "1c95126e-7eea-49a9-a3fe-a378b03ddb4d",
        ),
    ]
    .iter()
    .cloned()
    .collect();

    if let Some(guid) = map.get(name) {
        return Some(guid.to_string());
    }

    let lower = name.to_lowercase();
    for (k, v) in &map {
        if k.to_lowercase() == lower {
            return Some(v.to_string());
        }
    }

    let guid_like = name.trim().trim_start_matches('{').trim_end_matches('}');
    if is_valid_guid(guid_like) {
        return Some(guid_like.to_string());
    }

    resolve_registered_provider_guid(name)
}

struct EtwState {
    trace: Option<UserTrace>,
    trace_name: Option<String>,
    events: Arc<Mutex<VecDeque<EtwEvent>>>,
    dropped_events: Arc<AtomicU64>,
    last_upstream_lost: u64,
    pending_upstream_lost: u64,
    owner_session_id: Option<String>,
    last_owner_session_id: Option<String>,
}

impl Default for EtwState {
    fn default() -> Self {
        Self {
            trace: None,
            trace_name: None,
            events: Arc::new(Mutex::new(VecDeque::new())),
            dropped_events: Arc::new(AtomicU64::new(0)),
            last_upstream_lost: 0,
            pending_upstream_lost: 0,
            owner_session_id: None,
            last_owner_session_id: None,
        }
    }
}

lazy_static::lazy_static! {
    static ref ETW_STATE: Mutex<EtwState> = Mutex::new(EtwState::default());
}

static TRACE_SEQUENCE: AtomicU64 = AtomicU64::new(1);
const MAX_ETW_EVENTS: usize = 100_000;
pub const DEFAULT_ETW_DRAIN_LIMIT: usize = 500;
pub const MAX_ETW_DRAIN_LIMIT: usize = 5_000;
const MAX_ETW_DRAIN_BYTES: usize = 1_048_576;

fn record_event_with_limit(
    events: &Mutex<VecDeque<EtwEvent>>,
    dropped: &AtomicU64,
    event: EtwEvent,
    limit: usize,
) {
    if let Ok(mut buf) = events.lock() {
        if buf.len() < limit {
            buf.push_back(event);
        } else {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        dropped.fetch_add(1, Ordering::Relaxed);
    }
}

fn drain_events_batch(
    buf: &mut VecDeque<EtwEvent>,
    max_events: usize,
    max_bytes: usize,
) -> (Vec<EtwEvent>, usize) {
    let mut used_bytes = 128usize;
    let mut take_count = 0usize;
    for event in buf.iter().take(max_events) {
        let ev_bytes = serde_json::to_string(event)
            .map(|s| s.len() + 1)
            .unwrap_or(256);
        if take_count > 0 && used_bytes.saturating_add(ev_bytes) > max_bytes {
            break;
        }
        used_bytes = used_bytes.saturating_add(ev_bytes);
        take_count += 1;
    }
    let drained: Vec<EtwEvent> = buf.drain(..take_count).collect();
    let remaining = buf.len();
    (drained, remaining)
}

#[repr(C)]
struct QueryTraceProperties {
    props: Etw::EVENT_TRACE_PROPERTIES,
    logger_name: [u16; 256],
    log_file: [u16; 256],
}

fn query_upstream_lost(trace_name: &str) -> Option<u64> {
    let mut wide: Vec<u16> = trace_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    if wide.len() > 256 {
        return None;
    }
    let mut query = QueryTraceProperties {
        props: Etw::EVENT_TRACE_PROPERTIES::default(),
        logger_name: [0u16; 256],
        log_file: [0u16; 256],
    };
    query.props.Wnode.BufferSize = std::mem::size_of::<QueryTraceProperties>() as u32;
    query.props.Wnode.Flags = Etw::WNODE_FLAG_TRACED_GUID;
    query.props.LoggerNameOffset = std::mem::offset_of!(QueryTraceProperties, logger_name) as u32;
    query.props.LogFileNameOffset = std::mem::offset_of!(QueryTraceProperties, log_file) as u32;
    query.logger_name[..wide.len()].copy_from_slice(&wide);
    let status = unsafe {
        Etw::ControlTraceW(
            Etw::CONTROLTRACE_HANDLE::default(),
            PCWSTR(wide.as_mut_ptr()),
            &mut query.props,
            Etw::EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if status.is_ok() {
        Some(
            u64::from(query.props.EventsLost)
                .saturating_add(u64::from(query.props.RealTimeBuffersLost)),
        )
    } else {
        None
    }
}

fn collect_upstream_loss_delta(state: &mut EtwState) -> u64 {
    let Some(ref name) = state.trace_name else {
        return 0;
    };
    let Some(total) = query_upstream_lost(name) else {
        return 0;
    };
    let delta = total.saturating_sub(state.last_upstream_lost);
    state.last_upstream_lost = total.max(state.last_upstream_lost);
    delta
}

pub fn start_trace(session_id: &str, provider_name: &str) -> Result<String> {
    let guid_str =
        resolve_provider_guid(provider_name).ok_or_else(|| DebugError::InvalidParameter {
            message: format!(
                "Unknown ETW provider '{}'. Known providers: Microsoft-Windows-Kernel-Process, \
                 Microsoft-Windows-Kernel-File, Microsoft-Windows-Kernel-Registry, \
                 Microsoft-Windows-Kernel-Network, Microsoft-Windows-DNS-Client. \
                 Or pass any registered Windows ETW provider name or GUID directly.",
                provider_name
            ),
        })?;

    let mut state = ETW_STATE.lock().map_err(|_| DebugError::Com {
        message: "ETW state lock poisoned".to_string(),
    })?;

    if state.trace.is_some() {
        return Err(DebugError::InvalidParameter {
            message: "ETW trace already running. Only one system-wide trace is supported at a time. Stop it before starting another.".to_string(),
        });
    }

    if let Ok(mut buf) = state.events.lock() {
        buf.clear();
    }
    state.dropped_events.store(0, Ordering::Release);
    state.last_upstream_lost = 0;
    state.pending_upstream_lost = 0;
    state.trace_name = None;
    state.last_owner_session_id = None;

    let events = state.events.clone();
    let dropped = state.dropped_events.clone();
    let provider_name_owned = provider_name.to_string();

    let provider = Provider::by_guid(&guid_str[..])
        .add_callback(move |record, schema_locator| {
            const FILETIME_TO_UNIX_100NS: i64 = 116_444_736_000_000_000;
            let unix_ms = (record.raw_timestamp() - FILETIME_TO_UNIX_100NS) / 10_000;
            let timestamp = unix_ms.to_string();

            let mut payload = serde_json::Map::new();

            if let Ok(schema) = schema_locator.event_schema(record) {
                let parser = Parser::create(record, &schema);
                for field in &[
                    "ProcessID",
                    "ProcessId",
                    "ThreadID",
                    "ThreadId",
                    "ParentProcessID",
                    "ParentProcessId",
                    "ExitStatus",
                    "ImageName",
                    "ImageFileName",
                    "CommandLine",
                    "FileName",
                    "FileKey",
                    "Path",
                    "KeyName",
                    "KeyHandle",
                    "ValueName",
                    "RelativeName",
                    "QueryName",
                    "QueryType",
                    "QueryResults",
                    "Address",
                    "daddr",
                    "saddr",
                    "dport",
                    "sport",
                    "connid",
                    "Status",
                    "Result",
                    "ReturnCode",
                    "Handle",
                    "Object",
                    "Irp",
                    "IoSize",
                ] {
                    if let Ok(val) = parser.try_parse::<u32>(field) {
                        payload.insert(field.to_string(), serde_json::Value::from(val));
                    } else if let Ok(val) = parser.try_parse::<u64>(field) {
                        payload.insert(field.to_string(), serde_json::Value::from(val));
                    } else if let Ok(val) = parser.try_parse::<String>(field) {
                        payload.insert(field.to_string(), serde_json::Value::from(val));
                    }
                }
            }

            let event = EtwEvent {
                provider_id: provider_name_owned.clone(),
                event_id: record.event_id(),
                timestamp,
                process_id: record.process_id(),
                thread_id: record.thread_id(),
                payload: serde_json::Value::Object(payload),
            };

            record_event_with_limit(&events, &dropped, event, MAX_ETW_EVENTS);
        })
        .build();

    let seq = TRACE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let trace_name = format!("umbra-etw-{}-{}", std::process::id(), seq);

    let trace = UserTrace::new()
        .named(trace_name.clone())
        .enable(provider)
        .start_and_process()
        .map_err(|e| {
            let detail = format!("{e:?}");
            if detail.contains("Access is denied") || detail.contains("-2147024891") {
                DebugError::NotSupported {
                    message: "ETW session start denied by Windows. Real-time ETW traces require Administrator privileges or membership in the Performance Log Users group.".into(),
                }
            } else {
                DebugError::Com {
                    message: format!("ETW start_and_process failed: {detail}"),
                }
            }
        })?;

    state.trace = Some(trace);
    state.trace_name = Some(trace_name);
    state.owner_session_id = Some(session_id.to_string());
    state.last_owner_session_id = Some(session_id.to_string());

    Ok(format!("ETW trace started for provider: {}", provider_name))
}

pub fn stop_trace(session_id: &str) -> Result<String> {
    let mut state = ETW_STATE.lock().map_err(|_| DebugError::Com {
        message: "ETW state lock poisoned".to_string(),
    })?;

    if let Some(ref owner) = state.owner_session_id {
        if owner != session_id {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "ETW trace was started by session '{}' and cannot be stopped by session '{}'",
                    owner, session_id
                ),
            });
        }
    }

    let delta = collect_upstream_loss_delta(&mut state);
    state.pending_upstream_lost = state.pending_upstream_lost.saturating_add(delta);

    if let Some(trace) = state.trace.take() {
        trace.stop().map_err(|e| DebugError::Com {
            message: format!("ETW stop failed: {:?}", e),
        })?;
    }

    state.trace_name = None;
    state.owner_session_id = None;
    Ok("ETW trace stopped".to_string())
}

pub fn force_stop_trace() -> Result<String> {
    let mut state = ETW_STATE.lock().map_err(|_| DebugError::Com {
        message: "ETW state lock poisoned".to_string(),
    })?;

    let delta = collect_upstream_loss_delta(&mut state);
    state.pending_upstream_lost = state.pending_upstream_lost.saturating_add(delta);

    if let Some(trace) = state.trace.take() {
        trace.stop().map_err(|e| DebugError::Com {
            message: format!("ETW force-stop failed: {:?}", e),
        })?;
    }
    state.trace_name = None;
    state.owner_session_id = None;
    Ok("ETW trace force-stopped".to_string())
}

pub fn validate_drain_limit(max_events: Option<usize>) -> Result<usize> {
    match max_events {
        Some(0) => Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {}", MAX_ETW_DRAIN_LIMIT),
        }),
        Some(n) if n > MAX_ETW_DRAIN_LIMIT => Err(DebugError::InvalidParameter {
            message: format!("limit must be between 1 and {}", MAX_ETW_DRAIN_LIMIT),
        }),
        Some(n) => Ok(n),
        None => Ok(DEFAULT_ETW_DRAIN_LIMIT),
    }
}

pub fn events(session_id: &str, max_events: Option<usize>) -> Result<EtwResult> {
    let limit = validate_drain_limit(max_events)?;

    let mut state = ETW_STATE.lock().map_err(|_| DebugError::Com {
        message: "ETW state lock poisoned".to_string(),
    })?;

    if let Some(ref owner) = state
        .owner_session_id
        .as_ref()
        .or(state.last_owner_session_id.as_ref())
    {
        if owner.as_str() != session_id {
            return Err(DebugError::InvalidParameter {
                message: format!(
                    "ETW trace was started by session '{}' and cannot be read by session '{}'",
                    owner, session_id
                ),
            });
        }
    }

    let delta = collect_upstream_loss_delta(&mut state);
    let upstream_lost_events = state.pending_upstream_lost.saturating_add(delta);
    state.pending_upstream_lost = 0;

    let (events, remaining_events) = {
        let mut buf = state.events.lock().map_err(|_| DebugError::Com {
            message: "ETW events lock poisoned".to_string(),
        })?;
        drain_events_batch(&mut buf, limit, MAX_ETW_DRAIN_BYTES)
    };
    let dropped_events = state.dropped_events.swap(0, Ordering::AcqRel);
    let truncated = remaining_events > 0;

    let status = if state.trace.is_some() {
        "running"
    } else {
        "stopped"
    }
    .to_string();

    Ok(EtwResult {
        events,
        status,
        dropped_events,
        upstream_lost_events,
        remaining_events,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(id: u16, marker: &str) -> EtwEvent {
        EtwEvent {
            provider_id: "test".into(),
            event_id: id,
            timestamp: "0".into(),
            process_id: 1,
            thread_id: 1,
            payload: serde_json::json!({ "marker": marker }),
        }
    }

    #[test]
    fn guid_validation_rejects_malformed() {
        assert!(is_valid_guid("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"));
        assert!(!is_valid_guid("gggggggg-gggg-gggg-gggg-gggggggggggg"));
        assert!(!is_valid_guid("22fb2cd6-0e7b-422b-a0c7"));
        assert!(!is_valid_guid("22fb2cd60e7b422ba0c72fad1fd0e716"));
        assert!(!is_valid_guid("22fb2cd6x0e7b-422b-a0c7-2fad1fd0e716"));
    }

    #[test]
    fn resolves_named_and_valid_guid_providers_only() {
        assert_eq!(
            resolve_provider_guid("Microsoft-Windows-Kernel-Registry").as_deref(),
            Some("70eb4f03-c1de-4f73-a051-33d13d5413bd")
        );
        assert_eq!(
            resolve_provider_guid("Microsoft-Windows-Kernel-Network").as_deref(),
            Some("7dd42a49-5329-4832-8dfd-43d979153a88")
        );
        assert_eq!(
            resolve_provider_guid("Microsoft-Windows-DNS-Client").as_deref(),
            Some("1c95126e-7eea-49a9-a3fe-a378b03ddb4d")
        );
        assert!(resolve_provider_guid("microsoft-windows-dns-client").is_some());
        assert!(resolve_provider_guid("{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}").is_some());
        assert!(resolve_provider_guid("Microsoft-Windows-Kernel-Processor-Power").is_some());
        assert!(resolve_provider_guid("not-a-real-umbra-provider-xyz").is_none());
        assert!(resolve_provider_guid("gggggggg-gggg-gggg-gggg-gggggggggggg").is_none());
    }

    #[test]
    fn buffer_overflow_counts_dropped_events() {
        let events = Mutex::new(VecDeque::new());
        let dropped = AtomicU64::new(0);
        for id in 0..5u16 {
            record_event_with_limit(&events, &dropped, sample_event(id, "x"), 3);
        }
        assert_eq!(events.lock().unwrap().len(), 3);
        assert_eq!(dropped.swap(0, Ordering::AcqRel), 2);
        assert_eq!(dropped.load(Ordering::Acquire), 0);
    }

    #[test]
    fn drain_batch_respects_count_and_byte_limits() {
        let mut buf = VecDeque::new();
        for id in 0..5u16 {
            buf.push_back(sample_event(id, "small"));
        }
        let (first, rem1) = drain_events_batch(&mut buf, 2, MAX_ETW_DRAIN_BYTES);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].event_id, 0);
        assert_eq!(first[1].event_id, 1);
        assert_eq!(rem1, 3);

        let large = "A".repeat(400);
        let mut sized = VecDeque::new();
        for id in 0..3u16 {
            sized.push_back(sample_event(id, &large));
        }
        let (batch, rem2) = drain_events_batch(&mut sized, 10, 900);
        assert_eq!(batch.len(), 1);
        assert_eq!(rem2, 2);
        assert_eq!(sized.front().unwrap().event_id, 1);
    }

    #[test]
    fn events_rejects_out_of_range_limit() {
        assert!(matches!(
            events("any-session", Some(0)),
            Err(DebugError::InvalidParameter { .. })
        ));
        assert!(matches!(
            events("any-session", Some(MAX_ETW_DRAIN_LIMIT + 1)),
            Err(DebugError::InvalidParameter { .. })
        ));
    }

    #[test]
    fn stopped_undrained_events_preserve_owner_and_drain_cleanly() {
        let state = EtwState {
            last_owner_session_id: Some("sess-a".into()),
            pending_upstream_lost: 4,
            ..EtwState::default()
        };
        state.dropped_events.store(2, Ordering::Release);
        record_event_with_limit(
            &state.events,
            &state.dropped_events,
            sample_event(7, "z"),
            10,
        );
        assert_eq!(
            state
                .owner_session_id
                .as_ref()
                .or(state.last_owner_session_id.as_ref())
                .map(String::as_str),
            Some("sess-a")
        );
        assert_eq!(state.dropped_events.swap(0, Ordering::AcqRel), 2);
        let (drained, remaining) =
            drain_events_batch(&mut state.events.lock().unwrap(), 10, MAX_ETW_DRAIN_BYTES);
        assert_eq!(drained.len(), 1);
        assert_eq!(remaining, 0);
    }

    #[test]
    fn list_providers_validates_bounds_and_finds_kernel_process() {
        assert!(matches!(
            list_providers(None, 0, 0),
            Err(DebugError::InvalidParameter { .. })
        ));
        assert!(matches!(
            list_providers(None, 0, 501),
            Err(DebugError::InvalidParameter { .. })
        ));
        let filtered = list_providers(Some("Kernel-Process"), 0, 50).expect("list_providers");
        let total = filtered["total"].as_u64().unwrap_or(0);
        assert!(total >= 1);
        let providers = filtered["providers"].as_array().unwrap();
        assert!(providers.iter().any(|p| {
            p["name"].as_str() == Some("Microsoft-Windows-Kernel-Process")
                && p["guid"].as_str() == Some("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716")
        }));
    }
}
