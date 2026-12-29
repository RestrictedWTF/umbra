mod view;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

struct Component {
    category: &'static str,
    name: &'static str,
    purpose: &'static str,
    tools: &'static [&'static str],
    selected: bool,
}

const COMPONENTS: [Component; 14] = [
    Component {
        category: "core",
        name: "Umbra core",
        purpose: "Serve MCP requests and manage the local tool catalogue.",
        tools: &["Umbra server", "tool catalogue"],
        selected: true,
    },
    Component {
        category: "static",
        name: "Static analysis",
        purpose: "Inspect file formats, disassemble code and browse symbols.",
        tools: &[
            "binary",
            "binja",
            "binwalk",
            "capa",
            "capstone",
            "die",
            "floss",
            "ghidra",
            "iced",
            "ida",
            "ilspy",
            "lief",
            "nativeaot",
            "pefile",
            "yara",
            "yaxpeax",
            "zydis",
        ],
        selected: true,
    },
    Component {
        category: "native",
        name: "Native debugging",
        purpose: "Inspect a running program or an existing crash dump.",
        tools: &["dbgeng", "gdb", "lldb", "x64dbg"],
        selected: true,
    },
    Component {
        category: "emulation",
        name: "Emulation",
        purpose: "Model processor instructions and operating system behaviour.",
        tools: &["angr", "qiling", "speakeasy", "triton", "unicorn"],
        selected: false,
    },
    Component {
        category: "solver",
        name: "Mathematical solvers",
        purpose: "Solve constraints and work with exact arithmetic.",
        tools: &["algebra", "mba", "sat", "smt"],
        selected: true,
    },
    Component {
        category: "symbols",
        name: "Symbols",
        purpose: "Read debug information from local symbol files.",
        tools: &["dia", "llvm_pdb", "pdb"],
        selected: true,
    },
    Component {
        category: "forensics",
        name: "Forensics",
        purpose: "Inspect saved memory images and dumps.",
        tools: &["memprocfs", "volatility"],
        selected: false,
    },
    Component {
        category: "comparison",
        name: "Binary comparison",
        purpose: "Compare builds and review changes across versions.",
        tools: &["bindiff", "binexport", "diaphora"],
        selected: false,
    },
    Component {
        category: "replay",
        name: "Replay",
        purpose: "Inspect recorded debugging sessions.",
        tools: &["ttd"],
        selected: false,
    },
    Component {
        category: "instrumentation",
        name: "Instrumentation",
        purpose: "Review program activity and system events.",
        tools: &["dynamorio", "etw", "frida", "procmon", "qbdi"],
        selected: false,
    },
    Component {
        category: "network",
        name: "Network",
        purpose: "Inspect packet captures and HTTP traffic.",
        tools: &["mitmproxy", "tshark"],
        selected: false,
    },
    Component {
        category: "fuzzing",
        name: "Fuzzing",
        purpose: "Review test coverage and sandbox reports.",
        tools: &["aflpp", "cape", "winafl"],
        selected: false,
    },
    Component {
        category: "android",
        name: "Android",
        purpose: "Inspect Android packages and resources.",
        tools: &["apktool", "jadx"],
        selected: false,
    },
    Component {
        category: "unity",
        name: "Unity",
        purpose: "Browse Unity assets and IL2CPP metadata.",
        tools: &[
            "assetripper",
            "cpp2il",
            "il2cpp",
            "il2cpp_dumper_rs",
            "il2cppdumper",
        ],
        selected: false,
    },
];
const CLIENTS: [&str; 4] = ["Codex", "Claude Desktop", "Cursor", "VS Code"];

pub fn catalogue() -> impl Iterator<Item = (&'static str, &'static [&'static str])> {
    COMPONENTS[1..].iter().map(|c| (c.category, c.tools))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Components,
    Clients,
    Review,
}

struct Setup {
    step: Step,
    cursors: [usize; 3],
    components: [bool; COMPONENTS.len()],
    clients: [bool; CLIENTS.len()],
    preview: bool,
    details: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            step: Step::Components,
            cursors: [1, 0, 2],
            components: COMPONENTS.map(|component| component.selected),
            clients: [true, false, false, false],
            preview: false,
            details: false,
        }
    }
}

impl Setup {
    fn cursor(&self) -> usize {
        self.cursors[self.step as usize]
    }

    fn count(&self) -> usize {
        match self.step {
            Step::Components => self.components.len(),
            Step::Clients => self.clients.len(),
            Step::Review => 3,
        }
    }

    fn handle(&mut self, key: KeyEvent) -> bool {
        use KeyCode::*;
        if key.kind == KeyEventKind::Release
            || (key.kind == KeyEventKind::Repeat && !matches!(key.code, Up | Down))
        {
            return false;
        }
        if key.code == Char('q')
            || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == Char('c'))
        {
            return true;
        }
        if self.preview {
            if matches!(key.code, Esc | Enter | Char(' ')) {
                self.preview = false;
            }
            return false;
        }
        if self.details {
            if matches!(key.code, Char('i') | Esc | Enter | Char(' ')) {
                self.details = false;
                return false;
            }
            if self.step == Step::Review || !matches!(key.code, Up | Down | Home | End) {
                return false;
            }
        } else if key.code == Char('i') {
            self.details = true;
            return false;
        }
        let i = self.cursor();
        let n = self.count();
        let cursor = &mut self.cursors[self.step as usize];
        match key.code {
            Up => *cursor = (i + n - 1) % n,
            Down => *cursor = (i + 1) % n,
            Home => *cursor = 0,
            End => *cursor = n - 1,
            Esc if self.step == Step::Components => return true,
            Left | BackTab | Esc => {
                self.step = match self.step {
                    Step::Review => Step::Clients,
                    _ => Step::Components,
                }
            }
            Char(' ') if self.step == Step::Components && i != 0 => self.components[i] ^= true,
            Char(' ') if self.step == Step::Clients => self.clients[i] ^= true,
            Enter | Char(' ') if self.step == Step::Review => match i {
                0 => self.step = Step::Components,
                1 => self.step = Step::Clients,
                _ => self.preview = true,
            },
            Enter | Right | Tab => {
                self.step = match self.step {
                    Step::Components => Step::Clients,
                    _ => Step::Review,
                }
            }
            _ => {}
        }
        false
    }
}

pub fn run() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "Run umbra setup in an interactive terminal.",
        ));
    }
    let result = ratatui::try_init().and_then(|mut terminal| {
        let mut app = Setup::default();
        let start = Instant::now();
        let color = std::env::var_os("NO_COLOR").is_none();
        loop {
            let frame = terminal.draw(|f| view::draw(f, &app, start.elapsed(), color))?;
            if color
                && !app.preview
                && view::has_wordmark(frame.area)
                && !event::poll(Duration::from_millis(100))?
            {
                continue;
            }
            if let Event::Key(key) = event::read()? {
                if app.handle(key) {
                    return Ok(());
                }
            }
        }
    });
    result.and(ratatui::try_restore())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyCode::*, KeyEvent, KeyModifiers};

    fn press(app: &mut Setup, key: KeyCode) -> bool {
        app.handle(KeyEvent::new(key, KeyModifiers::NONE))
    }

    #[test]
    fn edit_review_and_dismiss_without_losing_choices() {
        let mut app = Setup::default();
        assert_eq!(app.cursor(), 1);
        press(&mut app, Char(' '));
        press(&mut app, Enter);
        press(&mut app, Char(' '));
        press(&mut app, Enter);
        assert_eq!(app.step, Step::Review);
        press(&mut app, Enter);
        assert!(app.preview);
        press(&mut app, Down);
        assert_eq!(app.cursor(), 2);
        assert!(!press(&mut app, Esc));
        assert!(!app.preview);
        press(&mut app, Home);
        press(&mut app, Enter);
        assert_eq!(app.step, Step::Components);
        assert!(!app.components[1]);
        assert!(!app.clients.iter().any(|&value| value));
        assert!(press(&mut app, Esc));
    }

    #[test]
    fn core_stays_selected_and_cursor_wraps_in_each_list() {
        let mut app = Setup::default();
        press(&mut app, Home);
        press(&mut app, Char(' '));
        assert!(app.components[0]);
        press(&mut app, Up);
        assert_eq!(app.cursor(), app.components.len() - 1);
        press(&mut app, Down);
        assert_eq!(app.cursor(), 0);
        press(&mut app, Right);
        press(&mut app, End);
        assert_eq!(app.cursor(), app.clients.len() - 1);
        press(&mut app, Esc);
        assert_eq!(app.cursor(), 0);
    }

    #[test]
    fn details_follow_navigation_and_escape_returns_to_list() {
        let mut app = Setup::default();
        press(&mut app, Char('i'));
        press(&mut app, End);
        assert!(app.details);
        assert_eq!(app.cursor(), COMPONENTS.len() - 1);
        assert!(!press(&mut app, Esc));
        assert!(!app.details);
        press(&mut app, Char('i'));
        press(&mut app, Enter);
        assert!(!app.details);
        assert_eq!(app.step, Step::Components);
        press(&mut app, Enter);
        assert_eq!(app.step, Step::Clients);
    }

    #[test]
    fn full_review_never_activates_an_unseen_action() {
        let mut app = Setup {
            step: Step::Review,
            ..Setup::default()
        };
        for dismiss in [Enter, Char(' '), Esc, Char('i')] {
            press(&mut app, Char('i'));
            press(&mut app, Up);
            press(&mut app, Home);
            assert_eq!(app.cursor(), 2);
            assert!(!press(&mut app, dismiss));
            assert_eq!(app.step, Step::Review);
            assert!(!app.details);
            assert!(!app.preview);
        }
    }
}
