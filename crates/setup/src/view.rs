use super::{Setup, Step, CLIENTS, COMPONENTS};
use ratatui::{
    layout::Rect,
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Clear, Paragraph, Wrap},
    Frame,
};
use std::time::Duration;

const BASE: Color = Color::Rgb(23, 20, 24);
const TEXT: Color = Color::Rgb(233, 226, 223);
const ROSE: Color = Color::Rgb(228, 154, 168);
const PINK: Color = Color::Rgb(242, 194, 207);
const VIOLET: Color = Color::Rgb(200, 178, 221);
const IVORY: Color = Color::Rgb(246, 228, 214);
const MUTED: Color = Color::Rgb(174, 161, 174);
const RULE: Color = Color::Rgb(67, 54, 66);
const LOGO: [&str; 5] = [
    r" __      _   _ __  __ ____  ____      _         __ ",
    r"| _|    | | | |  \/  | __ )|  _ \    / \       |_ |",
    r"| |     | | | | |\/| |  _ \| |_) |  / _ \       | |",
    r"| |     | |_| | |  | | |_) |  _ <  / ___ \      | |",
    r"|__|     \___/|_|  |_|____/|_| \_\/_/   \_\    |__|",
];

fn gradient(pos: f32) -> Color {
    let colors = [ROSE, PINK, VIOLET, IVORY, ROSE];
    let x = pos.fract() * 4.;
    let i = x as usize;
    blend(colors[i], colors[i + 1], x.fract())
}

fn blend(from: Color, to: Color, amount: f32) -> Color {
    let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * amount).round() as u8;
    match (from, to) {
        (Color::Rgb(r, g, b), Color::Rgb(x, y, z)) => Color::Rgb(mix(r, x), mix(g, y), mix(b, z)),
        _ => ROSE,
    }
}

fn wordmark(f: &mut Frame, area: Rect, elapsed: Duration) {
    let width = LOGO[0].len() as u16;
    let start = (f.area().width - width) / 2 - area.x;
    let phase = (elapsed.as_millis() % 20_000) as f32 / 20_000.;
    for x in 0..area.width {
        if (start..start + width).contains(&x) {
            let col = x - start;
            let color = gradient(phase + col as f32 / width as f32);
            for (y, line) in LOGO.iter().enumerate() {
                let glyph = line.as_bytes()[col as usize] as char;
                if glyph != ' ' {
                    f.buffer_mut()[(area.x + x, area.y + y as u16)]
                        .set_char(glyph)
                        .set_style(Style::new().fg(color).bold());
                }
            }
        } else if x + 2 < start || x >= start + width + 2 {
            let distance = x.min(area.width - 1 - x) as f32 / start as f32;
            let stripe = blend(VIOLET, ROSE, distance);
            let color = blend(BASE, stripe, 0.55 + 0.24 * distance);
            for y in 0..area.height {
                f.buffer_mut()[(area.x + x, area.y + y)]
                    .set_char('╱')
                    .set_fg(color);
            }
        }
    }
}

fn row(area: Rect, y: u16) -> Rect {
    Rect::new(area.x, area.y + y, area.width, 1)
}

fn pair(f: &mut Frame, area: Rect, left: Line, right: Line) {
    let space = left.width() + right.width();
    f.render_widget(left, area);
    if space < area.width as usize {
        f.render_widget(right.right_aligned(), area);
    }
}

fn steps(f: &mut Frame, area: Rect, step: Step) {
    let numbered = area.width >= 56;
    let names = if area.width >= 44 {
        ["Components", "MCP clients", "Review"]
    } else {
        ["Components", "Clients", "Review"]
    };
    let label = |i: usize| {
        let number = if numbered {
            format!(" 0{} ", i + 1)
        } else {
            "›".into()
        };
        let active = i == step as usize;
        let icon = if active {
            Span::styled(number, Style::new().fg(BASE).bg(ROSE).bold())
        } else if numbered {
            number.fg(MUTED)
        } else {
            " ".into()
        };
        let name = if active {
            names[i].fg(IVORY).bold()
        } else {
            names[i].fg(MUTED)
        };
        Line::from(vec![icon, " ".into(), name])
    };
    let right = label(2);
    let middle = label(1);
    let left = label(0);
    let space = area.width as usize - left.width() - middle.width() - right.width();
    let gap = (area.width as usize - middle.width()) / 2 - left.width();
    let divider = |n: usize| {
        if n < 3 {
            " ".repeat(n)
        } else {
            format!(" {} ", "─".repeat(n - 2))
        }
    };
    let mut line = left;
    line.push_span(divider(gap).fg(RULE));
    line.spans.extend(middle.spans);
    line.push_span(divider(space - gap).fg(RULE));
    line.spans.extend(right.spans);
    f.render_widget(line, area);
}

fn selected<'a, const N: usize>(choices: &[bool; N], labels: [&'a str; N]) -> Vec<&'a str> {
    let mut list: Vec<_> = labels
        .into_iter()
        .zip(choices)
        .filter_map(|(label, &yes)| yes.then_some(label))
        .collect();
    if list.is_empty() {
        list.push("None");
    }
    list
}

fn count(items: &[bool]) -> usize {
    items.iter().filter(|&&yes| yes).count()
}

fn section_header(f: &mut Frame, area: Rect, count: usize, title: &str, total: &str) -> (u16, u16) {
    let n = count as u16;
    let stride = if area.height >= 2 * n { 2 } else { 1 };
    let offset = area.height.saturating_sub(1 + (n - 1) * stride).clamp(1, 3);
    let mut label = Line::from(title.fg(VIOLET).bold());
    if offset == 1 {
        let gap = (area.width as usize).saturating_sub(label.width() + total.len() + 2);
        label.push_span(format!(" {}", "─".repeat(gap)).fg(RULE));
    } else {
        f.render_widget("─".repeat(area.width.into()).fg(RULE), row(area, 1));
    }
    pair(f, row(area, 0), label, total.fg(MUTED).into());
    (offset, stride)
}

fn choices(f: &mut Frame, area: Rect, app: &Setup) {
    let (title, total) = match app.step {
        Step::Components => (
            "Choose components",
            format!("{} of {}", count(&app.components), app.count()),
        ),
        Step::Clients => (
            "Select MCP clients",
            format!("{} of {}", count(&app.clients), app.count()),
        ),
        Step::Review => ("Review choices", "Preview only".into()),
    };
    let (offset, stride) = section_header(f, area, app.count(), title, &total);
    let visible = (area.height - offset).div_ceil(stride) as usize;
    let first = app
        .cursor()
        .saturating_sub(visible / 2)
        .min(app.count().saturating_sub(visible));
    for i in first..app.count().min(first + visible) {
        let (name, tick, tag) = match app.step {
            Step::Components => (
                COMPONENTS[i].name,
                Some(app.components[i]),
                if i == 0 {
                    "required".into()
                } else if i == first {
                    "↑".into()
                } else if i + 1 == first + visible && i + 1 < app.count() {
                    "↓".into()
                } else {
                    String::new()
                },
            ),
            Step::Clients => (CLIENTS[i], Some(app.clients[i]), String::new()),
            Step::Review => match i {
                0 => ("Edit components", None, count(&app.components).to_string()),
                1 => ("Edit MCP clients", None, count(&app.clients).to_string()),
                _ => ("Preview installation", None, "→".into()),
            },
        };
        let pos = row(area, offset + (i - first) as u16 * stride);
        let current = app.cursor() == i;
        let marker = match tick {
            Some(true) => "[x] ".into(),
            Some(false) => "[ ] ".into(),
            None => format!("0{}  ", i + 1),
        };
        let icon = if current {
            Span::raw(marker)
        } else if tick == Some(false) {
            marker.fg(MUTED)
        } else {
            marker.fg(PINK)
        };
        let mut label = Line::from(vec![
            if current {
                " › ".into()
            } else {
                "   ".into()
            },
            icon,
            name.into(),
        ]);
        let mut end = Line::from(format!("{tag} "));
        if current {
            let style = Style::new().fg(BASE).bg(ROSE).bold();
            f.buffer_mut().set_style(pos, style);
            label = label.style(style);
            end = end.style(style);
        } else {
            end = end.fg(MUTED);
        }
        pair(f, pos, label, end);
    }
}

fn details(f: &mut Frame, area: Rect, app: &Setup) {
    let i = app.cursor();
    let clients = || selected(&app.clients, CLIENTS);
    let (heading, desc, caption, contents) = match app.step {
        Step::Components => {
            let c = &COMPONENTS[i];
            (
                c.name,
                c.purpose.to_owned(),
                if i == 0 {
                    "Included"
                } else {
                    "Catalogue tools"
                },
                c.tools.to_vec(),
            )
        }
        Step::Clients => (
            CLIENTS[i],
            "Use Umbra as a local MCP server. This preview leaves client settings unchanged."
                .into(),
            "Selected clients",
            clients(),
        ),
        Step::Review => (
            "Install plan",
            format!("Clients · {}", clients().join(", ")),
            "Selected components",
            selected(&app.components, COMPONENTS.map(|c| c.name)),
        ),
    };
    let (offset, _) = section_header(f, area, COMPONENTS.len(), heading, "");
    let height = (area.height - offset) as usize;
    let mut lines = vec![desc.fg(Color::Rgb(198, 186, 198)).into()];
    if height >= 11 {
        lines.push(Line::default());
    }
    lines.push(caption.fg(PINK).bold().into());
    if height >= contents.len() + 5 {
        lines.push(Line::default());
        for item in contents {
            lines.push(Line::from(vec!["· ".fg(ROSE), item.into()]));
        }
    } else {
        lines.push(contents.join(", ").into());
    }
    let content = Rect {
        y: area.y + offset,
        height: area.height - offset,
        ..area
    };
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), content);
}

fn footer(f: &mut Frame, area: Rect, app: &Setup) {
    let step = app.step;
    if app.details {
        let hint = if step == Step::Review {
            "i / esc return"
        } else {
            "↑↓ move   i / esc return"
        };
        f.render_widget(hint.fg(IVORY), area);
        return;
    }
    let back = if step == Step::Components {
        "quit"
    } else {
        "back"
    };
    let enter = if step == Step::Review {
        "choose"
    } else {
        "next"
    };
    let next = ["MCP clients →", "Review →", "Preview →"][step as usize];
    let mut hints = Line::default();
    for (key, action) in [
        ("↑↓", "move"),
        ("i", "info"),
        ("space", if area.width < 42 { "pick" } else { "toggle" }),
        ("enter", enter),
        ("esc", back),
    ] {
        if key == "space" && step == Step::Review {
            continue;
        }
        if key == "↑↓" && area.width < 52 {
            continue;
        }
        if !hints.spans.is_empty() {
            hints.push_span(if area.width < 42 { " " } else { "  " });
        }
        hints.push_span(key.fg(IVORY));
        hints.push_span(format!(" {action}").fg(MUTED));
    }
    pair(f, area, hints, next.fg(PINK).bold().into());
}

fn dialog(f: &mut Frame, area: Rect, app: &Setup) {
    let w = area.width.min(56);
    let h = 9;
    let rect = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    f.buffer_mut().set_style(area, Style::new().dim());
    f.render_widget(Clear, rect);
    f.render_widget(Block::bordered().border_style(ROSE).bg(BASE), rect);
    let quantity = |n, name| format!("{n} {name}{}", if n == 1 { "" } else { "s" });
    let summary = format!(
        "{} · {}",
        quantity(count(&app.components), "component"),
        quantity(count(&app.clients), "client")
    );
    let lines = vec![
        "Installation preview".fg(PINK).bold().into(),
        Line::default(),
        summary.fg(IVORY).into(),
        "No changes will be made.".fg(TEXT).into(),
        Line::default(),
        " Enter  Return to setup ".fg(BASE).bg(ROSE).bold().into(),
    ];
    f.render_widget(
        Paragraph::new(lines).centered(),
        Rect::new(rect.x + 1, rect.y + 2, w - 2, h - 2),
    );
}

pub(super) fn has_wordmark(screen: Rect) -> bool {
    screen.width >= 61 && screen.height >= 23
}

pub(super) fn draw(f: &mut Frame, app: &Setup, elapsed: Duration, color: bool) {
    let screen = f.area();
    f.buffer_mut()
        .set_style(screen, Style::new().bg(BASE).fg(TEXT));
    if screen.width < 40 || screen.height < 14 {
        f.render_widget(
            Paragraph::new("Resize to 40 × 14 or larger. Esc to go back.")
                .wrap(Wrap { trim: true }),
            screen,
        );
    } else {
        let width = (screen.width - if screen.width >= 78 { 6 } else { 2 }).min(128);
        let height = screen.height.min(40);
        let area = Rect::new(
            (screen.width - width) / 2,
            (screen.height - height) / 2,
            width,
            height,
        );
        let full = has_wordmark(screen);
        let banner = if full { LOGO.len() as u16 } else { 0 };
        let step_spacing = 1 + u16::from(height >= 18);
        let available = height - banner - 2 * step_spacing - 2;
        let rows = COMPONENTS.len() as u16;
        let padding = if available >= 2 * rows {
            available.saturating_sub(2 * rows + 1)
        } else {
            available.saturating_sub(rows + 3)
        };
        let mut y = u16::from(padding >= 1) + u16::from(padding >= 6);
        if full {
            wordmark(f, Rect::new(area.x, area.y + y, width, banner), elapsed);
            y += banner + u16::from(padding >= 2);
        }
        let title = if full {
            "Restricted / Umbra Setup"
        } else {
            "[ UMBRA ] Setup"
        };
        pair(
            f,
            row(area, y),
            title.fg(PINK).into(),
            "Windows x64 · Preview".fg(MUTED).into(),
        );
        y += step_spacing + u16::from(padding >= 4);
        steps(f, row(area, y), app.step);
        y += step_spacing + u16::from(padding >= 5);
        let bottom = height - 1 - u16::from(padding >= 3);
        let body = Rect::new(area.x, area.y + y, width, bottom - y - 1);
        if app.details {
            details(f, body, app);
        } else if width >= 72 {
            let gutter = if width >= 96 { 6 } else { 4 };
            let left = ((width - gutter) * 62 / 100).min(width - gutter - 36);
            choices(
                f,
                Rect {
                    width: left,
                    ..body
                },
                app,
            );
            details(
                f,
                Rect {
                    x: area.x + left + gutter,
                    width: width - left - gutter,
                    ..body
                },
                app,
            );
        } else {
            choices(f, body, app);
        }
        f.render_widget("─".repeat(width.into()).fg(RULE), row(area, bottom - 1));
        footer(f, row(area, bottom), app);
        if app.preview {
            dialog(f, screen, app);
        }
    }
    if !color {
        for cell in &mut f.buffer_mut().content {
            if cell.bg == ROSE {
                cell.modifier.insert(ratatui::style::Modifier::REVERSED);
            }
            cell.set_fg(Color::Reset).set_bg(Color::Reset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn screen(width: u16, height: u16, app: &Setup) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|f| draw(f, app, Duration::ZERO, true))
            .unwrap();
        let buf = terminal.backend().buffer();
        (0..height)
            .map(|y| (0..width).map(|x| buf[(x, y)].symbol()).collect())
            .collect()
    }

    #[test]
    fn logo_and_selected_row_are_aligned() {
        for w in [80, 81, 108, 135] {
            let lines = screen(w, 26, &Setup::default());
            let line = lines.iter().find(|s| s.contains("| _|")).unwrap();
            let left = line.split_once("| _|").unwrap().0.chars().count();
            let right = line.rsplit_once("|_ |").unwrap().1.chars().count();
            assert!(left.abs_diff(right) <= 1);
            let steps = lines
                .iter()
                .find(|s| s.contains("MCP clients") && s.contains("Components"))
                .unwrap();
            let start = steps.chars().position(|c| c == '2').unwrap() - 2;
            assert!(start.abs_diff(w as usize - start - " 02  MCP clients".len()) <= 1);
            assert!(lines.iter().any(|s| s.contains("› [x] Static analysis")));
            assert!(lines.iter().any(|s| s.contains("5 of 14")));
        }
    }

    #[test]
    fn standard_console_shows_every_component_and_static_tool() {
        for height in 29..=40 {
            let lines = screen(120, height, &Setup::default());
            let find = |s: &str| lines.iter().position(|l| l.contains(s)).unwrap();
            for component in &COMPONENTS {
                assert!(find(component.name) < find("esc quit"));
            }
            assert!(find("nativeaot") < find("esc quit"));
            assert!(lines.iter().any(|s| s.contains("Windows x64 · Preview")));
        }
    }

    #[test]
    fn short_lists_keep_the_cursor_and_footer_visible() {
        for (w, h) in [(40, 14), (55, 15), (74, 18), (80, 23), (80, 24), (120, 28)] {
            let mut app = Setup::default();
            for (i, component) in COMPONENTS.iter().enumerate() {
                app.cursors[0] = i;
                let lines = screen(w, h, &app);
                let selected = format!(
                    "› {} {}",
                    if app.components[i] { "[x]" } else { "[ ]" },
                    component.name
                );
                assert!(lines.iter().any(|s| s.contains(&selected)), "{w}x{h} {i}");
                assert!(lines.iter().any(|s| s.contains("esc quit")));
            }
        }
    }

    #[test]
    fn tools_and_full_review_fit_in_the_smallest_details_panes() {
        for (w, h) in [(40, 14), (74, 14), (78, 18), (80, 23), (120, 29), (120, 40)] {
            let mut app = Setup {
                details: w < 74,
                ..Setup::default()
            };
            for (i, component) in COMPONENTS.iter().enumerate().skip(1) {
                app.cursors[0] = i;
                let lines = screen(w, h, &app).join(" ");
                for tool in component.tools {
                    assert!(
                        lines
                            .split(|c: char| c.is_whitespace() || c == ',')
                            .any(|word| word == *tool),
                        "{w}x{h} {tool} {lines}"
                    );
                }
            }
            app.step = Step::Review;
            app.components.fill(true);
            app.clients.fill(true);
            let lines = screen(w, h, &app).join(" ");
            for name in COMPONENTS.iter().map(|c| c.name).chain(CLIENTS) {
                for word in name.split_whitespace() {
                    assert!(lines.contains(word), "{w}x{h} {word} {lines}");
                }
            }
        }
    }

    #[test]
    fn short_lists_mark_hidden_rows_at_each_edge() {
        let mut app = Setup::default();
        let lines = screen(40, 14, &app);
        assert!(lines
            .iter()
            .any(|l| l.contains("Replay") && l.contains('↓')));
        app.cursors[0] = COMPONENTS.len() - 1;
        let lines = screen(40, 14, &app);
        assert!(lines
            .iter()
            .any(|l| l.contains("Symbols") && l.contains('↑')));
        assert!(lines
            .iter()
            .any(|l| l.contains("Unity") && !l.contains('↓')));
    }

    #[test]
    fn compact_footer_keeps_all_actions() {
        for w in 40..=56 {
            let lines = screen(w, 14, &Setup::default());
            let footer = &lines[13];
            for action in ["i info", "space", "enter next", "esc quit"] {
                assert!(footer.contains(action), "{w} {footer}");
            }
        }
    }

    #[test]
    fn no_color_keeps_the_selection_visible() {
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        term.draw(|f| draw(f, &Setup::default(), Duration::ZERO, false))
            .unwrap();
        let cells = &term.backend().buffer().content;
        assert!(cells
            .iter()
            .all(|cell| cell.fg == Color::Reset && cell.bg == Color::Reset));
        assert!(cells.iter().any(|cell| cell.symbol() == "›"
            && cell.modifier.contains(ratatui::style::Modifier::REVERSED)));
    }

    #[test]
    fn compact_and_tiny_frames_are_safe() {
        for (w, h) in [(1, 1), (21, 7), (40, 14), (60, 18), (80, 24), (120, 36)] {
            for step in [Step::Components, Step::Clients, Step::Review] {
                let mut app = Setup {
                    step,
                    ..Setup::default()
                };
                let lines = screen(w, h, &app).join(" ");
                if w >= 40 {
                    assert!(lines.contains(
                        ["Static analysis", "Codex", "Preview installation"][step as usize]
                    ));
                }
                app.preview = true;
                let dialog = screen(w, h, &app).join(" ");
                if w >= 40 {
                    assert!(dialog.contains("No changes"));
                }
            }
        }
    }
}
