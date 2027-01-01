//! Draws the current state. Reads `App`, never changes anything but the list's scroll offset.

use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, Paragraph};
use ratatui::Frame;

use super::app::{App, Row, Scan};
use crate::discovery::{human_size, LocalBranch};
use crate::ui::{fit, plural};

const MIN: (u16, u16) = (60, 16);

pub struct Palette {
    accent: Style,
    good: Style,
    warn: Style,
    bad: Style,
    branch: Style,
    muted: Style,
    bold: Style,
    cursor: Style,
}

impl Palette {
    pub fn detect() -> Self {
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        if !var("NO_COLOR").is_empty() {
            Self::mono()
        } else if matches!(var("COLORTERM").as_str(), "truecolor" | "24bit") {
            Self::colors(
                [0x7dcfff, 0x73e0b0, 0xf2c063, 0xf7768e, 0xbb9af7, 0x7a819c].map(Color::from_u32),
                Color::from_u32(0x2a3350),
            )
        } else {
            Self::colors(
                [
                    Color::Cyan,
                    Color::Green,
                    Color::Yellow,
                    Color::Red,
                    Color::Magenta,
                    Color::DarkGray,
                ],
                Color::Reset,
            )
        }
    }

    fn colors([accent, good, warn, bad, branch, muted]: [Color; 6], cursor: Color) -> Self {
        let fg = |c| Style::new().fg(c);
        Palette {
            accent: fg(accent).add_modifier(Modifier::BOLD),
            good: fg(good),
            warn: fg(warn),
            bad: fg(bad),
            branch: fg(branch),
            muted: fg(muted),
            bold: Style::new().add_modifier(Modifier::BOLD),
            cursor: match cursor {
                Color::Reset => Style::new().add_modifier(Modifier::REVERSED),
                c => Style::new().bg(c).add_modifier(Modifier::BOLD),
            },
        }
    }

    fn mono() -> Self {
        let plain = Style::new();
        let bold = plain.add_modifier(Modifier::BOLD);
        Palette {
            accent: bold,
            good: plain,
            warn: bold,
            bad: bold,
            branch: plain,
            muted: plain,
            bold,
            cursor: plain.add_modifier(Modifier::REVERSED),
        }
    }

    fn panel(&self, title: &str) -> Block<'static> {
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(self.muted)
            .title(Span::styled(format!(" {title} "), self.accent))
    }
}

pub fn draw(frame: &mut Frame, app: &mut App, p: &Palette) {
    let area = frame.area();
    if area.width < MIN.0 || area.height < MIN.1 {
        let text = format!(
            "Terminal too small\n{}x{}, needs {}x{}\nq: quit",
            area.width, area.height, MIN.0, MIN.1
        );
        frame.render_widget(Paragraph::new(text).alignment(Alignment::Center), area);
        return;
    }
    let summary = summary(app, p);
    let [top, headline, body, bottom] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(summary.len() as u16),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);
    header(frame, top, app, p);
    frame.render_widget(Paragraph::new(summary), headline);
    resources(frame, body, app, p);
    footer(frame, bottom, app, p);
    if app.help {
        help(frame, area, p);
    }
    if app.asking {
        ask(frame, area, app, p);
    }
}

fn header(frame: &mut Frame, area: Rect, app: &App, p: &Palette) {
    let right = match &app.scan {
        Scan::Running(t) => Span::styled(format!("scanning {}s ", t.elapsed().as_secs()), p.warn),
        Scan::Done(t) => Span::styled(format!("scanned in {:.1}s ", t.as_secs_f32()), p.muted),
        Scan::Failed(_) => Span::styled("scan failed ", p.bad),
    };
    frame.render_widget(Span::styled(" HUSK", p.accent), area);
    frame.render_widget(Line::from(right).alignment(Alignment::Right), area);
}

fn footer(frame: &mut Frame, area: Rect, app: &App, p: &Palette) {
    if let Some(message) = &app.message {
        frame.render_widget(Span::styled(format!(" {message}"), p.warn), area);
        return;
    }
    if app.searching {
        let line = Line::from(vec![
            Span::styled(" Search: ", p.accent),
            Span::raw(app.search.clone()),
            Span::styled("_", p.accent),
            Span::styled("   Enter: keep   Esc: clear", p.muted),
        ]);
        frame.render_widget(line, area);
        return;
    }
    let keys = [
        ("Enter", "open"),
        ("Space", "tick"),
        ("/", "search"),
        ("b", "back up"),
        ("?", "help"),
        ("q", "quit"),
    ];
    let mut spans = vec![Span::raw(" ")];
    for (key, what) in keys {
        spans.push(Span::styled(key.to_string(), p.accent));
        spans.push(Span::styled(format!(" {what}  "), p.muted));
    }
    frame.render_widget(Line::from(spans), area);
}

fn field<'a>(name: &str, value: impl Into<String>, style: Style, p: &Palette) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!(" {name:<13}"), p.muted),
        Span::styled(value.into(), style),
    ])
}

fn summary(app: &App, p: &Palette) -> Vec<Line<'static>> {
    let s = &app.summary;
    let mut lines = Vec::new();
    match &app.scan {
        Scan::Running(_) => lines.push(Line::styled(" Looking for unsaved work ...", p.muted)),
        Scan::Failed(why) => lines.push(Line::styled(format!(" {why}"), p.bad)),
        Scan::Done(_) => {
            let parts: Vec<String> = [
                (s.commits, plural(s.commits, "commit", "commits")),
                (s.stashes, plural(s.stashes, "stash", "stashes")),
            ]
            .into_iter()
            .filter_map(|(n, text)| (n > 0).then_some(text))
            .collect();
            lines.push(if parts.is_empty() {
                Line::styled(" No unpushed commits or stashes found", p.good)
            } else {
                let verb = if s.commits + s.stashes == 1 {
                    "exists"
                } else {
                    "exist"
                };
                let text = format!(" {} {verb} only on this machine", parts.join(" and "));
                Line::styled(text, p.warn.add_modifier(Modifier::BOLD))
            });
        }
    }

    let mut context = Vec::new();
    match &app.backup {
        None => {}
        Some((folder, None)) => context.push(format!("no backup in {folder}")),
        Some((_, Some(b))) => {
            let when = chrono::DateTime::parse_from_rfc3339(&b.created)
                .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d"))
                .map_or("date unreadable".to_string(), |t| t.to_string());
            let whose = if b.signed_by_you {
                ""
            } else {
                " (NOT signed by you)"
            };
            context.push(format!("last backup {when}{whose}"));
        }
    }
    if s.modified > 0 {
        context.push(plural(s.modified, "repo", "repos") + " modified");
    }
    if s.without_remote > 0 {
        context.push(format!("{} without a remote", s.without_remote));
    }
    if s.other > 0 {
        context.push(format!("{} in other files", human_size(s.other)));
    }
    lines.push(Line::styled(format!(" {}", context.join(", ")), p.muted));
    if let Some(problem) = &s.problem {
        lines.push(Line::styled(format!(" {problem}"), p.bad));
    }
    if let [first, rest @ ..] = s.notices.as_slice() {
        let more = match rest.len() {
            0 => String::new(),
            n => format!(" (+{n} more in husk backup)"),
        };
        lines.push(Line::styled(format!(" {first}{more}"), p.warn));
    }
    lines
}

fn resources(frame: &mut Frame, area: Rect, app: &mut App, p: &Palette) {
    let wide = area.width >= 100;
    let (list_area, info_area) = if wide {
        let [l, r] = Layout::horizontal([Constraint::Percentage(60), Constraint::Percentage(40)])
            .areas(area);
        (l, r)
    } else {
        let [l, r] = Layout::vertical([
            Constraint::Min(5),
            Constraint::Length(12.min(area.height.div_ceil(2))),
        ])
        .areas(area);
        (l, r)
    };

    let rows = app.rows();
    let width = list_area.width.saturating_sub(4) as usize;
    let items: Vec<ListItem> = rows
        .iter()
        .map(|row| ListItem::new(row_line(app, *row, width, p)))
        .collect();
    let mut title = format!("To back up: {} selected", app.picked());
    if !app.search.is_empty() {
        title.push_str(&format!(", matching \"{}\"", app.search));
    }
    let block = p.panel(&title);
    if items.is_empty() {
        let text = match &app.scan {
            Scan::Running(_) => " scanning ...".to_string(),
            Scan::Failed(why) => format!(" {why}"),
            Scan::Done(_) => " No matches. Esc clears the search.".to_string(),
        };
        frame.render_widget(Paragraph::new(text).style(p.muted).block(block), list_area);
    } else {
        let list = List::new(items).block(block).highlight_style(p.cursor);
        frame.render_stateful_widget(list, list_area, &mut app.list);
    }

    let lines = match app.current() {
        None => Vec::new(),
        Some(row) => details(app, row, info_area, p),
    };
    let block = p.panel("Details");
    frame.render_widget(Paragraph::new(lines).block(block), info_area);
}

fn details(app: &App, row: Row, area: Rect, p: &Palette) -> Vec<Line<'static>> {
    let (width, height) = (area.width as usize - 2, area.height as usize - 2);
    let (Row::Group(g) | Row::Item(g, _)) = row;
    let group = &app.groups[g];
    let mut lines = Vec::new();
    let Row::Item(_, i) = row else {
        let picked = group.items.iter().filter(|i| i.picked).count();
        let text = format!("{picked} of {}", group.items.len());
        lines.push(field("Selected", text, p.bold, p));
        if group.sensitive {
            lines.push(Line::styled(" May contain passwords and keys.", p.warn));
        }
        return lines;
    };

    let item = &group.items[i];
    let name = shorten(&item.label, width - 1);
    lines.push(Line::styled(format!(" {name}"), p.bold));
    if !item.branches.is_empty() {
        let all = item.branches.len();
        lines.push(field("Branches", all.to_string(), p.bold, p));
        // Leave room for the facts below, but show some branches even in a small pane.
        let room = height.saturating_sub(2 + item.facts.len()).max(2);
        let shown = if all <= room { all } else { room - 1 };
        lines.extend(
            item.branches[..shown]
                .iter()
                .map(|b| branch_line(b, width, p)),
        );
        if shown < all {
            lines.push(Line::styled(format!("   {} more", all - shown), p.muted));
        }
    }
    for (name, value) in &item.facts {
        lines.push(field(name, fit(value, width - 14), Style::new(), p));
    }
    if group.sensitive {
        lines.push(Line::styled(" May contain passwords and keys.", p.warn));
    }
    lines
}

fn branch_line(b: &LocalBranch, width: usize, p: &Palette) -> Line<'static> {
    let (status, style) = match b.local_commits {
        None => ("no commits read".to_string(), p.muted),
        Some(0) => ("pushed".to_string(), p.good),
        Some(n) => (format!("{n} not pushed"), p.warn),
    };
    let mark = if b.current { "*" } else { " " };
    let name = clip(crate::ui::branch_label(&b.name), width - 20);
    Line::from(vec![
        Span::styled(format!(" {mark} "), p.accent),
        Span::styled(name, p.branch),
        Span::styled(format!(" {status:>15}"), style),
    ])
}

fn row_line(app: &App, row: Row, width: usize, p: &Palette) -> Line<'static> {
    match row {
        Row::Group(g) => {
            let group = &app.groups[g];
            let picked = group.items.iter().filter(|i| i.picked).count();
            let arrow = if group.open || !app.search.is_empty() {
                "▾"
            } else {
                "▸"
            };
            let mut spans = vec![
                Span::styled(format!(" {arrow} "), p.accent),
                Span::styled(format!("{:<16}", group.name), p.bold),
                Span::styled(format!("{picked:>4}/{}", group.items.len()), p.accent),
            ];
            if group.sensitive && !group.items.is_empty() {
                spans.push(Span::styled("  sensitive", p.warn));
            }
            Line::from(spans)
        }
        Row::Item(g, i) => {
            let item = &app.groups[g].items[i];
            let (tick, style) = if item.picked {
                ("[x]", p.good)
            } else {
                ("[ ]", p.muted)
            };
            let size = item.size.map(human_size).unwrap_or_default();
            // Indent, tick and size take 20 columns; the note gets up to 28 of the rest.
            let rest = width.saturating_sub(20);
            let note_width = if item.note.is_empty() {
                0
            } else {
                28.min(rest / 2)
            };
            let label = shorten(&item.label, rest - note_width);
            Line::from(vec![
                Span::styled(format!("     {tick} "), style),
                Span::raw(label),
                Span::styled(format!(" {}", clip(&item.note, note_width)), p.warn),
                Span::styled(format!("{size:>10}"), p.good),
            ])
        }
    }
}

/// The end of a path tells it apart, but the start of a name does.
fn shorten(label: &str, width: usize) -> String {
    if label.starts_with(['~', '/']) {
        fit(label, width)
    } else {
        clip(label, width)
    }
}

/// Pads or cuts at the end, unlike `fit`: the start of a note matters most.
fn clip(text: &str, width: usize) -> String {
    let n = text.chars().count();
    if n <= width {
        return format!("{text:<width$}");
    }
    let head: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{head}…")
}

fn popup(frame: &mut Frame, area: Rect, title: &str, lines: Vec<Line<'static>>, p: &Palette) {
    let width = lines.iter().map(Line::width).max().unwrap_or(0) as u16 + 4;
    let height = lines.len() as u16 + 2;
    let (width, height) = (width.min(area.width), height.min(area.height));
    let at = Rect::new(
        (area.width - width) / 2,
        (area.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, at);
    let block = p.panel(title).border_style(p.accent);
    frame.render_widget(Paragraph::new(lines).block(block), at);
}

fn help(frame: &mut Frame, area: Rect, p: &Palette) {
    let lines = [
        ("Up Down j k", "move"),
        ("PgUp PgDn g G", "move further"),
        ("Enter Right Left", "open or close a group"),
        ("Space", "tick or untick; on a group, all of it"),
        ("/", "search; Esc clears it"),
        ("b", "back up what is ticked"),
        ("r", "scan again"),
        ("q Ctrl-C", "quit"),
    ]
    .map(|(key, what)| {
        Line::from(vec![
            Span::styled(format!(" {key:<18}"), p.accent),
            Span::raw(what),
        ])
    });
    popup(frame, area, "Keys", lines.to_vec(), p);
}

fn ask(frame: &mut Frame, area: Rect, app: &App, p: &Palette) {
    let picked = |g: &super::app::Group| g.items.iter().filter(|i| i.picked).count();
    let mut lines = vec![Line::raw("")];
    for g in app.groups.iter().filter(|g| picked(g) > 0) {
        lines.push(Line::from(vec![
            Span::styled(format!(" {:<16}", g.name), p.muted),
            Span::styled(format!("{:>5}", picked(g)), p.accent),
            Span::styled(if g.sensitive { "  sensitive" } else { "" }, p.warn),
        ]));
    }
    let picked = app
        .groups
        .iter()
        .flat_map(|g| &g.items)
        .filter(|i| i.picked);
    let size = human_size(picked.filter_map(|i| i.size).sum());
    lines.push(Line::raw(format!(" Size before compression: {size}")));
    lines.push(Line::raw(""));
    lines.push(Line::raw(" The next step asks where to save it."));
    lines.push(Line::from(vec![
        Span::styled(" y", p.good),
        Span::raw(": continue    "),
        Span::styled("n", p.bad),
        Span::raw(": go back"),
    ]));
    popup(frame, area, "Back up these items?", lines, p);
}

#[cfg(test)]
mod tests {
    use super::super::app::tests::{press, sample};
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app, &Palette::mono())).unwrap();
        let buffer = t.backend().buffer();
        let rows = buffer.content().chunks(w as usize);
        rows.map(|r| r.iter().map(|c| c.symbol()).collect::<String>() + "\n")
            .collect()
    }

    #[test]
    fn headline_says_what_would_be_lost_and_never_guesses() {
        let text = screen(&mut sample(), 60, 16);
        assert!(
            text.contains("4 commits and 2 stashes exist only on this machine"),
            "{text}"
        );
        assert!(text.contains("2 repos modified, 2 without a remote"));
        assert!(text.contains("/srv/nas is a network drive"), "{text}");
        let text = screen(&mut App::new(true), 100, 30);
        assert!(text.contains("Looking for") && !text.contains("No unpushed"));
    }

    #[test]
    fn names_keep_their_start_and_paths_their_end() {
        assert_eq!(shorten("Claude Code (sessions)", 12), "Claude Code…");
        assert_eq!(shorten("~/work/long/client", 8), "…/client");
    }

    #[test]
    fn a_long_branch_list_says_how_many_are_hidden() {
        let mut app = sample();
        let branch = app.groups[0].items[0].branches[1].clone();
        app.groups[0].items[0].branches = vec![branch; 40];
        press(&mut app, "j");
        for (w, h) in [(60, 16), (100, 30)] {
            let text = screen(&mut app, w, h);
            let shown = text.matches("2 not pushed").count();
            assert!(
                text.contains(&format!("{} more", 40 - shown)),
                "{shown}\n{text}"
            );
        }
    }

    #[test]
    fn every_size_draws_and_tiny_ones_say_so() {
        for (w, h) in [
            (1, 1),
            (30, 8),
            (59, 16),
            (60, 16),
            (80, 24),
            (100, 30),
            (220, 60),
        ] {
            let mut app = sample();
            for keys in ["", "j", "\n", "jj", "?", "?", "b", "n", "/api"] {
                press(&mut app, keys);
                let text = screen(&mut app, w, h);
                if (30..60).contains(&w) {
                    assert!(text.contains("Terminal too small"), "{w}x{h}");
                }
            }
        }
    }

    #[test]
    fn explorer_row_fits_a_standard_terminal() {
        let mut app = sample();
        press(&mut app, "j");
        let text = screen(&mut app, 80, 24);
        let row = text.lines().find(|l| l.contains("[x] /srv/api")).unwrap();
        assert!(
            row.contains("2 commits, 1 stash, modified") && row.contains("2.0 KiB"),
            "{row}"
        );
        let has = |a: &str, b: &str| text.lines().any(|l| l.contains(a) && l.contains(b));
        assert!(
            has("* main", "pushed") && has("login", "2 not pushed"),
            "{text}"
        );
    }
}
