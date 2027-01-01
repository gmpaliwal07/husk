//! Terminal output in the style of pacman and other classic tools: `::` status lines, plain
//! tables, `[Y/n]` questions and `warning:` prefixes.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::discovery::human_size;

/// Styles text for one output stream; plain when piped, or when NO_COLOR is set.
#[derive(Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    pub fn stdout() -> Self {
        Self::for_stream(std::io::stdout().is_terminal())
    }
    pub fn stderr() -> Self {
        Self::for_stream(std::io::stderr().is_terminal())
    }
    fn for_stream(terminal: bool) -> Self {
        let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        let dumb = std::env::var_os("TERM").is_some_and(|t| t == "dumb");
        Style {
            color: terminal && !dumb && !set("NO_COLOR"),
        }
    }
    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    pub fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }
    pub fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }
    pub fn stage(self, text: &str) -> String {
        format!("{} {}", self.paint("1;34", "::"), self.bold(text))
    }
    /// Reserved for data that will not be saved or restored, or will be replaced.
    pub fn warning(self, text: &str) -> String {
        format!("{} {text}", self.paint("1;33", "warning:"))
    }
    pub fn good(self, text: &str) -> String {
        self.paint("1;32", text)
    }
    pub fn bad(self, text: &str) -> String {
        self.paint("1;31", text)
    }
    pub fn path(self, text: &str) -> String {
        self.paint("36", text)
    }
    pub fn branch(self, text: &str) -> String {
        self.paint("35", text)
    }
    pub fn changed(self, text: &str) -> String {
        self.paint("33", text)
    }
    pub fn table_head(self) -> String {
        self.paint(
            "1;4;34",
            &format!(
                "{:>3}  {:<14} {:>6}  {:>9}  {:<38}",
                "#", "Category", "Items", "Size", "Details"
            ),
        )
    }
    pub fn row(
        self,
        number: Option<usize>,
        name: &str,
        items: usize,
        size: &str,
        note: &str,
    ) -> String {
        if items == 0 {
            return self.dim(&format!("{:>3}  {name:<14} {:>6}", "", "-"));
        }
        // Pad first, then color: escape codes would upset the column widths.
        let number = number.map(|n| n.to_string()).unwrap_or_default();
        let line = format!(
            "{}  {} {}  {}  {}",
            self.paint("1;35", &format!("{number:>3}")),
            self.bold(&format!("{name:<14}")),
            self.paint("1;36", &format!("{items:>6}")),
            self.paint("32", &format!("{size:>9}")),
            self.changed(note)
        );
        line.trim_end().to_string()
    }
    pub fn field(self, name: &str, value: &str) -> String {
        format!("{} {value}", self.paint("1;34", &format!("{name:<15}:")))
    }
}

fn read_answer(prompt: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("this needs an answer, but input is not a terminal");
    }
    eprint!("{prompt} ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 {
        eprintln!();
        bail!("no answer given");
    }
    Ok(line.trim().to_string())
}

pub fn confirm(question: &str, default: bool) -> Result<bool> {
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    let style = Style::stderr();
    let prompt = format!("{} {}", style.stage(question), style.good(hint));
    loop {
        match read_answer(&prompt)?.to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => eprintln!("Please answer y or n."),
        }
    }
}

pub fn ask(question: &str, default: &str) -> Result<String> {
    let style = Style::stderr();
    let prompt = if default.is_empty() {
        format!("{}:", style.stage(question))
    } else {
        format!(
            "{} {}",
            style.stage(question),
            style.good(&format!("[{default}]:"))
        )
    };
    let answer = read_answer(&prompt)?;
    Ok(if answer.is_empty() {
        default.to_string()
    } else {
        answer
    })
}

pub fn pick(question: &str, defaults: &[bool]) -> Result<Vec<bool>> {
    eprintln!(
        "{}",
        Style::stderr().dim("Examples: 1 3-5 (only these), ^4 (all but 4), none")
    );
    loop {
        let answer = ask(question, &format_picks(defaults))?;
        match parse_picks(&answer, defaults.len()) {
            Ok(flags) => return Ok(flags),
            Err(e) => eprintln!("{e}"),
        }
    }
}

fn parse_picks(text: &str, rows: usize) -> Result<Vec<bool>> {
    let text = text.replace(',', " ");
    let words: Vec<&str> = text.split_whitespace().collect();
    match words[..] {
        ["none"] => return Ok(vec![false; rows]),
        ["all"] => return Ok(vec![true; rows]),
        _ => {}
    }
    let mut keep = vec![false; rows];
    let mut drop = vec![false; rows];
    for word in &words {
        let (target, range) = match word.strip_prefix('^') {
            Some(rest) => (&mut drop, rest),
            None => (&mut keep, *word),
        };
        let (from, to) = range.split_once('-').unwrap_or((range, range));
        match (from.parse::<usize>(), to.parse::<usize>()) {
            (Ok(from), Ok(to)) if 1 <= from && from <= to && to <= rows => {
                target[from - 1..to].fill(true);
            }
            _ => bail!("{word:?} is not a number or range between 1 and {rows}"),
        }
    }
    let all = !words.is_empty() && words.iter().all(|w| w.starts_with('^'));
    Ok((0..rows).map(|i| (all || keep[i]) && !drop[i]).collect())
}

fn format_picks(flags: &[bool]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < flags.len() {
        if !flags[i] {
            i += 1;
            continue;
        }
        let start = i;
        while i < flags.len() && flags[i] {
            i += 1;
        }
        parts.push(match i - start {
            1 => format!("{i}"),
            _ => format!("{}-{i}", start + 1),
        });
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(" ")
    }
}

/// Progress by bytes, so one large file does not look stuck.
pub struct Progress {
    total: u64,
    /// Bytes of finished items.
    before: u64,
    /// Expected and handled bytes of the current item.
    size: u64,
    done: u64,
    label: String,
    drawn: Option<Instant>,
    active: bool,
}

impl Progress {
    pub fn new(total: u64) -> Self {
        let dumb = std::env::var_os("TERM").is_some_and(|t| t == "dumb");
        Progress {
            total,
            before: 0,
            size: 0,
            done: 0,
            label: String::new(),
            drawn: None,
            active: std::io::stderr().is_terminal() && !dumb,
        }
    }
    /// Starts the next item. Sizes are estimates; the previous item now counts in full.
    pub fn item(&mut self, label: &str, size: u64) {
        self.before += self.size;
        self.size = size;
        self.done = 0;
        self.label = label.to_string();
        self.draw();
    }
    pub fn advance(&mut self, bytes: u64) {
        self.done += bytes;
        self.draw();
    }
    fn position(&self) -> u64 {
        self.before + self.done.min(self.size)
    }
    fn draw(&mut self) {
        let recent = |t: Instant| t.elapsed() < Duration::from_millis(80);
        if !self.active || self.drawn.is_some_and(recent) {
            return;
        }
        self.drawn = Some(Instant::now());
        let line = progress_line(self.position(), self.total, &self.label, Style::stderr());
        eprint!("\r{line}\x1b[K");
        let _ = std::io::stderr().flush();
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.drawn.is_some() {
            eprint!("\r\x1b[K");
            let _ = std::io::stderr().flush();
        }
    }
}

fn progress_line(done: u64, total: u64, label: &str, style: Style) -> String {
    const BAR: u64 = 20;
    let total = total.max(done).max(1);
    let filled = done * BAR / total;
    let count = format!("({} of {})", human_size(done), human_size(total));
    format!(
        "{} {} [{}{}] {}",
        style.paint("1;34", &count),
        style.path(&fit(label, 78 - BAR as usize - 9 - count.len())),
        style.good(&"#".repeat(filled as usize)),
        style.dim(&"-".repeat((BAR - filled) as usize)),
        style.bold(&format!("{:>3}%", done * 100 / total))
    )
}

pub fn short_path(path: &Path) -> String {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    match home.and_then(|h| path.strip_prefix(h).ok().map(Path::to_path_buf)) {
        Some(rel) if rel.as_os_str().is_empty() => "~".to_string(),
        Some(rel) => format!("~/{}", rel.display()),
        None => path.display().to_string(),
    }
}

/// Pads to `width`; longer text loses its start, since the end of a path identifies it.
pub fn fit(text: &str, width: usize) -> String {
    let n = text.chars().count();
    if n <= width {
        return format!("{text}{}", " ".repeat(width - n));
    }
    let tail: String = text.chars().skip(n + 1 - width).collect();
    format!("…{tail}")
}

/// Discovery records a missing branch as text in parentheses.
pub fn branch_label(branch: &str) -> &str {
    if branch.starts_with('(') {
        "no branch"
    } else {
        branch
    }
}

/// Drops a password or token embedded in a URL. For HTTP the user name goes too, since a token
/// is often used as one; elsewhere it stays, because `ssh://git@host` needs it.
pub fn safe_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let host_end = rest.find('/').unwrap_or(rest.len());
    let Some(at) = rest[..host_end].rfind('@') else {
        return url.to_string();
    };
    let (login, host) = (&rest[..at], &rest[at + 1..]);
    let user = login.split(':').next().unwrap_or("");
    if scheme.to_ascii_lowercase().starts_with("http") || user.is_empty() {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{user}@{host}")
    }
}

pub fn first_few(names: &[&str], max: usize) -> String {
    let mut out = names[..names.len().min(max)].join(", ");
    if names.len() > max {
        out.push_str(&format!(", +{}", names.len() - max));
    }
    out
}

pub fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_lose_their_credentials() {
        assert_eq!(safe_url("https://bob:tok@h.com/a@b"), "https://h.com/a@b");
        assert_eq!(safe_url("https://h.com/a"), "https://h.com/a");
        assert_eq!(safe_url("HTTPS://tok@h.com/a"), "HTTPS://h.com/a");
        assert_eq!(safe_url("https://b:p@ss@h.com/a"), "https://h.com/a");
        assert_eq!(safe_url("git@h.com:a/b"), "git@h.com:a/b");
        assert_eq!(safe_url("ssh://git@h.com/a"), "ssh://git@h.com/a");
        assert_eq!(safe_url("ssh://git:pw@h.com/a"), "ssh://git@h.com/a");
    }

    #[test]
    fn text_helpers() {
        assert_eq!(fit("ab", 4), "ab  ");
        assert_eq!(fit("abcdef", 4), "…def");
        assert_eq!(first_few(&["a", "b", "c"], 2), "a, b, +1");
        let plain = Style { color: false };
        assert_eq!(plain.stage("Scanning"), ":: Scanning");
        assert_eq!(plain.warning("x"), "warning: x");
        assert!(plain.table_head().len() <= 80);
        assert_eq!(
            plain.row(Some(5), "Env files", 13, "1.0 KiB", "x"),
            "  5  Env files          13    1.0 KiB  x"
        );
        let colored = Style { color: true }.row(None, "Env files", 13, "", "");
        assert!(colored.contains("\x1b[1;36m    13\x1b[0m"));
    }

    #[test]
    fn rows_are_picked_by_number() {
        let picks = |t: &str| parse_picks(t, 5).map(|f| format_picks(&f)).ok();
        for (typed, want) in [
            ("1 3-5", "1 3-5"),
            ("1,2", "1-2"),
            ("^4", "1-3 5"),
            ("1-4 ^2", "1 3-4"),
            ("all", "1-5"),
            ("none", "none"),
        ] {
            assert_eq!(picks(typed).as_deref(), Some(want), "{typed}");
        }
        for bad in ["0", "6", "3-1", "x", "1-", "-"] {
            assert_eq!(picks(bad), None, "{bad}");
        }
    }

    #[test]
    fn progress_counts_bytes_and_fits_the_terminal() {
        let plain = Style { color: false };
        let line = progress_line(1 << 30, 4 << 30, &"x".repeat(200), plain);
        assert!(line.starts_with("(1.0 GiB of 4.0 GiB) "), "{line}");
        assert!(line.ends_with("[#####---------------]  25%"), "{line}");
        assert!(line.chars().count() <= 79, "{}", line.chars().count());
        assert!(progress_line(0, 0, "a", plain).ends_with("  0%"));

        let mut p = Progress::new(100);
        p.item("big", 90);
        p.advance(45);
        assert_eq!(p.position(), 45);
        p.advance(500);
        assert_eq!(p.position(), 90, "never more than the item");
        p.item("small", 10);
        assert_eq!(p.position(), 90);
    }
}
