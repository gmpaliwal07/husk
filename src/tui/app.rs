//! Interface state and key handling. No drawing and no I/O, so it can be tested directly.

use std::cmp::Reverse;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::ListState;

use super::Found;
use crate::discovery::{human_size, AssetCatalog, GitRepoEntry, LocalBranch, OtherFiles};
use crate::ui::{plural, short_path};

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Rescan,
    Backup,
}

pub struct LastBackup {
    pub created: String,
    pub signed_by_you: bool,
}

#[derive(Default)]
pub struct Summary {
    pub commits: u64,
    pub stashes: u64,
    pub modified: u64,
    pub without_remote: u64,
    pub problem: Option<String>,
    pub notices: Vec<String>,
    pub other: u64,
}

pub struct Item {
    pub label: String,
    pub note: String,
    pub size: Option<u64>,
    pub picked: bool,
    pub facts: Vec<(&'static str, String)>,
    pub branches: Vec<LocalBranch>,
}

pub struct Group {
    pub name: &'static str,
    pub sensitive: bool,
    pub open: bool,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Group(usize),
    Item(usize, usize),
}

pub enum Scan {
    Running(Instant),
    Done(Duration),
    Failed(String),
}

pub struct App {
    pub scan: Scan,
    pub backup: Option<(String, Option<LastBackup>)>,
    pub groups: Vec<Group>,
    pub summary: Summary,
    pub list: ListState,
    pub search: String,
    pub searching: bool,
    pub help: bool,
    pub asking: bool,
    pub message: Option<String>,
    catalog: Option<AssetCatalog>,
    has_keys: bool,
}

impl App {
    pub fn new(has_keys: bool) -> Self {
        App {
            scan: Scan::Running(Instant::now()),
            backup: None,
            groups: Vec::new(),
            summary: Summary::default(),
            list: ListState::default().with_selected(Some(0)),
            search: String::new(),
            searching: false,
            help: false,
            asking: false,
            message: None,
            catalog: None,
            has_keys,
        }
    }

    pub fn receive(&mut self, found: Found) {
        match found {
            Found::Backup { folder, newest } => self.backup = Some((folder, newest)),
            Found::Failed(why) => self.scan = Scan::Failed(why),
            Found::Catalog(mut catalog) => {
                // Sorted here, not in `groups`: ticks map back to the catalog by position.
                catalog
                    .git_repos
                    .sort_by_key(|r| (r.optional.is_some(), !r.has_unsaved_work()));
                if let Scan::Running(started) = self.scan {
                    self.scan = Scan::Done(started.elapsed());
                }
                self.groups = groups(&catalog);
                self.summary = summary(&catalog);
                self.groups[0].open = true;
                self.catalog = Some(*catalog);
                self.list.select(Some(0));
            }
        }
    }

    pub fn rows(&self) -> Vec<Row> {
        let needle = self.search.to_lowercase();
        let mut rows = Vec::new();
        for (g, group) in self.groups.iter().enumerate() {
            let hits: Vec<usize> = (0..group.items.len())
                .filter(|&i| group.items[i].label.to_lowercase().contains(&needle))
                .collect();
            if !needle.is_empty() && hits.is_empty() {
                continue;
            }
            rows.push(Row::Group(g));
            if group.open || !needle.is_empty() {
                rows.extend(hits.into_iter().map(|i| Row::Item(g, i)));
            }
        }
        rows
    }

    pub fn current(&self) -> Option<Row> {
        self.rows().get(self.list.selected()?).copied()
    }

    pub fn picked(&self) -> usize {
        let items = self.groups.iter().flat_map(|g| &g.items);
        items.filter(|i| i.picked).count()
    }

    pub fn on_key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return match key.code {
                KeyCode::Char('c') => Action::Quit,
                _ => Action::None,
            };
        }
        self.message = None;
        if self.asking {
            match key.code {
                KeyCode::Char('y') => return Action::Backup,
                KeyCode::Char('n') | KeyCode::Char('q') | KeyCode::Esc => self.asking = false,
                _ => {}
            }
            return Action::None;
        }
        if self.help {
            self.help = !matches!(key.code, KeyCode::Char('?' | 'q') | KeyCode::Esc);
            return Action::None;
        }
        if self.searching {
            self.search_key(key.code);
            return Action::None;
        }
        match key.code {
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('/') => self.searching = true,
            KeyCode::Char('r') if !matches!(self.scan, Scan::Running(_)) => {
                *self = App::new(self.has_keys);
                return Action::Rescan;
            }
            KeyCode::Char('b') => self.ask_backup(),
            code => self.list_key(code),
        }
        Action::None
    }

    fn ask_backup(&mut self) {
        self.message = match () {
            _ if self.catalog.is_none() => {
                Some("Still scanning. Try again when it finishes.".into())
            }
            _ if !self.has_keys => Some("You have no keys yet. Quit and run: husk keygen".into()),
            _ if self.picked() == 0 => Some("Nothing is selected.".into()),
            _ => {
                self.asking = true;
                None
            }
        };
    }

    fn search_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Enter => self.searching = false,
            KeyCode::Esc => {
                self.searching = false;
                self.search.clear();
            }
            KeyCode::Backspace => {
                self.search.pop();
            }
            KeyCode::Char(c) => self.search.push(c),
            _ => {}
        }
        self.list.select(Some(0));
    }

    fn list_key(&mut self, code: KeyCode) {
        let rows = self.rows();
        if rows.is_empty() {
            if code == KeyCode::Esc {
                self.search.clear();
            }
            return;
        }
        let last = rows.len() - 1;
        let at = self.list.selected().unwrap_or(0).min(last);
        let mut to = at;
        match code {
            KeyCode::Down | KeyCode::Char('j') => to = (at + 1).min(last),
            KeyCode::Up | KeyCode::Char('k') => to = at.saturating_sub(1),
            KeyCode::PageDown => to = (at + 10).min(last),
            KeyCode::PageUp => to = at.saturating_sub(10),
            KeyCode::Home | KeyCode::Char('g') => to = 0,
            KeyCode::End | KeyCode::Char('G') => to = last,
            KeyCode::Enter => {
                if let Row::Group(g) = rows[at] {
                    self.groups[g].open = !self.groups[g].open;
                }
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if let Row::Group(g) = rows[at] {
                    self.groups[g].open = true;
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                let (Row::Group(g) | Row::Item(g, _)) = rows[at];
                self.groups[g].open = false;
                let parent = |r: &Row| *r == Row::Group(g);
                to = self.rows().iter().position(parent).unwrap_or(0);
            }
            KeyCode::Char(' ') => match rows[at] {
                Row::Item(g, i) => {
                    let item = &mut self.groups[g].items[i];
                    item.picked = !item.picked;
                }
                // Only what is visible: with a search active, that is the matches.
                Row::Group(g) => {
                    let needle = self.search.to_lowercase();
                    let shown = |i: &&mut Item| i.label.to_lowercase().contains(&needle);
                    let items = &mut self.groups[g].items;
                    let all = items.iter_mut().filter(shown).all(|i| i.picked);
                    items.iter_mut().filter(shown).for_each(|i| i.picked = !all);
                }
            },
            KeyCode::Esc => {
                self.search.clear();
                to = 0;
            }
            _ => {}
        }
        self.list.select(Some(to));
    }

    pub fn take_picks(&mut self) -> Option<(AssetCatalog, Vec<PathBuf>)> {
        let mut c = self.catalog.take()?;
        let ticks = |g: usize| {
            let ticks: Vec<bool> = self.groups[g].items.iter().map(|i| i.picked).collect();
            ticks.into_iter()
        };
        fn keep<T>(list: &mut Vec<T>, mut ticks: impl Iterator<Item = bool>) {
            list.retain(|_| ticks.next().unwrap_or(false));
        }
        let left_out = c
            .env_files
            .iter()
            .zip(ticks(ENV))
            .filter(|(_, on)| !on)
            .map(|(f, _)| f.path.clone())
            .collect();
        keep(&mut c.git_repos, ticks(0));
        keep(&mut c.env_files, ticks(ENV));
        keep(&mut c.docker_compose, ticks(2));
        keep(&mut c.dotfiles, ticks(3));
        keep(&mut c.software, ticks(4));
        keep(&mut c.packages.packages, ticks(5));
        keep(&mut c.other, ticks(OTHER));
        c.packages.explicit_count = c.packages.packages.len();
        Some((c, left_out))
    }
}

const ENV: usize = 1;
const OTHER: usize = 6;

/// Order matters: `take_picks` maps groups back to the catalog by position.
fn groups(c: &AssetCatalog) -> Vec<Group> {
    let group = |name, sensitive, items| Group {
        name,
        sensitive,
        open: false,
        items,
    };
    let file = |path: &std::path::Path, size: Option<u64>, found_by: &str| Item {
        label: short_path(path),
        note: String::new(),
        size,
        picked: true,
        facts: vec![
            ("Path", path.display().to_string()),
            ("Found by", found_by.to_string()),
        ],
        branches: Vec::new(),
    };
    let repos = c.git_repos.iter().map(|r| {
        let mut notes = Vec::new();
        let mut facts = Vec::new();
        if r.has_uncommitted_changes {
            facts.push(("Uncommitted", human_size(r.size_bytes)));
        }
        if r.local_commits > 0 {
            notes.push(plural(r.local_commits, "commit", "commits"));
        }
        if r.stashes > 0 {
            notes.push(plural(r.stashes as u64, "stash", "stashes"));
            facts.push(("Stashes", r.stashes.to_string()));
        }
        if r.has_uncommitted_changes {
            notes.push("modified".into());
        }
        let remote = r.remote_url.clone();
        facts.push((
            "Remote",
            remote.unwrap_or_else(|| "none, saving everything".into()),
        ));
        if let Some(main) = &r.worktree_of {
            notes.push("worktree".into());
            facts.push(("Worktree of", short_path(main)));
        }
        if r.url_had_login {
            facts.push(("Login in URL", "will not be saved".into()));
        }
        if let Some(why) = r.optional {
            notes.push("not ticked".into());
            facts.push(("Left out", why.reason().into()));
        }
        let mut branches = r.branches.clone();
        branches.sort_by_key(|b| (!b.current, Reverse(b.local_commits)));
        Item {
            label: short_path(&r.path),
            note: notes.join(", "),
            size: r.has_uncommitted_changes.then_some(r.size_bytes),
            picked: r.optional.is_none(),
            facts,
            branches,
        }
    });
    let query = match c.packages.manager.as_str() {
        "pacman" => "pacman -Qeq (installed explicitly)",
        "apt" => "apt-mark showmanual",
        _ => "unknown",
    };
    vec![
        group("Git repos", false, repos.collect()),
        group(
            "Env files",
            true,
            c.env_files
                .iter()
                .map(|f| file(&f.path, Some(f.size_bytes), "file name"))
                .collect(),
        ),
        group(
            "Compose files",
            false,
            c.docker_compose
                .iter()
                .map(|p| file(p, None, "file name"))
                .collect(),
        ),
        group(
            "Dotfiles",
            false,
            c.dotfiles
                .iter()
                .map(|d| file(&d.path, Some(d.size_bytes), "known path, or your config"))
                .collect(),
        ),
        group(
            "App settings",
            false,
            c.software
                .iter()
                .map(|s| Item {
                    label: s.name.clone(),
                    note: String::new(),
                    size: None,
                    picked: s.default_enabled,
                    facts: vec![
                        ("Handler", s.id.clone()),
                        ("Found by", "its program or settings".into()),
                    ],
                    branches: Vec::new(),
                })
                .collect(),
        ),
        group(
            "Packages",
            false,
            c.packages
                .packages
                .iter()
                .map(|p| Item {
                    label: p.clone(),
                    note: String::new(),
                    size: None,
                    picked: true,
                    facts: vec![("Found by", query.into())],
                    branches: Vec::new(),
                })
                .collect(),
        ),
        group(
            "Other files",
            true,
            c.other
                .iter()
                .map(|o| {
                    let files = plural(o.scan.files.len() as u64, "file", "files");
                    Item {
                        label: short_path(&o.scan.folder),
                        note: if o.ignored_by_git {
                            "ignored by Git".into()
                        } else {
                            files.clone()
                        },
                        size: Some(o.scan.total_bytes),
                        picked: false,
                        facts: vec![("Files", files), ("What", other_kind(o).into())],
                        branches: Vec::new(),
                    }
                })
                .collect(),
        ),
    ]
}

fn other_kind(o: &OtherFiles) -> &'static str {
    if o.ignored_by_git {
        "ignored by Git, not in its repo"
    } else {
        "outside every Git repo"
    }
}

fn summary(c: &AssetCatalog) -> Summary {
    let count = |f: fn(&&GitRepoEntry) -> bool| c.git_repos.iter().filter(f).count() as u64;
    Summary {
        commits: c.git_repos.iter().map(|r| r.local_commits).sum(),
        stashes: c.git_repos.iter().map(|r| r.stashes as u64).sum(),
        modified: count(|r| r.has_uncommitted_changes),
        without_remote: count(|r| r.remote_url.is_none()),
        problem: c
            .packages
            .error
            .as_ref()
            .map(|e| format!("Package list unavailable: {e}")),
        notices: c.notices.clone(),
        other: c.other.iter().map(|o| o.scan.total_bytes).sum(),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::discovery::{DotfileEntry, FileEntry, PackageSummary};

    pub fn sample() -> App {
        let repo = |name: &str| GitRepoEntry {
            path: format!("/srv/{name}").into(),
            branch: "main".into(),
            has_uncommitted_changes: true,
            remote_url: None,
            url_had_login: false,
            remote_name: None,
            local_commits: 2,
            branches: [("main", 0), ("login", 2)]
                .map(|(name, n)| LocalBranch {
                    name: name.into(),
                    current: name == "main",
                    local_commits: Some(n),
                })
                .to_vec(),
            stashes: 1,
            common_dir: None,
            worktree_of: None,
            size_bytes: 2048,
            duplicate_of: vec![],
            optional: None,
        };
        let mut app = App::new(true);
        app.receive(Found::Catalog(Box::new(AssetCatalog {
            packages: PackageSummary {
                manager: "pacman".into(),
                explicit_count: 2,
                packages: vec!["git".into(), "ripgrep".into()],
                error: None,
            },
            dotfiles: vec![DotfileEntry {
                path: "/srv/.bashrc".into(),
                size_bytes: 10,
            }],
            git_repos: vec![repo("api"), repo("website")],
            docker_compose: vec![],
            env_files: vec![FileEntry {
                path: "/srv/api/.env".into(),
                size_bytes: 5,
            }],
            software: vec![],
            other: vec![OtherFiles {
                scan: crate::scan::folder_scan(
                    "/srv/Documents".into(),
                    vec![crate::personal::ScanFile {
                        rel: "thesis.odt".into(),
                        size_bytes: 2048,
                    }],
                ),
                ignored_by_git: false,
            }],
            notices: vec!["/srv/nas is a network drive and was not checked".into()],
        })));
        app
    }

    pub fn press(app: &mut App, keys: &str) -> Action {
        let mut last = Action::None;
        for c in keys.chars() {
            let code = match c {
                '\n' => KeyCode::Enter,
                '\x1b' => KeyCode::Esc,
                c => KeyCode::Char(c),
            };
            last = app.on_key(KeyEvent::from(code));
        }
        last
    }

    #[test]
    fn unticked_items_are_left_out_of_the_backup() {
        let mut app = sample();
        // Repos start open. Untick "website", then every env file.
        press(&mut app, "jj j ");
        assert_eq!(app.current(), Some(Row::Group(1)));
        assert_eq!(press(&mut app, "b"), Action::None);
        assert_eq!(press(&mut app, "y"), Action::Backup);
        let (c, left_out) = app.take_picks().unwrap();
        assert_eq!(c.git_repos.len(), 1);
        assert!(c.git_repos[0].path.ends_with("api"));
        assert!(c.env_files.is_empty());
        assert_eq!(left_out, [PathBuf::from("/srv/api/.env")]);
        assert_eq!(c.packages.packages.len(), 2);
        assert!(c.other.is_empty(), "never saved unless ticked");
    }

    #[test]
    fn optional_things_start_unticked_and_can_be_ticked() {
        let mut app = sample();
        let mut catalog = app.catalog.take().unwrap();
        catalog.git_repos[0].optional = Some(crate::scan::Optional::OtherDrive);
        app.receive(Found::Catalog(Box::new(catalog)));
        assert_eq!(app.groups[0].items[1].label, "/srv/api");
        assert!(!app.groups[0].items[1].picked);
        press(&mut app, "jj G ");
        let (c, _) = app.take_picks().unwrap();
        assert_eq!((c.git_repos.len(), c.other.len()), (2, 1));
    }

    #[test]
    fn search_filters_and_group_toggle_only_touches_matches() {
        let mut app = sample();
        press(&mut app, "/RIP\n");
        assert_eq!(app.rows(), [Row::Group(5), Row::Item(5, 1)]);
        press(&mut app, " ");
        assert!(app.groups[5].items[0].picked && !app.groups[5].items[1].picked);
        press(&mut app, "\x1b");
        assert_eq!(app.rows().len(), 9);
        press(&mut app, "/zzz\nj ");
        assert!(app.rows().is_empty());
        press(&mut app, "\x1b");
        assert_eq!(app.rows().len(), 9);
    }

    #[test]
    fn repos_with_unsaved_work_come_first_and_ticks_still_match() {
        let mut app = sample();
        let mut catalog = app.catalog.take().unwrap();
        let first = &mut catalog.git_repos[0];
        (first.has_uncommitted_changes, first.local_commits) = (false, 0);
        first.stashes = 0;
        first.remote_url = Some("https://example.invalid/api".into());
        app.receive(Found::Catalog(Box::new(catalog)));
        assert_eq!(app.groups[0].items[0].label, "/srv/website");
        press(&mut app, "j ");
        let (c, _) = app.take_picks().unwrap();
        assert!(c.git_repos.len() == 1 && c.git_repos[0].path.ends_with("api"));
    }

    #[test]
    fn keys_do_not_leak_through_dialogs() {
        let mut app = sample();
        assert_eq!(press(&mut app, "/q"), Action::None, "typing in search");
        assert_eq!(press(&mut app, "\x1b?q"), Action::None, "q closes help");
        assert!(!app.help);
        assert_eq!(
            press(&mut app, "b\n"),
            Action::None,
            "Enter does not confirm"
        );
        assert!(app.asking);
        assert_eq!(press(&mut app, "n"), Action::None);
        assert_eq!(press(&mut app, "q"), Action::Quit);
    }

    #[test]
    fn backup_is_refused_until_it_can_work() {
        let mut app = App::new(false);
        press(&mut app, "b");
        assert!(app.message.as_deref().unwrap().contains("scanning"));
        let mut app = sample();
        app.has_keys = false;
        press(&mut app, "b");
        assert!(app.message.as_deref().unwrap().contains("keygen"));
        assert!(!app.asking);
    }
}
