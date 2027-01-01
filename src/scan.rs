//! Finds every Git repo, project file and other file, wherever it is. Reads names and sizes only.
//!
//! Location never decides whether something is found. What a backup will not include by default
//! is still returned, so the user can be shown it.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::Excludes;
use crate::personal::{FolderScan, ScanFile};

/// Hidden folders in the home folder where people keep their own repos.
const OWN_HIDDEN: [&str; 3] = [".config", ".dotfiles", ".local/share/chezmoi"];

/// Never entered: they hold copies, and can be huge.
const NEVER_ENTER: [&str; 4] = [".git", "node_modules", "__pycache__", ".Trash"];
const NEVER_ENTER_IN_HOME: [&str; 5] = [
    ".cache",
    ".local/share/Trash",
    ".cargo/git",
    ".cargo/registry",
    ".codex/.tmp",
];

/// Filled by package managers.
const TOOL_FOLDERS_IN_HOME: [&str; 2] = ["go/pkg", "snap"];

pub const COMPOSE_NAMES: [&str; 4] = [
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

const LOCAL_FILESYSTEMS: [&str; 15] = [
    "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "zfs", "jfs", "bcachefs", "reiserfs", "ntfs",
    "ntfs3", "fuseblk", "exfat", "vfat",
];

const SYSTEM_FOLDERS: [&str; 16] = [
    "/boot", "/efi", "/usr", "/var", "/etc", "/root", "/nix", "/tmp", "/snap", "/proc", "/sys",
    "/dev", "/bin", "/sbin", "/lib", "/lib64",
];

/// Other drives are looked at briefly: they can hold millions of files.
const DRIVE_DEPTH: usize = 6;
const DRIVE_TIME: Duration = Duration::from_secs(10);

/// Why something found is not part of a backup unless the user picks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Optional {
    ToolFolder,
    OtherDrive,
}

impl Optional {
    pub fn reason(self) -> &'static str {
        match self {
            Optional::ToolFolder => "in an app's or tool's own folder",
            Optional::OtherDrive => "on another drive",
        }
    }
}

#[derive(Debug, Default)]
pub struct Scan {
    pub repos: Vec<(PathBuf, Option<Optional>)>,
    pub compose: Vec<PathBuf>,
    pub env_files: Vec<PathBuf>,
    /// Files outside every repo, by top-level folder.
    pub loose: Vec<FolderScan>,
    /// Places that could not be checked, in words.
    pub notices: Vec<String>,
}

pub struct Options<'a> {
    pub extra_roots: &'a [PathBuf],
    pub exclude_repos: &'a [PathBuf],
    pub excludes: &'a Excludes,
    /// Folders an app's entry already saves whole, such as the memories of Codex, a Git repo.
    pub saved_by_apps: &'a [PathBuf],
}

pub fn scan(home: &Path, opts: &Options) -> Scan {
    let mounts = fs::read("/proc/self/mountinfo").map_or_else(|_| Vec::new(), |t| mounts(&t));
    scan_with_mounts(home, opts, &mounts)
}

fn scan_with_mounts(home: &Path, opts: &Options, mounts: &[Mount]) -> Scan {
    let mut w = Walker {
        home,
        opts,
        remote: mounts
            .iter()
            .filter(|m| !m.local && m.path.starts_with(home) && m.path != home)
            .map(|m| m.path.as_path())
            .collect(),
        roots: HashSet::new(),
        links: Vec::new(),
        loose: BTreeMap::new(),
        unreadable: Vec::new(),
        out: Scan::default(),
    };

    // Named by the user, so first: whatever they contain counts as chosen.
    for root in opts.extra_roots {
        w.root(root, None, usize::MAX, None);
    }
    w.home_folder();
    // Links that lead out of the home folder. The list grows if those contain links too.
    let mut next = 0;
    while next < w.links.len() {
        let target = w.links[next].clone();
        next += 1;
        w.root(&target, None, usize::MAX, None);
    }
    for m in mounts
        .iter()
        .filter(|m| m.local && is_extra_drive(&m.path, home))
    {
        let deadline = Instant::now() + DRIVE_TIME;
        w.root(
            &m.path,
            Some(Optional::OtherDrive),
            DRIVE_DEPTH,
            Some(deadline),
        );
    }
    w.finish()
}

#[derive(Clone)]
struct Place {
    optional: Option<Optional>,
    in_repo: bool,
    /// Which entry of `loose` this belongs to. None: files here are not counted.
    top: Option<PathBuf>,
    depth: usize,
}

struct Walker<'a> {
    home: &'a Path,
    opts: &'a Options<'a>,
    remote: HashSet<&'a Path>,
    roots: HashSet<PathBuf>,
    links: Vec<PathBuf>,
    loose: BTreeMap<PathBuf, Vec<ScanFile>>,
    unreadable: Vec<PathBuf>,
    out: Scan,
}

impl Walker<'_> {
    fn root(
        &mut self,
        root: &Path,
        optional: Option<Optional>,
        max_depth: usize,
        deadline: Option<Instant>,
    ) {
        let real = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if !real.is_dir() || self.roots.iter().any(|r| real.starts_with(r)) {
            return;
        }
        self.roots.insert(real);
        let place = Place {
            optional,
            in_repo: root.ancestors().skip(1).any(is_repo),
            top: optional.is_none().then(|| root.to_path_buf()),
            depth: 0,
        };
        self.walk(root.to_path_buf(), place, max_depth, deadline);
    }

    fn home_folder(&mut self) {
        let real = fs::canonicalize(self.home).unwrap_or_else(|_| self.home.to_path_buf());
        if self.roots.contains(&real) {
            return;
        }
        let place = Place {
            optional: None,
            in_repo: false,
            top: Some(self.home.to_path_buf()),
            depth: 0,
        };
        self.walk(self.home.to_path_buf(), place, usize::MAX, None);
        self.roots.insert(real);
    }

    fn walk(&mut self, root: PathBuf, place: Place, max_depth: usize, deadline: Option<Instant>) {
        let mut queue = vec![(root.clone(), place)];
        while let Some((dir, place)) = queue.pop() {
            if deadline.is_some_and(|d| Instant::now() > d) {
                self.out.notices.push(format!(
                    "{} is large and was only partly checked",
                    crate::ui::short_path(&root)
                ));
                return;
            }
            let depth = place.depth;
            let folders = self.folder(&dir, place);
            if depth < max_depth {
                queue.extend(folders);
            }
        }
    }

    /// Records what is directly in `dir` and returns the folders to look in next.
    fn folder(&mut self, dir: &Path, mut place: Place) -> Vec<(PathBuf, Place)> {
        if self.opts.exclude_repos.iter().any(|x| dir.starts_with(x)) {
            return Vec::new();
        }
        let entries: Vec<fs::DirEntry> = match fs::read_dir(dir) {
            Ok(entries) => entries.filter_map(Result::ok).collect(),
            Err(_) => {
                self.unreadable.push(dir.to_path_buf());
                return Vec::new();
            }
        };
        let names: HashSet<OsString> = entries.iter().map(|e| e.file_name()).collect();
        let has = |name: &str| names.contains(OsStr::new(name));
        let at_home = dir == self.home;

        if has("CACHEDIR.TAG") || has("pyvenv.cfg") {
            place = tool(place);
        }
        if has(".git") {
            if is_repo(dir) {
                let by_app = |a: &PathBuf| dir.starts_with(a);
                if place.optional.is_none() || !self.opts.saved_by_apps.iter().any(by_app) {
                    self.out.repos.push((dir.to_path_buf(), place.optional));
                }
                place.in_repo = true;
            } else if place.optional.is_none() {
                self.out.notices.push(format!(
                    "{} has a damaged .git and is treated as an ordinary folder",
                    crate::ui::short_path(dir)
                ));
            }
        } else if has("HEAD") && has("objects") && has("refs") {
            let own = place.optional.is_none() || dir.parent() == Some(self.home);
            if own && !place.in_repo {
                self.out.notices.push(format!(
                    "{} is a bare Git repo; it is only saved as ordinary files",
                    crate::ui::short_path(dir)
                ));
            }
        }

        let rust_or_java = has("Cargo.toml") || has("pom.xml");
        let vendored = has("go.mod") || has("composer.json") || has("Gemfile");
        let mut folders = Vec::new();
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name();
            let Ok(kind) = entry.file_type() else {
                self.unreadable.push(path);
                continue;
            };
            if !kind.is_dir() {
                self.file(
                    &path,
                    &name.to_string_lossy(),
                    &place,
                    at_home,
                    kind.is_symlink(),
                );
                continue;
            }
            let name = name.to_string_lossy();
            if NEVER_ENTER.contains(&name.as_ref()) || self.roots.contains(&path) {
                continue;
            }
            if self.remote.contains(path.as_path()) {
                self.out.notices.push(format!(
                    "{} is a network or virtual drive and was not checked",
                    crate::ui::short_path(&path)
                ));
                continue;
            }
            let mut inside = place.clone();
            inside.depth += 1;
            let in_home = path.strip_prefix(self.home).ok().and_then(Path::to_str);
            if in_home.is_some_and(|p| NEVER_ENTER_IN_HOME.contains(&p)) {
                continue;
            }
            if in_home.is_some_and(|p| OWN_HIDDEN.contains(&p)) {
                inside.optional = None;
                inside.top = None;
            } else if (at_home && name.starts_with('.') && !place.in_repo)
                || in_home.is_some_and(|p| TOOL_FOLDERS_IN_HOME.contains(&p))
                || name == ".venv"
                || (name == "target" && rust_or_java)
                || (name == "vendor" && vendored)
            {
                inside = tool(inside);
            } else if at_home {
                inside.top = Some(path.clone());
            }
            folders.push((path, inside));
        }
        folders
    }

    fn file(&mut self, path: &Path, name: &str, place: &Place, at_home: bool, link: bool) {
        if place.optional.is_some() || (place.top.is_none() && !place.in_repo) {
            return;
        }
        if !link && (COMPOSE_NAMES.contains(&name) || crate::discovery::is_env_file(name)) {
            if COMPOSE_NAMES.contains(&name) {
                self.out.compose.push(path.to_path_buf());
            } else if !self.excluded(path) {
                self.out.env_files.push(path.to_path_buf());
            }
            return;
        }
        // Settings directly in the home folder are the dotfiles' business.
        if place.in_repo || (at_home && name.starts_with('.')) || self.excluded(path) {
            return;
        }
        let Some(top) = &place.top else { return };
        if link {
            self.follow_out_of_home(path);
        }
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() || link => {
                let rel = path.strip_prefix(top).unwrap_or(path).to_path_buf();
                let size_bytes = if link { 0 } else { m.len() };
                let files = self.loose.entry(top.clone()).or_default();
                files.push(ScanFile { rel, size_bytes });
            }
            Ok(_) => {}
            Err(_) => self.unreadable.push(path.to_path_buf()),
        }
    }

    fn excluded(&self, path: &Path) -> bool {
        let rel = path.strip_prefix(self.home).unwrap_or(path);
        self.opts.excludes.matches(rel, path)
    }

    fn follow_out_of_home(&mut self, link: &Path) {
        let Ok(target) = fs::canonicalize(link) else {
            return;
        };
        let real_home = fs::canonicalize(self.home).unwrap_or_else(|_| self.home.to_path_buf());
        let related = target.starts_with(&real_home) || real_home.starts_with(&target);
        if target.is_dir() && !related && !is_system(&target) {
            self.links.push(target);
        }
    }

    fn finish(mut self) -> Scan {
        if let Some(first) = self.unreadable.first() {
            self.out.notices.push(format!(
                "{} could not be read, such as {}",
                crate::ui::plural(self.unreadable.len() as u64, "place", "places"),
                crate::ui::short_path(first)
            ));
        }
        self.out.loose = self
            .loose
            .into_iter()
            .map(|(folder, files)| folder_scan(folder, files))
            .collect();
        self.out.repos.sort();
        self.out.repos.dedup_by(|a, b| a.0 == b.0);
        for list in [&mut self.out.compose, &mut self.out.env_files] {
            list.sort();
            list.dedup();
        }
        self.out
    }
}

pub fn folder_scan(folder: PathBuf, mut files: Vec<ScanFile>) -> FolderScan {
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    FolderScan {
        total_bytes: files.iter().map(|f| f.size_bytes).sum(),
        folder,
        files,
        repo_roots: Vec::new(),
        repo_bytes: 0,
        unreadable: 0,
    }
}

fn tool(place: Place) -> Place {
    Place {
        optional: place.optional.or(Some(Optional::ToolFolder)),
        top: None,
        ..place
    }
}

/// A `.git` folder, or the `.git` file of a worktree or submodule whose target still exists.
fn is_repo(dir: &Path) -> bool {
    let git = dir.join(".git");
    if git.is_dir() {
        return fs::symlink_metadata(git.join("HEAD")).is_ok();
    }
    let Ok(text) = fs::read(&git) else {
        return false;
    };
    text.strip_prefix(b"gitdir: ").is_some_and(|target| {
        dir.join(OsStr::from_bytes(target.trim_ascii_end()))
            .join("HEAD")
            .exists()
    })
}

fn is_system(path: &Path) -> bool {
    path == Path::new("/")
        || SYSTEM_FOLDERS.iter().any(|s| path.starts_with(s))
        || (path.starts_with("/run") && !path.starts_with("/run/media"))
}

fn is_extra_drive(path: &Path, home: &Path) -> bool {
    !is_system(path)
        && !path.starts_with("/home")
        && !path.starts_with(home)
        && !home.starts_with(path)
}

#[derive(Debug, PartialEq, Eq)]
struct Mount {
    path: PathBuf,
    local: bool,
}

/// Parses /proc/self/mountinfo; see proc(5).
fn mounts(text: &[u8]) -> Vec<Mount> {
    text.split(|b| *b == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|b| *b == b' ');
            let path = unescape(fields.nth(4)?);
            let kind = fields.skip_while(|f| *f != b"-").nth(1)?;
            Some(Mount {
                path,
                local: LOCAL_FILESYSTEMS.iter().any(|l| l.as_bytes() == kind),
            })
        })
        .collect()
}

/// Spaces and similar are written as octal, for example `\040`.
fn unescape(field: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&b, tail)) = rest.split_first() {
        let code = tail
            .get(..3)
            .filter(|_| b == b'\\')
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        out.push(code.unwrap_or(b));
        rest = if code.is_some() { &tail[3..] } else { tail };
    }
    PathBuf::from(OsString::from_vec(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        fn new(name: &str) -> Home {
            let root =
                std::env::temp_dir().join(format!("husk-scan-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("home")).unwrap();
            Home(fs::canonicalize(root).unwrap())
        }
        fn home(&self) -> PathBuf {
            self.0.join("home")
        }
        fn repo(&self, at: &str) {
            self.file(&format!("{at}/.git/HEAD"));
        }
        fn file(&self, at: &str) {
            let path = self.0.join(at);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "x").unwrap();
        }
        fn scan(&self, extra: &[&str], exclude: &[&str], mounts: &[Mount]) -> Scan {
            let full = |list: &[&str]| list.iter().map(|p| self.0.join(p)).collect::<Vec<_>>();
            let opts = Options {
                extra_roots: &full(extra),
                exclude_repos: &full(exclude),
                excludes: &Excludes::default(),
                saved_by_apps: &full(&["home/.ai/memories"]),
            };
            scan_with_mounts(&self.home(), &opts, mounts)
        }
        fn names(&self, paths: impl IntoIterator<Item = PathBuf>) -> Vec<String> {
            let rel = |p: PathBuf| p.strip_prefix(&self.0).unwrap().display().to_string();
            paths.into_iter().map(rel).collect()
        }
        fn repos(&self, s: &Scan, optional: Option<Optional>) -> Vec<String> {
            let hits = s.repos.iter().filter(|(_, o)| *o == optional);
            self.names(hits.map(|(p, _)| p.clone()))
        }
    }

    #[test]
    fn repos_are_found_wherever_they_are() {
        let h = Home::new("anywhere");
        let own = [
            "home/.config/nvim",
            "home/Downloads/sample",
            "home/a/b/c/d/e/f/g/deep",
            "home/app",
            "home/app/.tools/x/nested",
            "home/target/plain",
            "home/vendor/plain",
            "home/Work Stuff/client",
        ];
        for r in own {
            h.repo(r);
        }
        for r in [
            "home/.tool/plugin",
            "home/app/.venv/src/dep",
            "home/skip/me",
            "home/.ai/memories",
            "home/.cargo/git/checkouts/x",
        ] {
            h.repo(r);
        }
        h.repo("home/app/node_modules/dep");
        let s = h.scan(&[], &["home/skip"], &[]);
        let mut want = own.map(String::from).to_vec();
        want.sort();
        let mut got = h.repos(&s, None);
        got.sort();
        assert_eq!(got, want);
        assert_eq!(
            h.repos(&s, Some(Optional::ToolFolder)),
            ["home/.tool/plugin", "home/app/.venv/src/dep"]
        );
        let s = h.scan(&["home/.tool"], &["home/skip"], &[]);
        assert!(h.repos(&s, None).contains(&"home/.tool/plugin".to_string()));
    }

    #[test]
    fn every_other_file_is_accounted_for_once() {
        let h = Home::new("loose");
        h.repo("home/work/app");
        for f in [
            "home/notes.txt",
            "home/.bashrc",
            "home/work/plan.md",
            "home/work/.hidden/x",
            "home/work/.env",
            "home/work/app/.env",
            "home/work/app/src/main.rs",
            "home/work/app/deploy/compose.yml",
            "home/broken/.git/config",
            "home/broken/only-copy.txt",
        ] {
            h.file(f);
        }
        let s = h.scan(&[], &[], &[]);
        let loose = s
            .loose
            .iter()
            .flat_map(|l| l.files.iter().map(|f| l.folder.join(&f.rel)));
        assert_eq!(
            h.names(loose),
            [
                "home/notes.txt",
                "home/broken/only-copy.txt",
                "home/work/.hidden/x",
                "home/work/plan.md"
            ]
        );
        assert_eq!(
            h.names(s.env_files.clone()),
            ["home/work/.env", "home/work/app/.env"]
        );
        assert_eq!(
            h.names(s.compose.clone()),
            ["home/work/app/deploy/compose.yml"]
        );
        assert!(s.notices.iter().any(|n| n.contains("damaged .git")));
    }

    #[test]
    fn links_out_of_home_and_other_drives() {
        let h = Home::new("drives");
        // The test folder is under /tmp, which `is_system` would refuse to follow.
        if is_system(&h.0) {
            h.repo("disk/project");
            let s = h.scan(&["disk"], &[], &[]);
            assert_eq!(h.repos(&s, None), ["disk/project"]);
        }
        h.repo("home/net/x");
        std::os::unix::fs::symlink(h.home(), h.home().join("loop")).unwrap();
        let net = Mount {
            path: h.home().join("net"),
            local: false,
        };
        let s = h.scan(&[], &[], &[net]);
        assert!(s.repos.is_empty(), "{:?}", s.repos);
        assert!(s.notices.iter().any(|n| n.contains("network")));

        let home = Path::new("/home/a");
        for yes in ["/mnt/data", "/data", "/run/media/a/usb", "/srv"] {
            assert!(is_extra_drive(Path::new(yes), home), "{yes}");
        }
        for no in [
            "/",
            "/home",
            "/home/a/disk",
            "/boot/efi",
            "/var/log",
            "/run/user/1",
        ] {
            assert!(!is_extra_drive(Path::new(no), home), "{no}");
        }
    }

    #[test]
    fn mountinfo_is_parsed() {
        let text = b"36 25 8:1 / /mnt/my\\040disk rw,noatime shared:1 - ext4 /dev/sda1 rw\n\
                     37 25 0:50 / /home/a/nas rw - fuse.sshfs h:/ rw\n";
        let mount = |path: &str, local| Mount {
            path: path.into(),
            local,
        };
        assert_eq!(
            mounts(text),
            [mount("/mnt/my disk", true), mount("/home/a/nas", false)]
        );
    }
}
