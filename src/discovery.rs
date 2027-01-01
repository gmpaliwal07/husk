use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Serialize;
use walkdir::{DirEntry, WalkDir};

use crate::config::Excludes;
use crate::os_detect::OsInfo;
use crate::personal::{FolderScan, ScanFile};
use crate::scan::{self, Optional};

/// Left out of dotfile folders.
const DOTFILE_SKIP_DIRS: [&str; 4] = ["node_modules", ".venv", "__pycache__", ".git"];

/// Cap on entries visited when estimating a single directory's size.
const SIZE_ENTRY_CAP: usize = 100_000;

const KNOWN_DOTFILES: [&str; 11] = [
    ".bashrc",
    ".zshrc",
    ".gitconfig",
    ".config/git/config",
    ".config/git/ignore",
    ".config/git/attributes",
    ".ssh/config",
    ".config/nvim",
    ".config/fish",
    ".vimrc",
    ".tmux.conf",
];

/// Ignored files under these names can be made again, so they are not offered.
const GENERATED: [&str; 30] = [
    "node_modules",
    "bower_components",
    "target",
    "vendor",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    ".parcel-cache",
    ".svelte-kit",
    ".vite",
    ".gradle",
    ".terraform",
    ".eggs",
    ".git",
    ".DS_Store",
    "tsconfig.tsbuildinfo",
    "next-env.d.ts",
    ".eslintcache",
];

#[derive(Debug)]
pub struct AssetCatalog {
    pub packages: PackageSummary,
    pub dotfiles: Vec<DotfileEntry>,
    pub git_repos: Vec<GitRepoEntry>,
    pub docker_compose: Vec<PathBuf>,
    pub env_files: Vec<FileEntry>,
    pub software: Vec<crate::apps::SoftwareFound>,
    /// Files nothing above covers. Not saved unless the user picks them.
    pub other: Vec<OtherFiles>,
    /// Places that could not be checked, in words.
    pub notices: Vec<String>,
}

#[derive(Debug)]
pub struct OtherFiles {
    pub scan: FolderScan,
    /// The folder is a repo and these are the files its Git ignores.
    pub ignored_by_git: bool,
}

#[derive(Debug, Serialize)]
pub struct PackageSummary {
    pub manager: String,
    pub explicit_count: usize,
    pub packages: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DotfileEntry {
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct GitRepoEntry {
    pub path: PathBuf,
    pub branch: String,
    pub has_uncommitted_changes: bool,
    /// Never contains a password or token; see `url_had_login`.
    pub remote_url: Option<String>,
    pub url_had_login: bool,
    pub remote_name: Option<String>,
    pub local_commits: u64,
    pub branches: Vec<LocalBranch>,
    pub stashes: usize,
    pub common_dir: Option<PathBuf>,
    /// Another listed checkout of the same repo, which carries its branches and stashes.
    pub worktree_of: Option<PathBuf>,
    pub size_bytes: u64,
    pub duplicate_of: Vec<PathBuf>,
    /// Set when this repo is only saved if the user picks it.
    pub optional: Option<Optional>,
}

impl GitRepoEntry {
    pub fn has_unsaved_work(&self) -> bool {
        self.has_uncommitted_changes
            || self.local_commits > 0
            || self.stashes > 0
            || self.remote_url.is_none()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalBranch {
    pub name: String,
    pub current: bool,
    pub local_commits: Option<u64>,
}

/// Path and size only;
#[derive(Debug, Serialize)]
pub struct FileEntry {
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Default)]
pub struct DiscoveryOptions {
    /// Folders to treat like the home folder.
    pub extra_roots: Vec<PathBuf>,
    pub exclude_repos: Vec<PathBuf>,
    /// Globs excluded from untracked-file and .env discovery.
    pub excludes: Excludes,
    pub extra_dotfiles: Vec<PathBuf>,
    pub skip_repos: bool,
}

/// Canonicalizes a path, falling back to the path itself if that fails.
fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn discover_assets(home: &Path, os: &OsInfo, opts: &DiscoveryOptions) -> AssetCatalog {
    let found = scan::scan(
        home,
        &scan::Options {
            extra_roots: &opts.extra_roots,
            exclude_repos: &opts.exclude_repos,
            excludes: &opts.excludes,
            saved_by_apps: &crate::apps::generic::whole_dirs(home),
        },
    );
    let mut other: Vec<OtherFiles> = found
        .loose
        .into_iter()
        .map(|scan| OtherFiles {
            scan,
            ignored_by_git: false,
        })
        .collect();

    let mut git_repos = Vec::new();
    if !opts.skip_repos {
        for (repo, ignored) in inspect_all(&found.repos, &opts.excludes) {
            git_repos.push(repo);
            other.extend(ignored.map(|scan| OtherFiles {
                scan,
                ignored_by_git: true,
            }));
        }
    }
    mark_worktrees(&mut git_repos);
    mark_duplicates(&mut git_repos);
    other.sort_by_key(|o| std::cmp::Reverse(o.scan.total_bytes));

    let env_files = found.env_files.into_iter().map(|path| FileEntry {
        size_bytes: fs::metadata(&path).map_or(0, |m| m.len()),
        path,
    });
    AssetCatalog {
        packages: discover_packages(&os.package_manager),
        dotfiles: discover_dotfiles(home, &opts.extra_dotfiles),
        git_repos,
        docker_compose: found.compose,
        env_files: env_files.collect(),
        software: crate::apps::detect_present(),
        other,
        notices: found.notices,
    }
}

/// Runs Git for several repos at once; the result keeps the order of `repos`.
fn inspect_all(
    repos: &[(PathBuf, Option<Optional>)],
    excludes: &Excludes,
) -> Vec<(GitRepoEntry, Option<FolderScan>)> {
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        while let Some((path, optional)) = repos.get(next.fetch_add(1, Ordering::Relaxed)) {
            let mut repo = inspect_repo(path, excludes);
            repo.optional = *optional;
            let ignored = match optional {
                None => ignored_files(path, excludes),
                Some(_) => None,
            };
            done.push((repo, ignored));
        }
        done
    };
    let mut all: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    all.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    all
}

/// Files Git ignores that nothing else saves, such as a local database.
fn ignored_files(repo: &Path, excludes: &Excludes) -> Option<FolderScan> {
    let list = git_raw(
        repo,
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
        ],
    )?;
    let generated = |p: &Path| {
        p.iter().any(|c| {
            c.to_str()
                .is_some_and(|c| GENERATED.contains(&c) || c.ends_with(".pyc"))
        })
    };
    let mut files = Vec::new();
    for name in list.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let rel = Path::new(OsStr::from_bytes(name));
        if generated(rel) {
            continue;
        }
        // Follows no links, and yields just the file itself when `rel` is one.
        let walker = WalkDir::new(repo.join(rel)).into_iter().filter_entry(|e| {
            !(e.file_type().is_dir()
                && (e
                    .file_name()
                    .to_str()
                    .is_some_and(|n| GENERATED.contains(&n))
                    || e.path().join(".git").exists()
                    || e.path().join("pyvenv.cfg").exists()
                    || e.path().join("CACHEDIR.TAG").exists()))
        });
        for e in walker.filter_map(Result::ok) {
            let rel = e.path().strip_prefix(repo).unwrap_or(e.path());
            let name = e.file_name().to_string_lossy();
            if e.file_type().is_dir()
                || generated(rel)
                || is_env_file(&name)
                || scan::COMPOSE_NAMES.contains(&name.as_ref())
                || excludes.matches(rel, e.path())
            {
                continue;
            }
            files.push(ScanFile {
                rel: rel.to_path_buf(),
                size_bytes: e.metadata().map_or(0, |m| m.len()),
            });
        }
    }
    (!files.is_empty()).then(|| scan::folder_scan(repo.to_path_buf(), files))
}

pub(crate) fn is_skipped_in_dotfiles(entry: &DirEntry) -> bool {
    entry.depth() > 0
        && entry.file_type().is_dir()
        && entry
            .file_name()
            .to_str()
            .is_some_and(|name| DOTFILE_SKIP_DIRS.contains(&name))
}

pub(crate) fn is_env_file(name: &str) -> bool {
    if name == ".env" {
        return true;
    }
    name.starts_with(".env.")
        && !["example", "sample", "template", "dist"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

fn discover_packages(package_manager: &str) -> PackageSummary {
    let (program, args): (&str, &[&str]) = match package_manager {
        "apt" => ("apt-mark", &["showmanual"]),
        "pacman" => ("pacman", &["-Qeq"]),
        other => {
            return PackageSummary {
                manager: other.to_string(),
                explicit_count: 0,
                packages: vec![],
                error: Some(format!("unknown package manager {other:?}")),
            }
        }
    };

    match Command::new(program).args(args).output() {
        Ok(out) if out.status.success() => {
            let packages: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect();
            PackageSummary {
                manager: package_manager.to_string(),
                explicit_count: packages.len(),
                packages,
                error: None,
            }
        }
        Ok(out) => PackageSummary {
            manager: package_manager.to_string(),
            explicit_count: 0,
            packages: vec![],
            error: Some(format!("{program} exited with {}", out.status)),
        },
        Err(e) => PackageSummary {
            manager: package_manager.to_string(),
            explicit_count: 0,
            packages: vec![],
            error: Some(format!("failed to run {program}: {e}")),
        },
    }
}

fn discover_dotfiles(home: &Path, extra: &[PathBuf]) -> Vec<DotfileEntry> {
    let mut paths: Vec<PathBuf> = KNOWN_DOTFILES.iter().map(|rel| home.join(rel)).collect();
    // Without the global ignore file, private files would show up as untracked after a restore.
    let ignore = ["config", "--global", "--type=path", "core.excludesFile"];
    let ignore = git(home, &ignore).map(PathBuf::from);
    let ignore = ignore.filter(|p| p.is_file() && p.starts_with(home));
    for p in extra.iter().chain(&ignore) {
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    paths
        .into_iter()
        .filter(|p| p.exists())
        .map(|path| {
            let size_bytes = dir_or_file_size(&path);
            DotfileEntry { path, size_bytes }
        })
        .collect()
}

fn dir_or_file_size(path: &Path) -> u64 {
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !is_skipped_in_dotfiles(e))
        .filter_map(Result::ok)
        .take(SIZE_ENTRY_CAP)
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

pub(crate) fn git_raw(repo: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

fn git(repo: &Path, args: &[&str]) -> Option<String> {
    git_raw(repo, args).map(|b| String::from_utf8_lossy(&b).trim().to_string())
}

pub(crate) fn untracked_paths(status_z: &[u8]) -> Vec<PathBuf> {
    let mut tokens = status_z.split(|&b| b == 0).filter(|t| !t.is_empty());
    let mut paths = Vec::new();

    while let Some(tok) = tokens.next() {
        if let Some(rel) = tok.strip_prefix(b"?? ") {
            paths.push(PathBuf::from(OsStr::from_bytes(rel)));
        } else if is_rename_or_copy(tok) {
            tokens.next();
        }
    }
    paths
}

/// XY status code: either column is 'R' (rename) or 'C' (copy).
fn is_rename_or_copy(tok: &[u8]) -> bool {
    tok.len() >= 2 && (tok[0] == b'R' || tok[0] == b'C' || tok[1] == b'R' || tok[1] == b'C')
}

fn untracked_bytes(repo: &Path, status_z: &[u8], excludes: &Excludes) -> u64 {
    untracked_paths(status_z)
        .into_iter()
        .filter(|rel| !excludes.matches(rel, &repo.join(rel)))
        .take(SIZE_ENTRY_CAP)
        .map(|rel| fs::symlink_metadata(repo.join(rel)).map_or(0, |m| m.len()))
        .sum()
}

fn repo_branch(path: &Path) -> String {
    git(path, &["branch", "--show-current"])
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "(detached or unborn)".to_string())
}

fn repo_backup_size(path: &Path, status: Option<&[u8]>, excludes: &Excludes) -> u64 {
    let diff_bytes = |extra: &[&str]| {
        let mut args = vec!["diff", "--no-ext-diff", "--no-textconv"];
        args.extend_from_slice(extra);
        git_raw(path, &args).map_or(0, |d| d.len() as u64)
    };
    status.map_or(0, |s| untracked_bytes(path, s, excludes))
        + diff_bytes(&[])
        + diff_bytes(&["--cached"])
}

fn repo_remote(path: &Path) -> Option<(String, String)> {
    let url_of = |name: &str| git(path, &["remote", "get-url", name]).filter(|u| !u.is_empty());
    if let Some(url) = url_of("origin") {
        return Some(("origin".to_string(), url));
    }
    let first = git(path, &["remote"])?.lines().next()?.to_string();
    let url = url_of(&first)?;
    Some((first, url))
}

fn local_commit_count(path: &Path, remote: Option<&str>, from: &[&str]) -> Option<u64> {
    let known = remote.map(|r| format!("--remotes={r}"));
    let mut args = vec!["rev-list", "--count"];
    args.extend_from_slice(from);
    if let Some(known) = &known {
        args.extend(["--not", known.as_str()]);
    }
    git(path, &args).and_then(|n| n.parse().ok())
}

fn local_branches(path: &Path, current: &str, remote: Option<&str>) -> Vec<LocalBranch> {
    let list = git(
        path,
        &["for-each-ref", "--format=%(refname)", "refs/heads/"],
    )
    .unwrap_or_default();
    let entry = |name: &str, from: &str| LocalBranch {
        name: name.to_string(),
        current: name == current,
        local_commits: local_commit_count(path, remote, &[from]),
    };
    let mut branches: Vec<LocalBranch> = list
        .lines()
        .map(|r| entry(r.trim_start_matches("refs/heads/"), r))
        .collect();
    if !branches.iter().any(|b| b.current) {
        branches.push(entry(current, "HEAD"));
    }
    branches
}

fn inspect_repo(path: &Path, excludes: &Excludes) -> GitRepoEntry {
    let branch = repo_branch(path);
    let status = git_raw(
        path,
        &[
            "status",
            "--porcelain",
            "-z",
            "--ignored=no",
            "--untracked-files=all",
        ],
    );
    let has_uncommitted_changes = status.as_ref().is_none_or(|s| !s.is_empty());
    let size_bytes = repo_backup_size(path, status.as_deref(), excludes);
    let (remote_name, full_url) = repo_remote(path).unzip();
    let remote_url = full_url.as_deref().map(crate::ui::safe_url);
    let url_had_login = remote_url != full_url;
    let remote = remote_name.as_deref();
    let local_commits = local_commit_count(path, remote, &["--branches", "HEAD"]).unwrap_or(0);
    let branches = local_branches(path, &branch, remote);
    let stashes = git(path, &["stash", "list"]).map_or(0, |s| s.lines().count());

    GitRepoEntry {
        path: path.to_path_buf(),
        branch,
        has_uncommitted_changes,
        remote_url,
        url_had_login,
        remote_name,
        local_commits,
        branches,
        stashes,
        common_dir: git(
            path,
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )
        .map(PathBuf::from),
        worktree_of: None,
        size_bytes,
        duplicate_of: vec![],
        optional: None,
    }
}

/// Linked worktrees share branches and stashes, so only one checkout per repo carries them: the main one if it is listed, else the first.
fn mark_worktrees(repos: &mut [GitRepoEntry]) {
    let main = |r: &GitRepoEntry| r.common_dir == Some(canonical_or_self(&r.path).join(".git"));
    for i in 0..repos.len() {
        if repos[i].common_dir.is_none() {
            continue;
        }
        let mut same = (0..repos.len()).filter(|&j| repos[j].common_dir == repos[i].common_dir);
        let first = same.clone().next().unwrap_or(i);
        let owner = same.find(|&j| main(&repos[j])).unwrap_or(first);
        if owner != i {
            repos[i].worktree_of = Some(repos[owner].path.clone());
            repos[i].local_commits = 0;
            repos[i].stashes = 0;
            repos[i].branches.retain(|b| b.current);
        }
    }
}

/// Link clones that share a remote URL and branch. Repos without a remote are never grouped.
fn mark_duplicates(repos: &mut [GitRepoEntry]) {
    let infos: Vec<(PathBuf, Option<(String, String)>)> = repos
        .iter()
        .map(|r| {
            (
                r.path.clone(),
                r.remote_url.clone().map(|u| (u, r.branch.clone())),
            )
        })
        .collect();
    for (i, repo) in repos.iter_mut().enumerate() {
        let Some(key) = &infos[i].1 else { continue };
        repo.duplicate_of = infos
            .iter()
            .enumerate()
            .filter(|(j, (_, k))| *j != i && k.as_ref() == Some(key))
            .map(|(_, (path, _))| path.clone())
            .collect();
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_files_that_cannot_be_made_again_are_listed() {
        let repo = std::env::temp_dir().join(format!("husk-ignored-{}", std::process::id()));
        let _ = fs::remove_dir_all(&repo);
        for f in [
            "data/app.db",
            "local.conf",
            ".env",
            "node_modules/a/i.js",
            "data/build/out.o",
            "tracked.txt",
        ] {
            fs::create_dir_all(repo.join(f).parent().unwrap()).unwrap();
            fs::write(repo.join(f), "x").unwrap();
        }
        fs::write(
            repo.join(".gitignore"),
            "data\nlocal.conf\n.env\nnode_modules\n",
        )
        .unwrap();
        assert!(git_raw(&repo, &["init", "-q"]).is_some());
        let scan = ignored_files(&repo, &Excludes::default()).unwrap();
        let names: Vec<_> = scan
            .files
            .iter()
            .map(|f| f.rel.display().to_string())
            .collect();
        assert_eq!(names, ["data/app.db", "local.conf"]);
        fs::remove_dir_all(&repo).unwrap();
    }
}
