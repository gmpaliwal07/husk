//! Git work that exists only on this machine: commits the remote does not have, local
//! branches and stashes. Stored per repo as `refs.json` plus, when needed, `commits.bundle`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

pub const REFS_FILE: &str = "refs.json";
pub const BUNDLE_FILE: &str = "commits.bundle";
/// The repo's `.git/info/exclude`.
pub const EXCLUDE_FILE: &str = "exclude";

/// Refs inside the bundle; the restore side fetches them to `RESTORE_NS`, then removes them.
const BUNDLE_NS: &str = "refs/husk";
const RESTORE_NS: &str = "refs/husk-restore";

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GitWork {
    pub object_format: String,
    pub branches: Vec<Branch>,
    /// Only recorded for repos without a remote; otherwise cloning brings them back.
    pub tags: Vec<NamedRef>,
    /// Newest first, like `git stash list`.
    pub stashes: Vec<Stash>,
    /// Tracked binary files removed from the working tree; the patch holds only text.
    #[serde(default)]
    pub deleted: Vec<String>,
    /// `git status` at backup time, to compare with after a restore. Absent in older backups.
    #[serde(default)]
    pub status: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Branch {
    pub name: String,
    pub sha: String,
    pub upstream: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NamedRef {
    pub name: String,
    pub sha: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Stash {
    pub sha: String,
    pub message: String,
}

fn git(repo: &Path, args: &[&str], stdin: &str) -> Result<String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run git")?;
    // Written from a thread so a full stdout pipe cannot deadlock us. Git may stop reading
    // early when it fails; its exit status is what matters then.
    let mut pipe = child.stdin.take().context("no stdin")?;
    let input = stdin.to_owned();
    let writer = std::thread::spawn(move || {
        let _ = pipe.write_all(input.as_bytes());
    });
    let out = child.wait_with_output()?;
    let _ = writer.join();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "git {}: {}",
            args.first().unwrap_or(&""),
            err.trim().lines().last().unwrap_or("failed")
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn is_sha(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Reads refs from `repo` and writes a bundle of everything `remote` may lack into `tmp`.
/// The repo itself is never modified. The path is `None` when the remote has it all.
/// `only_branch` limits it to that branch and HEAD, for a worktree saved alongside its repo.
pub fn capture(
    repo: &Path,
    remote: Option<&str>,
    only_branch: Option<&str>,
    tmp: &Path,
) -> Result<(GitWork, Option<PathBuf>)> {
    let mut work = GitWork {
        object_format: git(repo, &["rev-parse", "--show-object-format"], "")?,
        ..GitWork::default()
    };
    let refs = |format: &str, prefix: &str| {
        git(
            repo,
            &["for-each-ref", &format!("--format={format}"), prefix],
            "",
        )
    };

    for line in refs("%(objectname) %(refname) %(upstream:short)", "refs/heads/")?.lines() {
        let mut it = line.splitn(3, ' ');
        if let (Some(sha), Some(name)) = (it.next(), it.next()) {
            work.branches.push(Branch {
                name: name.trim_start_matches("refs/heads/").to_string(),
                sha: sha.to_string(),
                upstream: it.next().filter(|u| !u.is_empty()).map(String::from),
            });
        }
    }
    if remote.is_none() {
        for line in refs("%(objectname) %(refname)", "refs/tags/")?.lines() {
            if let Some((sha, name)) = line.split_once(' ') {
                work.tags.push(NamedRef {
                    name: name.trim_start_matches("refs/tags/").to_string(),
                    sha: sha.to_string(),
                });
            }
        }
    }
    for line in git(repo, &["stash", "list", "--format=%H %gs"], "")?.lines() {
        let (sha, message) = line.split_once(' ').unwrap_or((line, "stash"));
        work.stashes.push(Stash {
            sha: sha.to_string(),
            message: message.to_string(),
        });
    }

    if let Some(only) = only_branch {
        work.branches.retain(|b| b.name == only);
        work.tags.clear();
        work.stashes.clear();
    }

    let mut wanted = String::new();
    if let Ok(head) = git(repo, &["rev-parse", "-q", "--verify", "HEAD"], "") {
        wanted.push_str(&format!("create {BUNDLE_NS}/head {head}\n"));
    }
    for b in &work.branches {
        wanted.push_str(&format!("create {BUNDLE_NS}/heads/{} {}\n", b.name, b.sha));
    }
    for t in &work.tags {
        wanted.push_str(&format!("create {BUNDLE_NS}/tags/{} {}\n", t.name, t.sha));
    }
    for (i, s) in work.stashes.iter().enumerate() {
        wanted.push_str(&format!("create {BUNDLE_NS}/stash/{i} {}\n", s.sha));
    }
    if wanted.is_empty() {
        return Ok((work, None));
    }

    // A scratch repo that borrows the real one's objects lets us name refs freely.
    let git_path = |what: &str| {
        git(
            repo,
            &["rev-parse", "--path-format=absolute", "--git-path", what],
            "",
        )
    };
    let scratch = tmp.join("scratch.git");
    fs::create_dir(&scratch)?;
    let format = format!("--object-format={}", work.object_format);
    git(
        &scratch,
        &["init", "--quiet", "--bare", "--template=", &format],
        "",
    )?;
    fs::create_dir_all(scratch.join("objects/info"))?;
    fs::write(
        scratch.join("objects/info/alternates"),
        format!("{}\n", git_path("objects")?),
    )?;
    let shallow = PathBuf::from(git_path("shallow")?);
    if shallow.is_file() {
        fs::copy(&shallow, scratch.join("shallow"))?;
    }
    git(&scratch, &["update-ref", "--stdin"], &wanted)?;

    let mut known = String::new();
    if let Some(remote) = remote {
        // Other branches may have been deleted there since the last fetch, typically after a
        // merged pull request, so only the default branch counts as safely stored.
        let default = ["HEAD", "main", "master"]
            .map(|name| format!("refs/remotes/{remote}/{name}"))
            .into_iter()
            .find(|r| git(repo, &["rev-parse", "-q", "--verify", r], "").is_ok())
            .unwrap_or_else(|| format!("refs/remotes/{remote}/"));
        for sha in refs("%(objectname)", &default)?.lines() {
            known.push_str(&format!("^{sha}\n"));
        }
    }
    let missing = git(
        &scratch,
        &["rev-list", "--count", "--all", "--stdin"],
        &known,
    )?;
    if missing == "0" {
        return Ok((work, None));
    }
    let bundle = tmp.join(BUNDLE_FILE);
    let path = bundle.to_str().context("temp path is not UTF-8")?;
    git(
        &scratch,
        &["bundle", "create", "--quiet", path, "--all", "--stdin"],
        &known,
    )?;
    Ok((work, Some(bundle)))
}

fn exclude_path(repo: &Path) -> Result<PathBuf> {
    let args = [
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "info/exclude",
    ];
    Ok(PathBuf::from(git(repo, &args, "")?))
}

fn rules(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|b| *b == b'\n')
        .filter(|l| !l.trim_ascii().is_empty() && !l.starts_with(b"#"))
}

/// Ignore rules kept only in this clone. `None` when there are no rules.
pub fn local_excludes(repo: &Path) -> Option<Vec<u8>> {
    let text = fs::read(exclude_path(repo).ok()?).ok()?;
    let any = rules(&text).next().is_some();
    any.then_some(text)
}

/// Adds the saved rules to the repo's own. Returns whether anything changed.
pub fn restore_excludes(repo: &Path, saved: &[u8]) -> Result<bool> {
    let path = exclude_path(repo)?;
    let mut text = fs::read(&path).unwrap_or_default();
    let have: HashSet<Vec<u8>> = rules(&text).map(<[u8]>::to_vec).collect();
    if have.is_empty() {
        text = saved.to_vec();
    } else {
        let missing: Vec<&[u8]> = rules(saved).filter(|r| !have.contains(*r)).collect();
        if missing.is_empty() {
            return Ok(false);
        }
        if !text.ends_with(b"\n") {
            text.push(b'\n');
        }
        for rule in missing {
            text.extend_from_slice(rule);
            text.push(b'\n');
        }
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(&path, text)?;
    Ok(true)
}

pub fn status(repo: &Path) -> Result<Vec<String>> {
    let args = [
        "status",
        "--porcelain=v2",
        "--ignored=matching",
        "--untracked-files=all",
    ];
    Ok(git(repo, &args, "")?.lines().map(String::from).collect())
}

/// The path in a line of `git status --porcelain=v2`.
fn status_path(line: &str) -> &str {
    let fields = match line.as_bytes().first() {
        Some(b'1') => 9,
        Some(b'2') => 10,
        Some(b'u') => 11,
        _ => 2,
    };
    line.splitn(fields, ' ').last().unwrap_or(line)
}

/// What is different from when the backup was made. The number counts ignored files that are
/// missing, which is normal: they are only saved when the user picks them.
pub fn compare_status(before: &[String], now: &[String]) -> (Vec<String>, usize) {
    let by_path = |lines: &[String]| -> BTreeMap<String, String> {
        let entry = |l: &String| (status_path(l).to_string(), l.clone());
        lines.iter().map(entry).collect()
    };
    let (before, now) = (by_path(before), by_path(now));
    let mut different = Vec::new();
    let mut ignored = 0;
    for (path, line) in &before {
        match now.get(path) {
            Some(l) if l == line => {}
            None if line.starts_with('!') => ignored += 1,
            _ => different.push(path.clone()),
        }
    }
    let new = now.keys().filter(|p| !before.contains_key(*p));
    different.extend(new.filter(|p| !p.contains(".husk-")).cloned());
    (different, ignored)
}

/// Makes sure a commit is here, asking the remote for it by ID if needed.
pub fn ensure_commit(repo: &Path, sha: &str) -> Result<()> {
    ensure!(is_sha(sha), "bad commit ID");
    let commit = format!("{sha}^{{commit}}");
    let here = || git(repo, &["cat-file", "-e", &commit], "");
    if here().is_err() {
        let _ = git(repo, &["fetch", "--quiet", "--no-tags", "origin", sha], "");
        here().context("the remote no longer has this commit")?;
    }
    Ok(())
}

/// Moves files that Git does not track out of the way of a checkout of `rev`. Files with the same
/// content stay, since the checkout would write the same.
pub fn make_room(repo: &Path, rev: &str, move_away: &dyn Fn(&Path) -> Result<()>) -> Result<()> {
    let list = |args: &[&str]| -> Result<HashSet<String>> {
        let out = git(repo, args, "")?;
        let names = out.split('\0').filter(|n| !n.is_empty());
        Ok(names.map(String::from).collect())
    };
    let tracked = list(&["ls-files", "-z"])?;
    for name in list(&["ls-tree", "-r", "-z", "--name-only", rev])? {
        let path = repo.join(&name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if tracked.contains(&name) || meta.is_dir() {
            continue;
        }
        let blob = git(repo, &["rev-parse", &format!("{rev}:{name}")], "")?;
        let same = meta.is_file()
            && git(repo, &["hash-object", "--no-filters", "--", &name], "")
                .is_ok_and(|h| h == blob);
        if same {
            fs::remove_file(&path)?;
        } else {
            move_away(&path)?;
        }
    }
    Ok(())
}

/// Commits a bundle builds on, i.e. those the remote had when the backup was made.
fn prerequisites(bundle: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut lines = BufReader::new(fs::File::open(bundle)?).split(b'\n');
    while let Some(line) = lines.next().transpose()? {
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(&line);
        if let Some(rest) = line.strip_prefix('-') {
            let sha = rest.split(' ').next().unwrap_or("");
            if is_sha(sha) {
                found.push(sha.to_string());
            }
        }
    }
    Ok(found)
}

/// Brings the bundled commits into `repo`. If the remote's history was rewritten since the
/// backup, the commits the bundle builds on are requested from the remote by ID.
pub fn import_bundle(repo: &Path, bundle: &Path) -> Result<()> {
    let path = bundle.to_str().context("temp path is not UTF-8")?;
    let spec = format!("+{BUNDLE_NS}/*:{RESTORE_NS}/*");
    let fetch = || git(repo, &["fetch", "--quiet", "--no-tags", path, &spec], "");
    let Err(first) = fetch() else { return Ok(()) };

    let needed = prerequisites(bundle)?;
    if needed.is_empty() {
        return Err(first);
    }
    let mut args = vec!["fetch", "--quiet", "--no-tags", "origin"];
    args.extend(needed.iter().map(String::as_str));
    git(repo, &args, "").context("the remote no longer has the commits this work builds on")?;
    fetch().map(|_| ())
}

#[derive(Default)]
pub struct Restored {
    pub done: Vec<String>,
    pub problems: Vec<String>,
}

/// Recreates branches, tags and stashes. Existing branches are never moved.
pub fn restore_refs(repo: &Path, work: &GitWork) -> Restored {
    let mut out = Restored::default();
    let (mut branches, mut tags, mut stashes) = (0, 0, 0);

    let create = |full: String, sha: &str| -> Result<bool> {
        ensure!(is_sha(sha), "bad commit ID");
        if let Ok(cur) = git(repo, &["rev-parse", "-q", "--verify", &full], "") {
            ensure!(
                cur == sha,
                "already exists at a different commit; left alone"
            );
            return Ok(false);
        }
        git(repo, &["update-ref", &full, sha, ""], "")?;
        Ok(true)
    };
    for b in &work.branches {
        match create(format!("refs/heads/{}", b.name), &b.sha) {
            Ok(true) => {
                branches += 1;
                if let Some(up) = &b.upstream {
                    let _ = git(repo, &["branch", "--set-upstream-to", up, &b.name], "");
                }
            }
            Ok(false) => {}
            Err(e) => out
                .problems
                .push(format!("branch {} ({}): {e:#}", b.name, short(&b.sha))),
        }
    }
    for t in &work.tags {
        match create(format!("refs/tags/{}", t.name), &t.sha) {
            Ok(true) => tags += 1,
            Ok(false) => {}
            Err(e) => out.problems.push(format!("tag {}: {e:#}", t.name)),
        }
    }

    let present = git(repo, &["stash", "list", "--format=%H"], "").unwrap_or_default();
    for s in work.stashes.iter().rev() {
        if present.lines().any(|l| l == s.sha) {
            continue;
        }
        let stored = if is_sha(&s.sha) {
            git(repo, &["stash", "store", "-m", &s.message, &s.sha], "").map(|_| ())
        } else {
            Err(anyhow::anyhow!("bad commit ID"))
        };
        match stored {
            Ok(()) => stashes += 1,
            Err(e) => out.problems.push(format!("stash {:?}: {e:#}", s.message)),
        }
    }

    for (n, what) in [
        (branches, "branch(es)"),
        (tags, "tag(s)"),
        (stashes, "stash(es)"),
    ] {
        if n > 0 {
            out.done.push(format!("{n} {what}"));
        }
    }
    out
}

/// Removes the temporary refs once real branches and stashes keep the commits alive.
pub fn drop_import_refs(repo: &Path) {
    let Ok(list) = git(
        repo,
        &["for-each-ref", "--format=delete %(refname)", RESTORE_NS],
        "",
    ) else {
        return;
    };
    if !list.is_empty() {
        let _ = git(repo, &["update-ref", "--stdin"], &format!("{list}\n"));
    }
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}
