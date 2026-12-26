//! Git work that exists only on this machine: commits the remote does not have, local
//! branches and stashes. Stored per repo as `refs.json` plus, when needed, `commits.bundle`.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

pub const REFS_FILE: &str = "refs.json";
pub const BUNDLE_FILE: &str = "commits.bundle";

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
