//! Whole backups and restores of made-up repos, with local folders as their remotes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Once;

use ed25519_dalek::SigningKey;
use husk::archive::format::{self, EnvLeftOut, Manifest, Selection};
use husk::archive::journal::{repo_key, Journal};
use husk::archive::only::Only;
use husk::archive::restore::{self, Options, Report};
use husk::archive::staging::Staging;
use husk::discovery::{discover_assets, DiscoveryOptions};
use husk::os_detect::OsInfo;

struct World {
    tmp: Staging,
    identity: age::x25519::Identity,
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "git {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

fn status(dir: &Path) -> String {
    git(dir, &["status", "--porcelain=v2", "--ignored"])
}

fn put(path: PathBuf, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

impl World {
    #[allow(deprecated)] // Husk's keys are still of this kind.
    fn new() -> World {
        static ENV: Once = Once::new();
        ENV.call_once(|| {
            // Keeps the real settings of whoever runs this out of the tests.
            for (k, v) in [
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_CONFIG_SYSTEM", "/dev/null"),
                ("GIT_AUTHOR_NAME", "t"),
                ("GIT_AUTHOR_EMAIL", "t@example.invalid"),
                ("GIT_COMMITTER_NAME", "t"),
                ("GIT_COMMITTER_EMAIL", "t@example.invalid"),
            ] {
                std::env::set_var(k, v);
            }
        });
        let w = World {
            tmp: Staging::create().unwrap(),
            identity: age::x25519::Identity::generate(),
        };
        fs::create_dir(w.home()).unwrap();
        w
    }
    fn home(&self) -> PathBuf {
        self.tmp.dir.join("home")
    }
    fn remote(&self, name: &str) -> PathBuf {
        self.tmp.dir.join(format!("{name}.git"))
    }
    /// Where a path of the old machine ends up.
    fn restored(&self, at: &str) -> PathBuf {
        restore::map_target(Some(&self.tmp.dir.join("new")), &self.home().join(at))
    }
    /// A clone at `at` with one pushed commit.
    fn repo(&self, name: &str, at: &str) -> PathBuf {
        let (remote, repo) = (self.remote(name), self.home().join(at));
        fs::create_dir_all(&repo).unwrap();
        git(
            &self.tmp.dir,
            &["init", "-qb", "main", "--bare", remote.to_str().unwrap()],
        );
        git(&repo, &["init", "-qb", "main"]);
        git(
            &repo,
            &["remote", "add", "origin", remote.to_str().unwrap()],
        );
        put(repo.join("a.txt"), "one\n");
        put(repo.join("b.txt"), "one\n");
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "first"]);
        git(&repo, &["push", "-qu", "origin", "main"]);
        repo
    }
    fn backup(&self) -> PathBuf {
        let os = OsInfo {
            os_family: "arch".into(),
            os_id: "test".into(),
            os_version: String::new(),
            kernel_arch: "x86_64".into(),
            package_manager: "none".into(),
        };
        let found = discover_assets(&self.home(), &os, &DiscoveryOptions::default());
        let repos = found.git_repos.into_iter().filter(|r| r.optional.is_none());
        let sel = Selection {
            dotfiles: found.dotfiles,
            // The interface lists repos in another order than by path.
            repos: repos.rev().collect(),
            env_files: found.env_files,
            env_left_out: EnvLeftOut::None,
            ..Selection::default()
        };
        let out = self.tmp.dir.join("t.husk");
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let report = format::write(&out, &os, &sel, &key, &self.identity.to_public()).unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        out
    }
    fn journal(&self) -> Journal {
        let root = self.tmp.dir.join("new");
        Journal::open(&self.tmp.dir.join("state"), "x", Some(&root)).unwrap()
    }
    fn restore(&self, backup: &Path, only: &[&str]) -> Report {
        let opts = Options {
            target_root: Some(self.tmp.dir.join("new")),
            skip_packages: true,
        };
        let root = opts.target_root.as_deref();
        let sections = format::read_signed_sections(backup).unwrap();
        let mut manifest: Manifest = serde_json::from_slice(&sections.manifest).unwrap();
        let only: Vec<String> = only.iter().map(|s| s.to_string()).collect();
        let only = Only::parse(&only, &self.home(), &manifest).unwrap();
        let mut journal = self.journal();
        restore::narrow(&mut manifest, &only, &journal, root);
        let staging = Staging::create().unwrap();
        let members = restore::extract(
            backup,
            sections.payload_offset,
            &self.identity,
            &staging.dir,
            &|name| restore::wanted(name, &only, &journal, root),
        )
        .unwrap();
        only.check_used(&[]).unwrap();
        let mut plan = restore::build_plan(manifest, members, &opts);
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        restore::resume(&mut plan, &journal);
        journal.begin(only.is_all());
        let report = restore::apply(&plan, "none", &opts, &mut journal);
        journal.finish(only.is_all());
        report
    }
    fn nothing_left(&self) -> bool {
        self.journal().is_new()
    }
}

/// Every kind of change Git knows, and rules that only exist in this clone.
fn make_changes(repo: &Path) {
    put(
        repo.join(".git/info/exclude"),
        "# mine\nnotes/\n*.secret\n.env\n",
    );
    put(repo.join(".env"), "KEY=made-up\n");
    put(repo.join("a.txt"), "one\nstaged\n");
    git(repo, &["add", "a.txt"]);
    put(repo.join("a.txt"), "one\nstaged\nnot staged\n");
    put(repo.join("new-staged.txt"), "x\n");
    git(repo, &["add", "new-staged.txt"]);
    put(repo.join("untracked file.txt"), "y\n");
    fs::remove_file(repo.join("b.txt")).unwrap();
}

#[test]
fn git_status_is_the_same_after_a_restore_also_for_nested_repos() {
    let w = World::new();
    let outer = w.repo("outer", "work/outer");
    let inner = w.repo("inner", "work/outer/lib/inner");
    put(outer.join("c.txt"), "never pushed\n");
    git(&outer, &["add", "c.txt"]);
    git(&outer, &["commit", "-qm", "local"]);
    make_changes(&outer);
    make_changes(&inner);
    put(w.home().join(".config/git/ignore"), "*.swp\n");

    let report = w.restore(&w.backup(), &[]);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(report.different.is_empty(), "{:?}", report.different);
    for at in ["work/outer", "work/outer/lib/inner"] {
        let (old, new) = (w.home().join(at), w.restored(at));
        assert!(status(&old).contains("! .env"), "{}", status(&old));
        assert_eq!(status(&old), status(&new), "{at}");
        assert_eq!(
            git(&old, &["diff", "--cached"]),
            git(&new, &["diff", "--cached"])
        );
        assert_eq!(
            git(&old, &["log", "--oneline"]),
            git(&new, &["log", "--oneline"])
        );
    }
    let ignore = fs::read_to_string(w.restored(".config/git/ignore")).unwrap();
    assert_eq!(ignore, "*.swp\n");
    assert!(w.nothing_left());
}

#[test]
fn a_second_run_does_only_what_failed() {
    let w = World::new();
    let outer = w.repo("outer", "outer");
    let inner = w.repo("inner", "outer/inner");
    make_changes(&outer);
    make_changes(&inner);
    let backup = w.backup();

    // The outer repo cannot be cloned at first, the one inside it can.
    let hidden = w.tmp.dir.join("hidden.git");
    fs::rename(w.remote("outer"), &hidden).unwrap();
    let first = w.restore(&backup, &[]);
    assert!(first.failed.iter().any(|f| f.contains("git clone")));
    assert!(w.restored("outer/inner/a.txt").exists());
    assert!(!w.nothing_left());

    // Work done since then in the finished repo must not be touched.
    put(w.restored("outer/inner/a.txt"), "newer work\n");
    fs::rename(&hidden, w.remote("outer")).unwrap();
    let second = w.restore(&backup, &[]);
    assert!(second.failed.is_empty(), "{:?}", second.failed);
    assert!(second.different.is_empty(), "{:?}", second.different);
    assert!(
        !second.ok.iter().any(|m| m.contains("outer/inner")),
        "{:?}",
        second.ok
    );
    assert_eq!(status(&outer), status(&w.restored("outer")));
    let kept = fs::read_to_string(w.restored("outer/inner/a.txt")).unwrap();
    assert_eq!(kept, "newer work\n");
    assert!(w.nothing_left());
}

#[test]
fn a_repo_left_half_done_is_kept_aside_and_restored_again() {
    let w = World::new();
    let repo = w.repo("app", "app");
    make_changes(&repo);
    let backup = w.backup();
    let target = w.restored("app");
    let mut j = w.journal();
    j.begin(true);
    j.creating(&repo_key(&target), true);
    drop(j);
    put(target.join(".git/HEAD"), "half a clone");

    let report = w.restore(&backup, &[]);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(status(&repo), status(&target));
    let names = fs::read_dir(target.parent().unwrap()).unwrap();
    let aside = names.filter(|e| {
        let name = e.as_ref().unwrap().file_name();
        name.to_string_lossy().contains(".husk-partial-")
    });
    assert_eq!(aside.count(), 1, "nothing is ever deleted");
}

#[test]
fn edits_wait_for_a_commit_the_remote_lost() {
    let w = World::new();
    let repo = w.repo("app", "app");
    let sha = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    make_changes(&repo);
    let backup = w.backup();

    // The remote's history is replaced.
    fs::remove_dir_all(w.remote("app")).unwrap();
    let other = w.tmp.dir.join("other");
    fs::create_dir(&other).unwrap();
    git(
        &w.tmp.dir,
        &[
            "init",
            "-qb",
            "main",
            "--bare",
            w.remote("app").to_str().unwrap(),
        ],
    );
    git(&other, &["init", "-qb", "main"]);
    put(other.join("a.txt"), "another history\n");
    git(&other, &["add", "."]);
    git(&other, &["commit", "-qm", "rewritten"]);
    git(
        &other,
        &["push", "-q", w.remote("app").to_str().unwrap(), "main"],
    );

    let first = w.restore(&backup, &[]);
    let target = w.restored("app");
    assert!(
        first.failed.iter().any(|f| f.contains(&sha)),
        "{:?}",
        first.failed
    );
    assert!(first
        .manual
        .iter()
        .any(|m| m.contains("fetch <other copy>")));
    assert!(target.with_extension("husk-unapplied.patch").exists());
    let text = fs::read_to_string(target.join("a.txt")).unwrap();
    assert_eq!(
        text, "another history\n",
        "edits must not land on other code"
    );

    // What the message says to do.
    git(&target, &["fetch", "-q", repo.to_str().unwrap(), &sha]);
    let second = w.restore(&backup, &[]);
    assert!(second.failed.is_empty(), "{:?}", second.failed);
    assert_eq!(status(&repo), status(&target));
}

#[test]
fn only_restores_what_was_named() {
    let w = World::new();
    let app = w.repo("app", "app");
    w.repo("site", "site");
    put(app.join(".env"), "KEY=made-up\n");
    put(w.home().join(".bashrc"), "export A=1\n");
    let backup = w.backup();

    w.restore(&backup, &["~/.bashrc"]);
    assert!(w.restored(".bashrc").exists() && !w.restored("app").exists());

    // One file first, and its repo around it later.
    w.restore(&backup, &["~/app/.env"]);
    assert!(w.restored("app/.env").exists() && !w.restored("app/.git").exists());
    let report = w.restore(&backup, &["~/app/"]);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(status(&app), status(&w.restored("app")));
    assert!(!w.restored("site").exists());

    let sections = format::read_signed_sections(&backup).unwrap();
    let manifest: Manifest = serde_json::from_slice(&sections.manifest).unwrap();
    let parse = |s: &str| Only::parse(&[s.to_string()], &w.home(), &manifest);
    assert!(parse("rpeos").is_err(), "typos are not ignored");
    let repos = vec![app.clone()];
    let err = parse("~/app/a.txt")
        .unwrap()
        .check_used(&repos)
        .unwrap_err();
    assert!(err.to_string().contains("as a whole"), "{err}");
    assert!(parse("~/nothing").unwrap().check_used(&repos).is_err());
}
