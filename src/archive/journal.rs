//! Remembers which steps of a restore are done, so a second run does only what is left.
//! One small text file per backup and target folder, in `~/.local/state/husk`.

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct Journal {
    /// `None` keeps the journal in memory only.
    file: Option<(PathBuf, File)>,
    done: HashSet<String>,
    failed: HashSet<String>,
    /// Repos an earlier run created, and those of them it was still working on.
    created: HashSet<String>,
    unfinished: HashSet<String>,
    /// A run without `--only` was started.
    full: bool,
}

pub fn file_key(target: &Path) -> String {
    format!("file:{}", target.display())
}
pub fn repo_key(target: &Path) -> String {
    format!("repo:{}", target.display())
}
pub fn app_key(id: &str) -> String {
    format!("app:{id}")
}
pub fn package_key(name: &str) -> String {
    format!("package:{name}")
}

pub fn state_dir() -> Result<PathBuf> {
    let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
    let base = match var("XDG_STATE_HOME").filter(|p| p.is_absolute()) {
        Some(p) => p,
        None => var("HOME")
            .context("$HOME is not set")?
            .join(".local/state"),
    };
    Ok(base.join("husk"))
}

impl Journal {
    pub fn open(dir: &Path, payload_sha256: &str, root: Option<&Path>) -> Result<Self> {
        let root = root.map(|r| std::path::absolute(r).unwrap_or_else(|_| r.to_path_buf()));
        let id = Sha256::digest(format!("{payload_sha256}\n{root:?}"));
        let path = dir.join(format!("restore-{}.log", crate::keys::to_hex(&id[..8])));
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;

        let mut journal = Journal::default();
        for line in fs::read_to_string(&path).unwrap_or_default().lines() {
            // A line cut off by a crash does not parse, and is ignored.
            if let Ok((what, key)) = serde_json::from_str::<(String, String)>(line) {
                journal.apply(&what, key);
            }
        }
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("cannot write {}", path.display()))?;
        if !journal.is_new() {
            file.write_all(b"\n")?;
        }
        journal.file = Some((path, file));
        Ok(journal)
    }

    fn apply(&mut self, what: &str, key: String) {
        match what {
            "full" => self.full = true,
            "done" => {
                self.failed.remove(&key);
                self.unfinished.remove(&key);
                self.done.insert(key);
            }
            "failed" => {
                self.done.remove(&key);
                self.unfinished.remove(&key);
                self.failed.insert(key);
            }
            "created" => {
                self.created.insert(key);
            }
            "started" => {
                self.failed.remove(&key);
                self.created.insert(key.clone());
                self.unfinished.insert(key);
            }
            _ => {}
        }
    }

    fn write(&mut self, what: &str, key: &str) {
        self.apply(what, key.to_string());
        if let Some((_, file)) = &mut self.file {
            // Without a journal a restore still works; only resuming would not.
            if let Ok(line) = serde_json::to_string(&(what, key)) {
                let _ = file.write_all(format!("{line}\n").as_bytes());
            }
        }
    }

    pub fn is_new(&self) -> bool {
        !self.full && self.done.is_empty() && self.failed.is_empty() && self.created.is_empty()
    }
    pub fn is_done(&self, key: &str) -> bool {
        self.done.contains(key)
    }
    pub fn counts(&self) -> (usize, usize) {
        (self.done.len(), self.failed.len())
    }
    pub fn created(&self, key: &str) -> bool {
        self.created.contains(key)
    }
    pub fn unfinished(&self, key: &str) -> bool {
        self.unfinished.contains(key)
    }

    pub fn begin(&mut self, full: bool) {
        if full {
            self.write("full", "");
        }
    }
    pub fn record(&mut self, key: &str, ok: bool) {
        self.write(if ok { "done" } else { "failed" }, key);
    }
    /// Husk is about to create this repo. `alone`: nothing else was in its folder.
    pub fn creating(&mut self, key: &str, alone: bool) {
        self.write(if alone { "started" } else { "created" }, key);
    }

    /// Forgets everything, to start over.
    pub fn reset(&mut self) {
        let mut file = self.file.take();
        if let Some((_, f)) = &mut file {
            let _ = f.set_len(0);
        }
        *self = Journal {
            file,
            ..Journal::default()
        };
    }

    /// Call after a run. The journal is kept only while something is left to do.
    pub fn finish(self, full_run: bool) {
        let left = !self.failed.is_empty() || !self.unfinished.is_empty();
        if let Some((path, _)) = self.file {
            if !left && (full_run || !self.full) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::staging::Staging;

    #[test]
    fn a_second_run_knows_what_is_left() {
        let tmp = Staging::create().unwrap();
        let open = || Journal::open(&tmp.dir, "abc", None).unwrap();
        let files = || fs::read_dir(&tmp.dir).unwrap().count();

        let mut j = open();
        assert!(j.is_new());
        j.begin(true);
        j.record("file:/a\n\"b", true);
        j.record("package:x", false);
        j.creating("repo:/r", true);
        drop(j); // As if killed: `finish` never ran.

        let (path, _) = open().file.unwrap();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"[\"done\",\"pack").unwrap();

        let mut j = open();
        assert!(!j.is_new() && j.is_done("file:/a\n\"b"));
        assert_eq!(j.counts(), (1, 1));
        assert!(j.unfinished("repo:/r") && j.created("repo:/r"));
        j.record("package:x", true);
        j.record("repo:/r", true);
        j.finish(false);
        assert_eq!(files(), 1, "the full run never got to its end");
        let j = open();
        assert!(!j.unfinished("repo:/r") && j.is_done("package:x"));
        j.finish(true);
        assert_eq!(files(), 0);

        let other = Journal::open(&tmp.dir, "abc", Some(Path::new("/r"))).unwrap();
        assert!(other.is_new(), "another target folder is another restore");
    }
}
