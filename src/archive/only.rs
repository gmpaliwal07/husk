//! What to restore: everything, or what the user named with `--only`.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::archive::format::Manifest;
use crate::config::expand_tilde;

pub const KINDS: [&str; 7] = [
    "packages", "dotfiles", "repos", "compose", "env", "apps", "personal",
];

enum What {
    Kind(&'static str),
    App(String),
    /// A file or repo, or a folder with everything in it. As it was on the old machine.
    Path(PathBuf),
}

struct Pick {
    text: String,
    what: What,
    used: Cell<bool>,
}

/// Empty means everything.
#[derive(Default)]
pub struct Only(Vec<Pick>);

impl Only {
    pub fn parse(args: &[String], home: &Path, manifest: &Manifest) -> Result<Self> {
        let mut picks = Vec::new();
        for text in args {
            let what = if let Some(kind) = KINDS.iter().find(|k| *k == text) {
                What::Kind(kind)
            } else if manifest.software.iter().any(|s| s.app == *text) {
                What::App(text.clone())
            } else if text.starts_with(['/', '~', '.']) {
                let path = std::path::absolute(expand_tilde(text, home))?;
                // Drops a trailing slash.
                What::Path(path.components().collect())
            } else {
                bail!(
                    "{text:?} is not in this backup. Give a path, an app, or one of: {}.\n\
                     `husk restore <file> --list` shows what there is.",
                    KINDS.join(", ")
                );
            };
            picks.push(Pick {
                text: text.clone(),
                what,
                used: Cell::new(false),
            });
        }
        Ok(Only(picks))
    }

    pub fn is_all(&self) -> bool {
        self.0.is_empty()
    }

    fn any(&self, hit: impl Fn(&What) -> bool) -> bool {
        // Checks every pick, so that each one is marked as used.
        let hits = self.0.iter().filter(|p| hit(&p.what));
        self.is_all() || hits.inspect(|p| p.used.set(true)).count() > 0
    }
    pub fn kind(&self, kind: &str) -> bool {
        self.any(|w| matches!(w, What::Kind(k) if *k == kind))
    }
    pub fn path(&self, kind: &str, path: &Path) -> bool {
        self.any(|w| match w {
            What::Kind(k) => *k == kind,
            What::Path(p) => path.starts_with(p),
            What::App(_) => false,
        })
    }
    pub fn app(&self, id: &str) -> bool {
        self.any(|w| match w {
            What::Kind(k) => *k == "apps",
            What::App(a) => a == id,
            What::Path(_) => false,
        })
    }

    /// Every pick must have found something, or the user would miss it without knowing.
    pub fn check_used(&self, manifest_repos: &[PathBuf]) -> Result<()> {
        let Some(pick) = self.0.iter().find(|p| !p.used.get()) else {
            return Ok(());
        };
        if let What::Path(p) = &pick.what {
            if let Some(repo) = manifest_repos.iter().find(|r| p.starts_with(r)) {
                bail!(
                    "{} is part of a Git repo, which is restored as a whole: --only {}",
                    pick.text,
                    crate::ui::short_path(repo)
                );
            }
        }
        bail!(
            "nothing in this backup matches {}. `husk restore <file> --list` shows what there is.",
            pick.text
        );
    }
}
