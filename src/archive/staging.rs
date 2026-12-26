//! Private temporary folders for decrypted data, removed even when husk is interrupted.

use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use signal_hook::low_level::emulate_default_handler;

const PREFIX: &str = "husk-restore-";

static LIVE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn live() -> MutexGuard<'static, Vec<PathBuf>> {
    LIVE.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct Staging {
    pub dir: PathBuf,
    /// Held while in use, so another husk can tell this folder from an abandoned one.
    _lock: File,
}

impl Staging {
    pub fn create() -> Result<Self> {
        static READY: OnceLock<Result<(), String>> = OnceLock::new();
        READY
            .get_or_init(|| {
                remove_abandoned(&std::env::temp_dir());
                clean_up_on_signals().map_err(|e| format!("{e:#}"))
            })
            .clone()
            .map_err(|e| anyhow!("cannot prepare for interruption: {e}"))?;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{PREFIX}{}-{nanos}", std::process::id()));
        let mut live = live();
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("cannot create staging dir {}", dir.display()))?;
        live.push(dir.clone());
        let lock = File::open(&dir)?;
        lock.lock()?;
        Ok(Staging { dir, _lock: lock })
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        // If a signal is being handled, this waits until the process ends.
        let mut live = live();
        let _ = fs::remove_dir_all(&self.dir);
        live.retain(|d| d != &self.dir);
    }
}

fn clean_up_on_signals() -> Result<()> {
    // A signal ignored by our parent stays ignored, as `nohup` relies on.
    let ignored = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            let mask = s.lines().find_map(|l| l.strip_prefix("SigIgn:"))?;
            u64::from_str_radix(mask.trim(), 16).ok()
        })
        .unwrap_or(0);
    let wanted = [SIGINT, SIGTERM, SIGHUP]
        .into_iter()
        .filter(|s| ignored & (1 << (s - 1)) == 0);
    let mut signals = Signals::new(wanted)?;
    std::thread::spawn(move || {
        if let Some(signal) = signals.forever().next() {
            // Never released: the main thread must not end the process before this is done.
            let live = live();
            live.iter().for_each(|dir| remove_while_in_use(dir));
            let _ = emulate_default_handler(signal);
        }
    });
    Ok(())
}

/// Files may still be arriving. Renaming first makes new ones fail to open.
fn remove_while_in_use(dir: &Path) {
    let mut doomed = dir.as_os_str().to_owned();
    doomed.push("-removing");
    let doomed = PathBuf::from(doomed);
    let dir = match fs::rename(dir, &doomed) {
        Ok(()) => doomed.as_path(),
        Err(_) => dir,
    };
    for _ in 0..20 {
        if fs::remove_dir_all(dir).is_ok() || !dir.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Folders left by a husk that was killed outright or lost power.
fn remove_abandoned(temp: &Path) {
    let Ok(uid) = fs::metadata("/proc/self").map(|m| m.uid()) else {
        return;
    };
    for entry in fs::read_dir(temp).into_iter().flatten().flatten() {
        if !entry.file_name().to_string_lossy().starts_with(PREFIX) {
            continue;
        }
        let path = entry.path();
        let ours = fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && m.uid() == uid);
        if ours && File::open(&path).is_ok_and(|f| f.try_lock().is_ok()) {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_abandoned_folders_are_removed() {
        let temp = std::env::temp_dir().join(format!("husk-sweep-{}", std::process::id()));
        let dir = |name: &str| {
            let d = temp.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("0"), "x").unwrap();
            d
        };
        let (dead, busy, other) = (
            dir("husk-restore-1-1"),
            dir("husk-restore-2-2"),
            dir("mine"),
        );
        let link = temp.join("husk-restore-3-3");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        let lock = File::open(&busy).unwrap();
        lock.lock().unwrap();
        remove_abandoned(&temp);
        assert!(!dead.exists() && busy.join("0").exists());
        assert!(other.join("0").exists() && link.is_symlink());
        fs::remove_dir_all(&temp).unwrap();
    }
}
