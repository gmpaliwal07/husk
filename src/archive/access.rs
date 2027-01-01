//! Checks that Git can reach the remotes before a restore begins.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::ui::safe_url;

const TIMEOUT: Duration = Duration::from_secs(20);

pub struct Blocked {
    pub url: String,
    pub reason: String,
}

/// Asks each remote for its branches, without downloading anything or asking for a password.
pub fn check(urls: &[&str]) -> Vec<Blocked> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut blocked = Vec::new();
        while let Some(url) = urls.get(next.fetch_add(1, Ordering::Relaxed)) {
            if let Err(reason) = reach(url, TIMEOUT) {
                blocked.push(Blocked {
                    url: safe_url(url),
                    reason,
                });
            }
        }
        blocked
    };
    let mut all: Vec<Blocked> = std::thread::scope(|s| {
        let threads: Vec<_> = (0..urls.len().min(8)).map(|_| s.spawn(work)).collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    all.sort_by(|a, b| a.url.cmp(&b.url));
    all
}

fn reach(url: &str, timeout: Duration) -> Result<(), String> {
    let mut child = Command::new("git")
        .args(["ls-remote", "--quiet", "--heads", "--", url])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh")
        // Makes ssh fail instead of asking for a passphrase or an unknown host.
        .env("SSH_ASKPASS", "false")
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot run git: {e}"))?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(30));
            }
            _ => {
                // The whole group: ssh may be what hangs.
                let group = format!("-{}", child.id());
                let _ = Command::new("kill").args(["--", &group]).status();
                let _ = child.wait();
                return Err("no answer".into());
            }
        }
    }
    let mut text = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut text);
    }
    Err(reason(&text))
}

/// The line that says what went wrong; ssh and Git add general advice around it.
fn reason(stderr: &str) -> String {
    let lines = || stderr.lines().map(str::trim).filter(|l| !l.is_empty());
    let telling = [
        "Permission denied",
        "Host key verification failed",
        "not found",
        "could not read Username",
        "Authentication failed",
        "Could not resolve",
    ];
    lines()
        .find(|l| telling.iter().any(|t| l.contains(t)))
        .or_else(|| lines().next())
        .map_or("unknown reason".into(), |l| {
            l.trim_start_matches("fatal: ").to_string()
        })
}

/// What the user can do about it.
pub fn advice(blocked: &[Blocked]) -> Vec<&'static str> {
    let web = |b: &Blocked| b.url.to_ascii_lowercase().starts_with("http");
    let mut tips = Vec::new();
    if blocked
        .iter()
        .any(|b| b.reason.contains("Could not resolve"))
    {
        tips.push("Check the internet connection.");
    }
    if blocked
        .iter()
        .any(|b| web(b) && b.url.contains("github.com"))
    {
        tips.push("GitHub over https: run `gh auth login`, then `gh auth setup-git`.");
    }
    if blocked
        .iter()
        .any(|b| web(b) && !b.url.contains("github.com"))
    {
        tips.push("Other https remotes: set up a Git credential helper and sign in once.");
    }
    if blocked.iter().any(|b| !web(b) && b.url.contains('@')) {
        tips.push("ssh: add your key with `ssh-add`, and connect once with `ssh -T git@<host>`.");
    }
    tips.push("A private repo looks \"not found\" when you are not signed in.");
    tips
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::staging::Staging;

    #[test]
    fn unreachable_remotes_are_named_before_anything_is_written() {
        let tmp = Staging::create().unwrap();
        let good = tmp.dir.join("good.git");
        let made = Command::new("git")
            .args(["init", "-q", "--bare"])
            .arg(&good)
            .status();
        assert!(made.unwrap().success());
        let good = format!("file://{}", good.display());
        let gone = format!("file://{}/gone.git", tmp.dir.display());
        let blocked = check(&[&good, &gone, "ext::sh -c true"]);
        let urls: Vec<&str> = blocked.iter().map(|b| b.url.as_str()).collect();
        assert_eq!(urls, ["ext::sh -c true", gone.as_str()]);
    }

    #[test]
    fn the_useful_line_is_shown() {
        let ssh = "git@github.com: Permission denied (publickey).\n\
                   fatal: Could not read from remote repository.\n\nPlease make sure\n";
        assert!(reason(ssh).starts_with("git@github.com: Permission denied"));
        let https = "remote: Repository not found.\nfatal: repository 'x' not found\n";
        assert_eq!(reason(https), "remote: Repository not found.");
        assert_eq!(reason(""), "unknown reason");
    }
}
