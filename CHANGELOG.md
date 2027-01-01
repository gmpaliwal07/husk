# Changelog

Notable changes for people who use Husk. Newest first.

## 0.1.3 (2027-01-02)

**Fixed: files with unwritten gaps, such as disk images, were not restored,** and Husk did not say so. Backups you already have contain them, and this version restores them.

- Git's local ignore rules (`.git/info/exclude`) and the global ignore file are saved and restored, so private files no longer show up as untracked.
- A restore first checks that it can reach every Git remote, and says what to fix.
- Run the same restore again to do only what failed, or to continue after an interruption.
- `husk restore <file> --only <what>` restores one repo, file, app or category. `--list` shows what there is.
- At the end, a restore compares the result with the backup and lists what differs.
- Saves the sessions and memory of Claude Code, Codex, Devin, Gemini, Copilot, opencode and Cursor. Off until you turn it on. Logins are never saved.
- Progress counts bytes, so a large file no longer looks stuck.
- Repos inside other repos are restored in the right order.
- If a repo's base commit is gone from the remote, your edits are kept beside it and Husk says how to finish.

## 0.1.2 (2027-01-01)

- Updated the encryption and signing libraries (`age` 0.13, `ed25519-dalek` 3). Your keys and backups keep working, and husk 0.1.1 can open backups made by this version.
- Updated the other libraries.
- Every change to Husk's code is now scanned for malware and security problems before it is accepted.

## 0.1.1 (2026-12-27)

**Please update and make a new backup.** In 0.1.0, repos in folders with other names, such as `~/Projects` or `~/work`, could be missed without a warning.

- Finds every Git repo in your home folder, at any depth and whatever the folders are called.
- Lists your other folders, and files Git ignores, with their sizes. They start unticked.
- `husk backup` ends with a list of what it found but didn't save.
- Backups made with 0.1.0 still open.

## 0.1.0 (2026-12-26)

First release.

- Saves packages, dotfiles, app settings, `.env` and Docker Compose files, and Git work that isn't pushed.
- Writes one signed, encrypted file, and restores it on a fresh install.
- Full-screen interface, or separate commands.
