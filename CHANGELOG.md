# Changelog

Notable changes for people who use Husk. Newest first.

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
