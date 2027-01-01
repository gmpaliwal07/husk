# Husk

[![CI](https://raster.shields.io/github/actions/workflow/status/gmpaliwal07/husk/ci.yml.png?branch=master&label=Tests)](https://github.com/gmpaliwal07/husk/actions/workflows/ci.yml)
![Status: early development](https://raster.shields.io/badge/status-early%20development-orange.png)
![Platform: Arch and Debian families](https://raster.shields.io/badge/platform-Arch%20%7C%20Debian-1793d1.png)
[![License: MIT](https://raster.shields.io/badge/license-MIT-2ea44f.png)](LICENSE)
![Built with Rust](https://raster.shields.io/badge/built%20with-Rust-b7410e.png)

**Move your Linux development setup to a new machine, including the work you haven't pushed.**

![Husk's full-screen interface: how much work exists only on this machine, a tick list of what was found, and the branches of the selected repo](docs/demo/tui.png)

Reinstalling packages is the easy part. What hurts is the rest: the stash you forgot, the branch you never pushed, the `.env` that was never in Git, the editor set up just so.

Husk finds those things, saves them to one encrypted file, and puts them back on a fresh install.

- **Finds unsaved work:** unpushed commits on every branch, stashes, and uncommitted changes
- **You choose:** tick what to keep, down to a single file or package
- **Encrypted and signed:** one file, opened only with your recovery key
- **Local:** no account and no server
- **Asks first:** a restore shows its plan and keeps a copy of any file it replaces

> **Husk is in early development.** Keep another backup of anything you can't lose.

## Install

You need Git and [Rust](https://www.rust-lang.org/tools/install).

```bash
cargo install --git https://github.com/gmpaliwal07/husk.git --locked
```

## Back up your machine

```bash
husk keygen     # once: create your keys
husk            # open Husk
```

Tick what you want and press `b`.

![Pressing b shows what will be backed up and asks before continuing](docs/demo/confirm.png)

| Key | Action |
|---|---|
| `↑` `↓` | Move |
| `Enter` | Open or close a group |
| `Space` | Tick or untick |
| `/` | Search |
| `b` | Back up what is ticked |
| `?` | Show all keys |
| `q` | Quit |

Then copy two things off this machine and keep them in different places:

1. **The `.husk` file.** Keep it private: its contents are encrypted, but package names, file paths and Git remote URLs can be read without a key.
2. **Your recovery key,** `~/.config/husk/recipient.key`. Nothing else can open the backup.

## Restore on a new machine

1. Install Husk. Use the same username and the same distro family: Arch to Arch, or Debian to Debian.
2. Put `recipient.key` in `~/.config/husk/`. You don't need `husk keygen` here.
3. Run the restore, read the plan, and approve it:

```bash
husk restore backup.husk
```

Files it replaces are kept as `<name>.husk-backup-<time>`.

Private repos need your login, which is not in the backup. Husk checks every remote first and tells you what to fix. If something still fails, run the same command again: it does only what is left.

To restore just a part, name it. `--list` shows what there is:

```bash
husk restore backup.husk --list
husk restore backup.husk --only ~/app --only dotfiles
```

To try it safely first, restore into a separate folder. This installs no packages:

```bash
husk restore backup.husk --target-root /tmp/try
```

## What it saves

| What | Details |
|---|---|
| **Git repos** | Uncommitted changes, untracked files, stashes, local branches, and commits your remote doesn't have. Repos with no remote are saved in full. Found in any folder, at any depth. |
| **Packages** | The ones you installed yourself, from `pacman` or `apt` |
| **Dotfiles** | Shell, Git (with your ignore rules), Neovim, Vim, tmux and SSH client config, plus any you add |
| **Project files** | `.env` and Docker Compose files, even when Git ignores them |
| **App settings** | VS Code, GNOME, Flatpak, oh-my-zsh, terminals, JetBrains IDEs, `npm -g`, `pipx`, `cargo install` and more |
| **AI sessions** | Off by default. Sessions and memory of Claude Code, Codex, Devin, Gemini, Copilot, opencode and Cursor, without logins. Tick them under App settings, and close those tools before you back up. |
| **Other files** | Off by default. Husk lists every other folder and the files Git ignores, with sizes. Tick what you want. |

### Where it looks

Husk searches your whole home folder, so it doesn't matter how you organise it. Whatever it finds and won't save, it tells you:

- **Repos inside hidden app folders or on other drives** are listed but not ticked.
- **Network drives, damaged repos and unreadable folders** are named.
- **Caches, `node_modules` and build output** are skipped, since they can be made again.
- **Hidden settings Husk doesn't know** are not listed. Add them under Extra dotfiles in `husk configure`.

Husk doesn't look for browser passwords, cookies, or SSH and GPG private keys. It does save `.env` files, untracked files and any folders you add, and those can hold secrets.

## Commands

| Command | What it does |
|---|---|
| `husk` | Opens the full-screen interface |
| `husk backup` | Backs up from the command line |
| `husk verify <file>` | Checks that a backup is intact and signed |
| `husk restore <file>` | Shows the plan, asks, then restores |
| `husk configure` | Sets what gets backed up and where |
| `husk keygen` | Creates your signing and recovery keys |

For scheduled backups, turn on `auto_confirm` in `husk configure` and run `husk backup` from cron.

## Security

Contents are encrypted with [age](https://age-encryption.org) and signed with Ed25519. Husk won't restore a file that fails verification, and `--force` can't override that. Unpushed Git work is stored as a standard [Git bundle](https://git-scm.com/docs/git-bundle).

Every change to Husk needs a pull request and must pass the tests, [CodeQL](https://codeql.github.com) and a malware scan with [sclone](https://github.com/gmpaliwal07/sclone). Nobody can skip these checks, and a published release cannot be changed.

Found a vulnerability? Please [report it privately](SECURITY.md).

## Contributing

Tried Husk on a real reinstall? [Tell us how it went](https://github.com/gmpaliwal07/husk/issues/new/choose). To work on the code, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
