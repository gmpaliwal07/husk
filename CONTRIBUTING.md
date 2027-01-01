# Contributing to Husk

The most useful contribution right now is a report from a real move: what you backed up, what came back, and what didn't. [Open an issue](https://github.com/gmpaliwal07/husk/issues/new/choose).

**Never attach a `.husk` file, a key, or unedited `--verbose` output.** They can reveal private paths, repository names and tokens.

## Working on the code

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Work on a branch and open a pull request; nothing can be pushed straight to `master`. It is merged once the tests, CodeQL and the malware scan pass. If you change a workflow, pin every action to an exact commit, and use only GitHub's own.

## Where to start

Fix something that got in your way, or pick an [open issue](https://github.com/gmpaliwal07/husk/issues). For anything larger, open an issue first so we can agree on the approach.

- Add a test for anything that affects what is saved or restored. Use made-up data, never your real files.
- Warn when something can't be saved. Never skip it silently.
- Never run a command that came from an archive.
- To support a simple app, add an entry to [`src/apps/catalog.toml`](src/apps/catalog.toml). No Rust needed.

By contributing, you agree that your work is released under the [MIT License](LICENSE).
