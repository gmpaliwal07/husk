//! Full-screen interface. It shows what discovery really found and hands picks to the same
//! backup code as the command line; it holds no archive, install or crypto logic.

mod app;
mod view;

use std::io::IsTerminal;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use anyhow::{bail, Result};
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::DefaultTerminal;

use crate::archive::format;
use crate::commands::backup;
use crate::config::Config;
use crate::discovery::{self, AssetCatalog, DiscoveryOptions};
use crate::keys::{self, KeyPaths};
use crate::os_detect;
use app::{Action, App, LastBackup, Scan};

pub(crate) enum Found {
    Backup {
        folder: String,
        newest: Option<LastBackup>,
    },
    Catalog(Box<AssetCatalog>),
    Failed(String),
}

pub fn run() -> Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("the interface needs a terminal; see `husk --help` for commands");
    }
    // Loads the app catalog now, so a warning about it cannot land on the drawn screen.
    crate::apps::registry();
    let mut app = App::new(KeyPaths::new()?.signing.exists());
    // Also restores the terminal if we panic.
    let mut terminal = ratatui::try_init()?;
    let result = event_loop(&mut terminal, &mut app);
    ratatui::restore();
    match result? {
        Action::Backup => match app.take_picks() {
            Some((catalog, env_left_out)) => backup::run_picked(catalog, env_left_out),
            None => Ok(()),
        },
        _ => Ok(()),
    }
}

fn event_loop(terminal: &mut DefaultTerminal, app: &mut App) -> Result<Action> {
    let palette = view::Palette::detect();
    let mut results = start_scan();
    let mut changed = true;
    loop {
        // While scanning, the elapsed time moves too.
        changed |= matches!(app.scan, Scan::Running(_));
        while let Ok(found) = results.try_recv() {
            app.receive(found);
            changed = true;
        }
        if changed {
            terminal.draw(|frame| view::draw(frame, app, &palette))?;
        }
        changed = event::poll(Duration::from_millis(100))?;
        if !changed {
            continue;
        }
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match app.on_key(key) {
                Action::None => {}
                Action::Rescan => results = start_scan(),
                done => return Ok(done),
            }
        }
    }
}

fn start_scan() -> Receiver<Found> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        if let Err(e) = scan(&tx) {
            let _ = tx.send(Found::Failed(format!("{e:#}")));
        }
    });
    rx
}

/// Read-only. A send fails only when the interface is gone, and then nobody needs the result.
fn scan(tx: &Sender<Found>) -> Result<()> {
    let os = os_detect::detect()?;
    let home = backup::home_dir()?;
    let cfg = Config::load()?.unwrap_or_default();
    let resolved = cfg.resolve(&home)?;

    let folder = resolved.output_default.parent().unwrap_or(&home);
    let _ = tx.send(Found::Backup {
        folder: crate::ui::short_path(folder),
        newest: newest_backup(folder),
    });

    let mut roots = discovery::dev_roots(&home);
    for extra in &resolved.extra_scan_roots {
        if extra.is_dir() && !roots.contains(extra) {
            roots.push(extra.clone());
        }
    }
    let opts = DiscoveryOptions {
        exclude_repos: resolved.exclude_repos.clone(),
        excludes: resolved.excludes.clone(),
        extra_dotfiles: resolved.extra_dotfiles.clone(),
        skip_repos: false,
    };
    let catalog = discovery::discover_assets(&home, &os, &roots, &opts);
    let _ = tx.send(Found::Catalog(Box::new(catalog)));
    Ok(())
}

fn newest_backup(folder: &std::path::Path) -> Option<LastBackup> {
    let trusted = KeyPaths::new()
        .and_then(|p| keys::trusted_signers(&p))
        .unwrap_or_default();
    std::fs::read_dir(folder)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "husk"))
        .filter_map(|p| format::read_signed_sections(&p).ok())
        .map(|s| LastBackup {
            signed_by_you: trusted.iter().any(|k| format::signed_by(&s, k))
                && s.header_check() != format::HeaderCheck::Changed,
            created: s.header.created_at,
        })
        .max_by(|a, b| a.created.cmp(&b.created))
}
