use std::env;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::archive::format::{self, EnvLeftOut, Selection};
use crate::config::{self, Categories, Config, Resolved};
use crate::discovery::{self, human_size, AssetCatalog, DiscoveryOptions, GitRepoEntry};
use crate::keys::{self, KeyPaths};
use crate::os_detect::{self, OsInfo};
use crate::personal::{self, FolderScan};
use crate::ui::{self, Style};

pub struct Args {
    pub interactive: bool,
    pub configure: bool,
    pub output: Option<PathBuf>,
    pub verbose: bool,
}

pub fn home_dir() -> Result<PathBuf> {
    Ok(PathBuf::from(
        env::var_os("HOME").context("$HOME is not set")?,
    ))
}

struct PersonalPlan {
    scans: Vec<FolderScan>,
    totals: personal::Capped,
    include: bool,
    error: Option<String>,
}

pub fn run(args: Args) -> Result<()> {
    let os = os_detect::detect()?;
    let key_paths = KeyPaths::new()?;
    let signing_key = keys::load_signing_key(&key_paths)?;
    let recipient = keys::load_recipient(&key_paths)?;
    let home = home_dir()?;

    if args.configure {
        super::configure::run()?;
    }

    let loaded = Config::load()?;
    let first_run = loaded.is_none();
    let interactive = args.interactive || first_run;
    let cfg = loaded.unwrap_or_default();
    let resolved = cfg.resolve(&home)?;
    check_can_prompt(&cfg, interactive, first_run)?;

    let mut catalog = discover(&resolved, &cfg, &os, &home, interactive);
    let (optional, repos) = catalog
        .git_repos
        .into_iter()
        .partition(|r| r.optional.is_some());
    catalog.git_repos = repos;
    let included = if first_run {
        [true; 6]
    } else {
        cfg.categories.to_array()
    };
    print_overview(&catalog, &cfg, included, args.verbose);
    print_not_saved(
        &catalog,
        &optional,
        &resolved.personal_folders,
        args.verbose,
    );

    let mut personal = plan_personal(&cfg, &resolved);
    let chosen = choose_categories(&catalog, included, interactive)?;

    let software = if chosen[5] {
        capture_software(&catalog.software, &|id| cfg.software_enabled(id))
    } else {
        Vec::new()
    };
    let mut selection = Selection {
        packages: if chosen[0] {
            catalog.packages.packages
        } else {
            Vec::new()
        },
        dotfiles: if chosen[1] {
            catalog.dotfiles
        } else {
            Vec::new()
        },
        repos: if chosen[2] {
            catalog.git_repos
        } else {
            Vec::new()
        },
        compose_files: if chosen[3] {
            catalog.docker_compose
        } else {
            Vec::new()
        },
        env_files: if chosen[4] {
            catalog.env_files
        } else {
            Vec::new()
        },
        env_left_out: if chosen[4] {
            EnvLeftOut::None
        } else {
            EnvLeftOut::All
        },
        excludes: resolved.excludes.clone(),
        personal: Vec::new(),
        software,
    };

    // With auto_confirm the user already accepted whole-file copies in `husk configure`.
    if personal.include && !cfg.behavior.auto_confirm {
        personal.include = confirm_personal(&personal.totals)?;
    }
    if personal.include {
        selection.personal =
            personal::select_files(&personal.scans, cfg.personal_files.max_file_bytes);
    }

    // `managed`: a timestamped file under output.default_path; only those are ever pruned.
    let (out_path, managed) = pick_output(args.output.as_deref(), first_run, &resolved, &home)?;
    confirm_write(&out_path, &cfg, interactive)?;
    config::ensure_parent(&out_path)?;

    eprintln!("{}", Style::stderr().stage("Saving ..."));
    let report = format::write(&out_path, &os, &selection, &signing_key, &recipient)?;
    print_report(&out_path, &report);

    if managed && cfg.output.keep_last_n > 0 {
        prune_old(&resolved, cfg.output.keep_last_n);
    }
    if personal.include {
        eprintln!(
            "  Personal files: {} files, {}",
            selection.personal.len(),
            human_size(selection.personal.iter().map(|p| p.size_bytes).sum())
        );
    }
    if first_run {
        offer_save_config(chosen)?;
    }

    // The backup is written and valid; still exit non-zero so cron notices.
    match personal.error {
        Some(msg) => bail!("{msg}"),
        None => Ok(()),
    }
}

pub fn run_picked(catalog: AssetCatalog, env_left_out: Vec<PathBuf>) -> Result<()> {
    let os = os_detect::detect()?;
    let key_paths = KeyPaths::new()?;
    let signing_key = keys::load_signing_key(&key_paths)?;
    let recipient = keys::load_recipient(&key_paths)?;
    let home = home_dir()?;
    let cfg = Config::load()?.unwrap_or_default();
    let resolved = cfg.resolve(&home)?;

    let picked: Vec<FolderScan> = catalog.other.into_iter().map(|o| o.scan).collect();
    let cap = cfg.personal_files.max_file_bytes;
    let personal = personal::select_files(&picked, cap);
    let skipped = personal::sum_capped(&picked, cap);
    if skipped.skipped_files > 0 {
        eprintln!(
            "{}",
            Style::stderr().warning(&format!(
                "{} over your size limit will NOT be saved ({})",
                ui::plural(skipped.skipped_files as u64, "file", "files"),
                human_size(skipped.skipped_bytes)
            ))
        );
    }

    let input = ui::ask("Save backup as", "./backup.husk")?;
    let out_path = config::expand_tilde(&input, &home);
    confirm_write(&out_path, &cfg, true)?;
    config::ensure_parent(&out_path)?;

    eprintln!("{}", Style::stderr().stage("Saving ..."));
    let selection = Selection {
        packages: catalog.packages.packages,
        dotfiles: catalog.dotfiles,
        repos: catalog.git_repos,
        compose_files: catalog.docker_compose,
        env_files: catalog.env_files,
        env_left_out: EnvLeftOut::These(env_left_out),
        excludes: resolved.excludes.clone(),
        personal,
        software: capture_software(&catalog.software, &|_| true),
    };
    let report = format::write(&out_path, &os, &selection, &signing_key, &recipient)?;
    print_report(&out_path, &report);
    if cfg.personal_files.enabled {
        eprintln!("Personal folders are not in this backup. `husk backup` includes them.");
    }
    Ok(())
}

fn check_can_prompt(cfg: &Config, interactive: bool, first_run: bool) -> Result<()> {
    let tty = std::io::stdin().is_terminal();
    if interactive && !tty {
        bail!(
            "interactive mode needs a terminal. {}",
            if first_run {
                "No config exists yet: run `husk configure` in a terminal once to create one."
            } else {
                "Drop --interactive to use the saved config."
            }
        );
    }
    if !interactive && !cfg.behavior.auto_confirm && !tty {
        bail!(
            "stdin is not a terminal and behavior.auto_confirm is false, so there is nobody to \
             confirm the backup. Set `auto_confirm = true` in {} for unattended runs.",
            config::config_path()?.display()
        );
    }
    Ok(())
}

fn plan_personal(cfg: &Config, resolved: &Resolved) -> PersonalPlan {
    let cap = cfg.personal_files.max_file_bytes;
    let ceiling = cfg.personal_files.max_total_bytes;
    let mut scans = Vec::new();
    if cfg.personal_files.enabled {
        eprintln!("Measuring personal files (full directory walk) ...");
        for folder in &resolved.personal_folders {
            if folder.is_dir() {
                scans.push(personal::scan_folder(folder, &resolved.personal_excludes));
            } else {
                eprintln!(
                    "  {}",
                    Style::stderr().warning(&format!(
                        "personal folder {} does not exist; skipped",
                        ui::short_path(folder)
                    ))
                );
            }
        }
        print_personal(&scans, cap, ceiling);
    }

    let totals = personal::sum_capped(&scans, cap);
    let mut include = !scans.is_empty();
    let mut error = None;
    if include && ceiling > 0 && totals.bytes > ceiling {
        include = false;
        let msg = format!(
            "personal files are {} but personal_files.max_total_bytes is {}; they were NOT \
             backed up this run. Re-run `husk configure` to review and raise the ceiling.",
            human_size(totals.bytes),
            human_size(ceiling)
        );
        eprintln!("  {}", Style::stderr().warning(&msg));
        error = Some(msg);
    }
    PersonalPlan {
        scans,
        totals,
        include,
        error,
    }
}

fn choose_categories(
    catalog: &AssetCatalog,
    included: [bool; 6],
    interactive: bool,
) -> Result<[bool; 6]> {
    if interactive {
        select_categories(catalog, included)
    } else {
        Ok(included)
    }
}

fn confirm_personal(totals: &personal::Capped) -> Result<bool> {
    let include = ui::confirm(
        &format!(
            "Include personal files ({} files, {})?",
            totals.files,
            human_size(totals.bytes)
        ),
        false,
    )?;
    if !include {
        eprintln!("Personal files left out of this run.");
    }
    Ok(include)
}

/// Returns the output path and whether it is a managed (timestamped, prunable) file.
fn pick_output(
    explicit: Option<&Path>,
    first_run: bool,
    resolved: &Resolved,
    home: &Path,
) -> Result<(PathBuf, bool)> {
    if let Some(p) = explicit {
        return Ok((config::expand_tilde(&p.to_string_lossy(), home), false));
    }
    if first_run {
        let input = ui::ask("Save backup as", "./backup.husk")?;
        return Ok((config::expand_tilde(&input, home), false));
    }
    // Never overwrite an earlier backup: if this second is taken, use the next free one.
    let mut now = chrono::Local::now();
    let mut path = config::timestamped_path(&resolved.output_default, now);
    while path.exists() {
        now += chrono::Duration::seconds(1);
        path = config::timestamped_path(&resolved.output_default, now);
    }
    Ok((path, true))
}

fn confirm_write(out_path: &Path, cfg: &Config, interactive: bool) -> Result<()> {
    let unattended = cfg.behavior.auto_confirm && !interactive;
    if !interactive && !cfg.behavior.auto_confirm {
        let go = ui::confirm(
            &format!("Write backup to {}?", ui::short_path(out_path)),
            true,
        )?;
        if !go {
            bail!("aborted; nothing was written");
        }
    }
    if !out_path.exists() {
        return Ok(());
    }
    if unattended {
        eprintln!("Overwriting existing {} (auto_confirm)", out_path.display());
        return Ok(());
    }
    let question = format!("{} exists. Overwrite it?", ui::short_path(out_path));
    let overwrite = ui::confirm(&question, false)?;
    if !overwrite {
        bail!("not overwriting {}", out_path.display());
    }
    Ok(())
}

fn print_report(out_path: &Path, report: &format::WriteReport) {
    let style = Style::stderr();
    for w in &report.warnings {
        eprintln!("{}", style.warning(w));
    }
    let done = match report.warnings.len() as u64 {
        0 => "Backup complete".to_string(),
        n => format!(
            "Backup written, with {}",
            ui::plural(n, "warning", "warnings")
        ),
    };
    let path = ui::short_path(out_path);
    eprintln!("{}", style.stage(&done));
    eprintln!("{}", style.field("File", &style.path(&path)));
    eprintln!(
        "{}",
        style.field("Size", &style.good(&human_size(report.total_bytes)))
    );
    eprintln!(
        "{}",
        style.field("Files inside", &report.members.to_string())
    );
    eprintln!(
        "{}",
        style.field("Check it with", &format!("husk verify {path}"))
    );
}

/// A prune failure only warns: the new backup is already safely written.
fn prune_old(resolved: &Resolved, keep: u32) {
    match config::prune(&resolved.output_default, keep) {
        Ok(removed) => {
            for p in removed {
                eprintln!("  pruned old backup {}", p.display());
            }
        }
        Err(e) => eprintln!(
            "  {}",
            Style::stderr().warning(&format!("could not prune old backups: {e:#}"))
        ),
    }
}

fn offer_save_config(chosen: [bool; 6]) -> Result<()> {
    let save = ui::confirm("Remember these choices for next time?", true)?;
    if save {
        let cfg = Config {
            categories: Categories::from_array(chosen),
            ..Config::default()
        };
        let path = cfg.save()?;
        eprintln!("Saved {} (edit with `husk configure`)", path.display());
    }
    Ok(())
}

/// Scan dev roots plus configured extras; prompts for a root only when interactive.
pub fn discover(
    resolved: &Resolved,
    cfg: &Config,
    os: &OsInfo,
    home: &Path,
    interactive: bool,
) -> AssetCatalog {
    let style = Style::stderr();
    for extra in resolved.extra_scan_roots.iter().filter(|p| !p.is_dir()) {
        eprintln!(
            "{}",
            style.warning(&format!(
                "extra_scan_roots entry {} is not a directory; skipped",
                ui::short_path(extra)
            ))
        );
    }
    eprintln!("{}", style.stage("Looking through your home folder ..."));
    let opts = DiscoveryOptions {
        extra_roots: resolved.extra_scan_roots.clone(),
        exclude_repos: resolved.exclude_repos.clone(),
        excludes: resolved.excludes.clone(),
        extra_dotfiles: resolved.extra_dotfiles.clone(),
        skip_repos: !cfg.categories.git_repos && !interactive,
    };
    discovery::discover_assets(home, os, &opts)
}

const CATEGORY_LABELS: [&str; 6] = [
    "Packages",
    "Dotfiles",
    "Git repos",
    "Compose files",
    "Env files",
    "App settings",
];

fn category_counts(c: &AssetCatalog) -> [usize; 6] {
    [
        c.packages.explicit_count,
        c.dotfiles.len(),
        c.git_repos.len(),
        c.docker_compose.len(),
        c.env_files.len(),
        c.software.len(),
    ]
}

pub fn select_categories(catalog: &AssetCatalog, defaults: [bool; 6]) -> Result<[bool; 6]> {
    let offered = offered_categories(category_counts(catalog));
    if offered.is_empty() {
        return Ok(defaults);
    }
    let ticked: Vec<bool> = offered.iter().map(|&i| defaults[i]).collect();
    let chosen = ui::pick("Include", &ticked)?;
    Ok(merge_choice(defaults, &offered, &chosen))
}

fn offered_categories(counts: [usize; 6]) -> Vec<usize> {
    (0..counts.len()).filter(|&i| counts[i] > 0).collect()
}

/// Categories that were not offered keep their setting, so a saved config does not turn off something merely because there was none of it today.
fn merge_choice(defaults: [bool; 6], offered: &[usize], chosen: &[bool]) -> [bool; 6] {
    let mut flags = defaults;
    for (&category, &on) in offered.iter().zip(chosen) {
        flags[category] = on;
    }
    flags
}

pub fn to_flags(chosen: Vec<usize>) -> [bool; 6] {
    let mut flags = [false; 6];
    for i in chosen {
        flags[i] = true;
    }
    flags
}

/// Capture each enabled app; a failing handler is reported and skipped.
fn capture_software(
    found: &[crate::apps::SoftwareFound],
    enabled: &dyn Fn(&str) -> bool,
) -> Vec<crate::apps::AppConfigEntry> {
    let mut out = Vec::new();
    for f in found {
        if !enabled(&f.id) {
            continue;
        }
        let Some(handler) = crate::apps::find(&f.id) else {
            continue;
        };
        match handler.capture() {
            Ok(entry) => {
                let skipped = crate::apps::str_list(&entry.data, "skipped");
                for s in skipped.iter().take(5) {
                    eprintln!(
                        "  {}",
                        Style::stderr().warning(&format!("{}: not saved: {s}", f.name))
                    );
                }
                if skipped.len() > 5 {
                    let n = ui::plural(skipped.len() as u64 - 5, "file", "files");
                    eprintln!("  {}: {n} more not saved", f.name);
                }
                out.push(entry);
            }
            Err(e) => eprintln!(
                "  {}",
                Style::stderr().warning(&format!("{} settings NOT saved: {e:#}", f.name))
            ),
        }
    }
    out
}

fn print_personal(scans: &[FolderScan], max_file_bytes: u64, ceiling: u64) {
    let style = Style::stderr();
    let t = personal::sum_capped(scans, max_file_bytes);
    let note = if ceiling > 0 {
        format!("limit {}", human_size(ceiling))
    } else {
        String::new()
    };
    let size = human_size(t.bytes);
    eprintln!(
        "{}",
        style.row(None, "Personal files", t.files, &size, &note)
    );
    for s in scans {
        let c = s.capped(max_file_bytes);
        eprintln!(
            "    {}  {:>9}   {} files",
            ui::fit(&ui::short_path(&s.folder), 32),
            human_size(c.bytes),
            c.files
        );
        if c.skipped_files > 0 {
            let skipped = format!(
                "{} over the size limit will NOT be saved ({})",
                ui::plural(c.skipped_files as u64, "file", "files"),
                human_size(c.skipped_bytes)
            );
            eprintln!("      {}", style.warning(&skipped));
        }
        if s.unreadable > 0 {
            let n = ui::plural(s.unreadable as u64, "entry", "entries");
            eprintln!(
                "      {}",
                style.warning(&format!("{n} unreadable, will NOT be saved"))
            );
        }
        if !s.repo_roots.is_empty() {
            let n = ui::plural(s.repo_roots.len() as u64, "Git repo", "Git repos");
            eprintln!("      {}", style.dim(&format!("includes {n}")));
        }
    }
}

pub fn print_overview(c: &AssetCatalog, cfg: &Config, included: [bool; 6], verbose: bool) {
    let style = Style::stderr();
    let counts = category_counts(c);
    let total = |sizes: &mut dyn Iterator<Item = u64>| human_size(sizes.sum());

    if let Some(err) = &c.packages.error {
        eprintln!(
            "{}",
            style.warning(&format!("The package list will NOT be saved: {err}"))
        );
    }

    let mut repo_notes = Vec::new();
    let dirty = c.git_repos.iter().filter(|r| r.has_uncommitted_changes);
    let no_remote = c.git_repos.iter().filter(|r| r.remote_url.is_none());
    for (n, what) in [
        (dirty.count(), "modified"),
        (no_remote.count(), "without a remote"),
    ] {
        if n > 0 {
            repo_notes.push(format!("{n} {what}"));
        }
    }
    let apps: Vec<&str> = c
        .software
        .iter()
        .filter(|s| cfg.software_enabled(&s.id))
        .map(|s| s.id.as_str())
        .collect();
    let off: Vec<&str> = c
        .software
        .iter()
        .filter(|s| !cfg.software_enabled(&s.id))
        .map(|s| s.id.as_str())
        .collect();
    let mut app_note = ui::first_few(&apps, if off.is_empty() { 3 } else { 1 });
    if !off.is_empty() {
        app_note.push_str(&format!(" (off: {})", ui::first_few(&off, 1)));
    }
    let sizes = [
        String::new(),
        total(&mut c.dotfiles.iter().map(|d| d.size_bytes)),
        total(&mut c.git_repos.iter().map(|r| r.size_bytes)),
        String::new(),
        total(&mut c.env_files.iter().map(|f| f.size_bytes)),
        String::new(),
    ];
    let notes = [
        c.packages.manager.clone(),
        String::new(),
        repo_notes.join(", "),
        String::new(),
        "may contain passwords and keys".into(),
        app_note,
    ];
    eprintln!("\n{}", style.table_head());
    let offered = offered_categories(counts);
    for i in 0..counts.len() {
        let line = match offered.iter().position(|&o| o == i) {
            None => style.row(None, CATEGORY_LABELS[i], 0, "", ""),
            Some(pos) => {
                let note = if included[i] {
                    notes[i].as_str()
                } else {
                    "off in your config"
                };
                style.row(
                    Some(pos + 1),
                    CATEGORY_LABELS[i],
                    counts[i],
                    &sizes[i],
                    note,
                )
            }
        };
        eprintln!("{line}");
    }
    eprintln!();

    if !c.git_repos.is_empty() {
        let commits: u64 = c.git_repos.iter().map(|r| r.local_commits).sum();
        let stashes: usize = c.git_repos.iter().map(|r| r.stashes).sum();
        if commits > 0 || stashes > 0 {
            eprintln!(
                "Git repos include {} not on a remote, and {}.",
                ui::plural(commits, "commit", "commits"),
                ui::plural(stashes as u64, "stash", "stashes")
            );
        }
        let logins = c.git_repos.iter().filter(|r| r.url_had_login).count();
        if logins > 0 {
            let n = ui::plural(logins as u64, "remote URL contains", "remote URLs contain");
            eprintln!(
                "{}",
                style.warning(&format!("{n} a login, which will NOT be saved"))
            );
        }
    }
    for k in cfg.unknown_software_keys() {
        eprintln!(
            "{}",
            style.warning(&format!("unknown app {k:?} under [software] in the config"))
        );
    }
    if verbose {
        print_details(c, cfg.behavior.warn_on_duplicate_clones);
    } else {
        eprintln!("Use --verbose to list every item.");
    }
    eprintln!();
}

/// Everything found that this backup leaves out, so nothing is lost without a word.
fn print_not_saved(
    c: &AssetCatalog,
    optional: &[GitRepoEntry],
    personal_folders: &[PathBuf],
    verbose: bool,
) {
    let style = Style::stderr();
    for n in &c.notices {
        eprintln!("{}", style.warning(n));
    }
    let (work, copies): (Vec<_>, Vec<_>) = optional.iter().partition(|r| r.has_unsaved_work());
    let other: Vec<_> = c
        .other
        .iter()
        .filter(|o| {
            !personal_folders
                .iter()
                .any(|p| o.scan.folder.starts_with(p))
        })
        .collect();
    if optional.is_empty() && other.is_empty() {
        return;
    }
    eprintln!("{}", style.stage("Found, but NOT in this backup"));
    for r in &work {
        let why = r.optional.map_or("", |o| o.reason());
        eprintln!(
            "    {}  {}",
            style.path(&ui::fit(&ui::short_path(&r.path), 44)),
            style.changed(&format!("Git repo with work only here, {why}"))
        );
    }
    let shown = if verbose { other.len() } else { 8 };
    for o in other.iter().take(shown) {
        eprintln!(
            "    {}  {:>9}   {}{}",
            style.path(&ui::fit(&ui::short_path(&o.scan.folder), 44)),
            human_size(o.scan.total_bytes),
            ui::plural(o.scan.files.len() as u64, "file", "files"),
            if o.ignored_by_git {
                " ignored by Git"
            } else {
                ""
            }
        );
    }
    if other.len() > shown {
        let rest = &other[shown..];
        eprintln!(
            "    and {} ({}); --verbose lists them",
            ui::plural(rest.len() as u64, "more folder", "more folders"),
            human_size(rest.iter().map(|o| o.scan.total_bytes).sum())
        );
    }
    if !copies.is_empty() {
        eprintln!(
            "    {} with nothing unsaved, in tool folders or on other drives",
            ui::plural(copies.len() as u64, "Git repo", "Git repos")
        );
        if verbose {
            copies.iter().for_each(|r| print_file(&r.path, None));
        }
    }
    eprintln!("Run `husk` to tick any of these. Other hidden settings: Extra dotfiles in `husk configure`.\n");
}

fn print_details(c: &AssetCatalog, show_duplicates: bool) {
    let style = Style::stderr();
    let heading = |i: usize| eprintln!("\n{}", style.stage(CATEGORY_LABELS[i]));

    if !c.dotfiles.is_empty() {
        heading(1);
        for d in &c.dotfiles {
            print_file(&d.path, Some(d.size_bytes));
        }
    }
    if !c.git_repos.is_empty() {
        heading(2);
        for r in &c.git_repos {
            let edits = if r.has_uncommitted_changes {
                format!("edits {}", human_size(r.size_bytes))
            } else {
                String::new()
            };
            let line = format!(
                "    {}  {}  {}",
                style.path(&ui::fit(&ui::short_path(&r.path), 36)),
                style.branch(&ui::fit(ui::branch_label(&r.branch), 18)),
                style.changed(&edits)
            );
            eprintln!("{}", line.trim_end());
            let mut local = Vec::new();
            if r.local_commits > 0 {
                local.push(ui::plural(r.local_commits, "local commit", "local commits"));
            }
            if r.stashes > 0 {
                local.push(ui::plural(r.stashes as u64, "stash", "stashes"));
            }
            if !local.is_empty() {
                eprintln!("      {}", style.good(&local.join(", ")));
            }
            if let Some(main) = &r.worktree_of {
                let note = format!("worktree of {}", ui::short_path(main));
                eprintln!("      {}", style.dim(&note));
                continue;
            }
            let from = r.remote_url.as_deref().map(ui::safe_url);
            let from = from.unwrap_or_else(|| "no remote".into());
            eprintln!("      {}", style.dim(&from));
            if show_duplicates {
                for other in &r.duplicate_of {
                    let note = format!("same remote and branch as {}", ui::short_path(other));
                    eprintln!("      {}", style.dim(&note));
                }
            }
        }
    }
    if !c.docker_compose.is_empty() {
        heading(3);
        for p in &c.docker_compose {
            print_file(p, None);
        }
    }
    if !c.env_files.is_empty() {
        heading(4);
        for f in &c.env_files {
            print_file(&f.path, Some(f.size_bytes));
        }
    }
    if !c.software.is_empty() {
        heading(5);
        for s in &c.software {
            eprintln!("    {}", s.name);
        }
    }
}

fn print_file(path: &Path, size: Option<u64>) {
    let style = Style::stderr();
    match size {
        Some(size) => eprintln!(
            "    {}  {}",
            style.path(&ui::fit(&ui::short_path(path), 60)),
            style.good(&format!("{:>9}", human_size(size)))
        ),
        None => eprintln!("    {}", style.path(&ui::short_path(path))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_categories_are_not_offered_and_keep_their_setting() {
        let offered = offered_categories([224, 4, 15, 0, 0, 7]);
        assert_eq!(offered, [0, 1, 2, 5]);
        let defaults = [true, true, true, true, false, true];
        let flags = merge_choice(defaults, &offered, &[false, true, true, false]);
        assert_eq!(flags, [false, true, true, true, false, false]);
    }
}
