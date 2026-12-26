use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Result};
use ed25519_dalek::VerifyingKey;

use crate::archive::format::{self, Manifest, SignedSections};
use crate::archive::restore::{self, Options, Plan, Report, State};
use crate::archive::staging::Staging;
use crate::discovery::human_size;
use crate::keys::{self, KeyPaths};
use crate::os_detect::{self, OsInfo};
use crate::ui::{self, Style};

const EXIT_FAILED: u8 = 1;
const EXIT_INTEGRITY: u8 = 2;

enum Stop {
    Refused(u8),
    Error(anyhow::Error),
}

impl From<anyhow::Error> for Stop {
    fn from(e: anyhow::Error) -> Self {
        Stop::Error(e)
    }
}

fn refuse<T>(code: u8, msg: impl std::fmt::Display) -> Result<T, Stop> {
    println!("{} {msg}", Style::stdout().bad("REFUSED:"));
    Err(Stop::Refused(code))
}

// Exit codes: 0 = everything restored, 1 = refused / could not run / some steps failed, 2 = integrity verification failed (never overridable).
pub fn run(
    path: &Path,
    force: bool,
    target_root: Option<PathBuf>,
    skip_packages: bool,
    pubkey: Option<&str>,
) -> Result<ExitCode> {
    let opts = Options {
        target_root,
        skip_packages,
    };
    match restore_file(path, force, &opts, pubkey) {
        Ok(code) => Ok(code),
        Err(Stop::Refused(code)) => Ok(ExitCode::from(code)),
        Err(Stop::Error(e)) => Err(e),
    }
}

fn restore_file(
    path: &Path,
    force: bool,
    opts: &Options,
    pubkey: Option<&str>,
) -> Result<ExitCode, Stop> {
    let here = os_detect::detect()?;

    println!("{}", Style::stdout().stage("Checking archive ..."));
    if let Err(e) = format::read_signed_sections(path) {
        return refuse(EXIT_INTEGRITY, format!("{e:#}"));
    }

    let key = super::verify::resolve_pubkey(pubkey, path)?;
    if pubkey.is_some() {
        confirm_foreign_key(&key)?;
    }
    let sections = verify_integrity(path, &key)?;
    check_compat(&sections, &here, force)?;
    let manifest: Manifest =
        serde_json::from_slice(&sections.manifest).map_err(anyhow::Error::from)?;

    let identity = match keys::load_identity(&KeyPaths::new()?) {
        Ok(i) => i,
        Err(e) => return refuse(EXIT_FAILED, format!("{e:#}")),
    };
    let staging = Staging::create()?;
    let members = match restore::extract(path, sections.payload_offset, &identity, &staging.dir) {
        Ok(m) => m,
        Err(e) => return refuse(EXIT_FAILED, format!("{e:#}")),
    };
    let plan = restore::build_plan(manifest, members, opts);

    print_plan(&plan, opts);
    if !ui::confirm("Proceed with restore?", false)? {
        println!("Aborted; nothing was written.");
        return Ok(ExitCode::from(EXIT_FAILED));
    }

    let report = restore::apply(&plan, &here.package_manager, opts);
    print_report(&report);
    Ok(if report.failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILED)
    })
}

fn check_compat(sections: &SignedSections, here: &OsInfo, force: bool) -> Result<(), Stop> {
    let backup = &sections.header.os;
    let style = Style::stdout();
    let system = |os: &OsInfo| {
        let name = format!("{} {}", os.os_id, os.os_version);
        format!(
            "{} ({}, {})",
            name.trim_end(),
            os.kernel_arch,
            os.package_manager
        )
    };
    println!("{}", style.field("Created", &sections.header.created_at));
    println!("{}", style.field("Backed up on", &system(backup)));
    println!("{}", style.field("This machine", &system(here)));
    match restore::check_compat(backup, here, force) {
        Ok(warnings) => {
            for w in warnings {
                println!("{}", style.warning(&w));
            }
            Ok(())
        }
        Err(e) => refuse(EXIT_FAILED, format!("{e:#}")),
    }
}

/// `--pubkey` trusts a key that isn't the user's own, so everything restored is only as trustworthy as that key's owner.
fn confirm_foreign_key(key: &VerifyingKey) -> Result<()> {
    let own = keys::trusted_signers(&KeyPaths::new()?).unwrap_or_default();
    if own.contains(key) {
        return Ok(());
    }
    let style = Style::stdout();
    println!(
        "{}",
        style.warning("--pubkey does not match your own signing key")
    );
    println!("{}", style.field("Signer", &keys::to_hex(key.as_bytes())));
    println!("Everything restored is only as trustworthy as whoever controls that key.");
    let proceed = ui::confirm("Trust this key and continue?", false)?;
    if !proceed {
        bail!("aborted: --pubkey does not match the local default signing key");
    }
    Ok(())
}

/// Integrity failures are final: --force deliberately has no effect here.
fn verify_integrity(path: &Path, key: &VerifyingKey) -> Result<SignedSections, Stop> {
    let (sections, outcome) = format::verify(path, key)?;
    let Some(why) = super::verify::failure_reason(&outcome) else {
        println!(
            "{}",
            Style::stdout().field("Integrity", "signature valid, payload hash matches")
        );
        super::verify::note_unsigned_header(&sections);
        return Ok(sections);
    };
    println!("REFUSED: integrity check failed: {why}");
    println!("         This cannot be overridden with --force.");
    Err(Stop::Refused(EXIT_INTEGRITY))
}

fn print_plan(plan: &Plan, opts: &Options) {
    let style = Style::stdout();
    println!("{}", style.stage("Restore plan"));
    if let Some(r) = &opts.target_root {
        println!("{}", style.field("Target", &style.path(&ui::short_path(r))));
    }
    println!("\n{}", style.table_head());

    let count = |cat: &str| plan.files.iter().filter(|f| f.category == cat).count();
    let skipped = opts.skip_packages || opts.target_root.is_some();
    let package_note = match (plan.packages.is_empty(), skipped) {
        (true, _) => "",
        (_, true) => "will be skipped",
        _ => "will be installed",
    };
    let apps: Vec<&str> = plan
        .software
        .iter()
        .map(|s| s.record.app.as_str())
        .collect();
    let size = |cat: &str| {
        let files = plan.files.iter().filter(|f| f.category == cat);
        human_size(files.map(|f| f.size).sum())
    };
    for (name, items, size, note) in [
        ("Packages", plan.packages.len(), String::new(), package_note),
        ("Dotfiles", count("dotfile"), size("dotfile"), ""),
        ("Git repos", plan.repos.len(), String::new(), ""),
        (
            "Compose files",
            count("compose"),
            size("compose"),
            "containers are not started",
        ),
        ("Env files", count("env"), size("env"), ""),
        (
            "App settings",
            apps.len(),
            String::new(),
            &ui::first_few(&apps, 3),
        ),
    ] {
        let (size, note) = if items == 0 {
            ("", "")
        } else {
            (size.as_str(), note)
        };
        println!("{}", style.row(None, name, items, size, note));
    }
    print_personal(plan, style);

    if !plan.repos.is_empty() {
        println!("\n{}", style.stage("Git repos"));
        for r in &plan.repos {
            let how = if r.exists {
                style.changed("already here, add to it")
            } else if r.record.remote_url.is_some() {
                style.good("clone")
            } else if r.refs.is_some() {
                style.good("recreate from backup")
            } else {
                style.bad("CANNOT be restored")
            };
            println!(
                "    {}  {}  {how}",
                style.path(&ui::fit(&ui::short_path(&r.target), 32)),
                style.branch(&ui::fit(ui::branch_label(&r.record.branch), 14))
            );
        }
    }

    let replaced: Vec<_> = plan
        .files
        .iter()
        .filter(|f| f.category != "personal" && f.state == State::Differs)
        .collect();
    if !replaced.is_empty() {
        let n = ui::plural(replaced.len() as u64, "existing file", "existing files");
        println!("\n{}", style.warning(&format!("{n} will be replaced")));
        for f in replaced {
            println!("    {}", style.path(&ui::short_path(&f.target)));
        }
        println!("Old versions are kept as <name>.husk-backup-<time>.");
    }
    if !plan.warnings.is_empty() {
        println!();
        for w in &plan.warnings {
            println!("{}", style.warning(w));
        }
    }
    println!();
}

fn print_personal(plan: &Plan, style: Style) {
    let personal: Vec<_> = plan
        .files
        .iter()
        .filter(|f| f.category == "personal")
        .collect();
    if personal.is_empty() {
        return;
    }
    let total: u64 = personal.iter().map(|f| f.size).sum();
    let count = |state: State| personal.iter().filter(|f| f.state == state).count();
    println!(
        "{}",
        style.row(
            None,
            "Personal files",
            personal.len(),
            &human_size(total),
            ""
        )
    );
    println!(
        "     {} new, {} unchanged, {} replaced (old versions kept)",
        count(State::New),
        count(State::Identical),
        count(State::Differs)
    );
}

fn print_report(report: &Report) {
    let style = Style::stdout();
    let done = if report.failed.is_empty() {
        "Restore complete"
    } else {
        "Restore finished with errors"
    };
    println!("\n{}", style.stage(done));
    println!("{}", style.field("Succeeded", &report.ok.len().to_string()));
    println!(
        "{}",
        style.field("Failed", &report.failed.len().to_string())
    );
    for f in &report.failed {
        println!("{} {f}", style.bad("error:"));
    }
    if !report.manual.is_empty() {
        println!("\n{}", style.stage("Left for you to do"));
        for m in &report.manual {
            println!("  {m}");
        }
    }
    if !report.compose_commands.is_empty() {
        println!("\n{}", style.stage("Start containers when ready"));
        for c in &report.compose_commands {
            println!("  {c}");
        }
    }
}
