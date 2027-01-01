//! Restore engine: compat check, extract to private staging, plan, apply.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Seek};
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{anyhow, bail, Context, Result};

use crate::archive::format::{unsanitize_path, Manifest, RepoRecord};
use crate::archive::gitwork::{self, GitWork};
use crate::archive::journal::{app_key, file_key, package_key, repo_key, Journal};
use crate::archive::only::Only;
use crate::os_detect::OsInfo;
use crate::ui::{safe_url, Progress, Style};

pub struct Options {
    pub target_root: Option<PathBuf>,
    pub skip_packages: bool,
}

pub fn check_compat(backup: &OsInfo, here: &OsInfo, force: bool) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    if backup.os_family != here.os_family {
        bail!(
            "OS family mismatch: backup is '{}', this machine is '{}'. Refusing; --force does not override this.",
            backup.os_family, here.os_family
        );
    }
    if backup.kernel_arch != here.kernel_arch {
        bail!(
            "architecture mismatch: backup is '{}', this machine is '{}'. Refusing; --force does not override this.",
            backup.kernel_arch, here.kernel_arch
        );
    }
    if backup.os_id != here.os_id {
        let msg = format!(
            "distro differs: backup is '{}', this machine is '{}' (same family '{}')",
            backup.os_id, here.os_id, here.os_family
        );
        if !force {
            bail!("{msg}. Re-run with --force to restore anyway.");
        }
        warnings.push(format!("{msg} - continuing because of --force"));
    }
    if backup.package_manager != here.package_manager {
        warnings.push(format!(
            "package manager differs: backup used '{}', this machine uses '{}'; package names may not map 1:1",
            backup.package_manager, here.package_manager
        ));
    }
    let binary = match here.package_manager.as_str() {
        "apt" => "apt-get",
        other => other,
    };
    if !on_path(binary) {
        warnings.push(format!(
            "'{binary}' not found on PATH; package installation will fail and be reported"
        ));
    }
    Ok(warnings)
}

fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
}

#[derive(Clone, Debug)]
pub enum Source {
    File(PathBuf),
    Link(PathBuf),
}

#[derive(Debug)]
pub struct Member {
    pub name: PathBuf,
    pub source: Source,
    pub mode: u32,
}

struct Tracked<'a> {
    inner: File,
    progress: &'a mut Progress,
}

impl io::Read for Tracked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.advance(n as u64);
        Ok(n)
    }
}

/// Decrypts the payload into `staging`; nothing is written outside it.
pub fn extract(
    husk: &Path,
    payload_offset: u64,
    identity: &age::x25519::Identity,
    staging: &Path,
    wanted: &dyn Fn(&Path) -> bool,
) -> Result<Vec<Member>> {
    let mut f = File::open(husk)?;
    f.seek(io::SeekFrom::Start(payload_offset))?;
    let size = f.metadata()?.len().saturating_sub(payload_offset);
    let mut progress = Progress::new(size);
    progress.item("Decrypting the backup", size);
    let f = Tracked {
        inner: f,
        progress: &mut progress,
    };
    let decryptor = age::Decryptor::new(f).context("payload is not a valid age stream")?;
    if decryptor.is_scrypt() {
        bail!("payload is not recipient-encrypted");
    }
    let reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|e| anyhow!("cannot decrypt payload with this identity: {e}"))?;
    let mut archive = tar::Archive::new(zstd::Decoder::new(reader)?);

    let mut members = Vec::new();
    for (i, entry) in archive.entries()?.enumerate() {
        let mut entry = entry.context("payload is corrupt or truncated")?;
        let name = entry.path()?.into_owned();
        if !wanted(&name) {
            continue;
        }
        let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
        match entry.header().entry_type() {
            // Husk up to 0.1.2 stored files with gaps, such as disk images, as the second kind.
            tar::EntryType::Regular | tar::EntryType::GNUSparse => {
                let dest = staging.join(i.to_string());
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&dest)?;
                io::copy(&mut entry, &mut out)?;
                members.push(Member {
                    name,
                    source: Source::File(dest),
                    mode,
                });
            }
            tar::EntryType::Symlink => {
                if let Some(target) = entry.link_name()? {
                    members.push(Member {
                        name,
                        source: Source::Link(target.into_owned()),
                        mode,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(members)
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    New,
    Identical,
    Differs,
}

pub struct FileItem {
    pub category: &'static str,
    pub size: u64,
    pub target: PathBuf,
    pub source: Source,
    pub mode: u32,
    pub state: State,
}

pub struct RelItem {
    pub rel: PathBuf,
    pub source: Source,
    pub mode: u32,
}

pub struct RepoItem {
    pub record: RepoRecord,
    pub target: PathBuf,
    pub exists: bool,
    pub patch: Option<PathBuf>,
    pub staged: Option<PathBuf>,
    /// `refs.json` and `commits.bundle`; absent in backups made by older versions.
    pub refs: Option<PathBuf>,
    pub bundle: Option<PathBuf>,
    pub exclude: Option<PathBuf>,
    /// An earlier, unfinished restore created this repo.
    pub created_before: bool,
    /// That restore was interrupted while it worked on this repo.
    pub unfinished: bool,
    pub untracked: Vec<RelItem>,
    pub binary: Vec<RelItem>,
}

pub struct SoftwareItem {
    pub record: crate::archive::format::SoftwareRecord,
    pub staged: HashMap<PathBuf, (Source, u32)>,
    pub generated: HashMap<String, PathBuf>,
}

pub struct Plan {
    pub software: Vec<SoftwareItem>,
    pub packages: Vec<String>,
    pub files: Vec<FileItem>,
    pub repos: Vec<RepoItem>,
    pub warnings: Vec<String>,
}

pub fn map_target(root: Option<&Path>, original: &Path) -> PathBuf {
    match root {
        Some(r) => r.join(original.strip_prefix("/").unwrap_or(original)),
        None => original.to_path_buf(),
    }
}

fn file_size(source: &Source) -> u64 {
    match source {
        Source::File(p) => fs::metadata(p).map_or(0, |m| m.len()),
        Source::Link(_) => 0,
    }
}

fn state_of(source: &Source, target: &Path) -> State {
    if fs::symlink_metadata(target).is_err() {
        State::New
    } else if same_content(source, target) {
        State::Identical
    } else {
        State::Differs
    }
}

fn same_content(source: &Source, target: &Path) -> bool {
    match source {
        Source::Link(t) => fs::read_link(target).is_ok_and(|cur| &cur == t),
        Source::File(p) => {
            let Ok(tm) = fs::symlink_metadata(target) else {
                return false;
            };
            if !tm.is_file() {
                return false;
            }
            same_bytes(p, target).unwrap_or(false)
        }
    }
}

fn same_bytes(a: &Path, b: &Path) -> io::Result<bool> {
    let (a, b) = (File::open(a)?, File::open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (io::BufReader::new(a), io::BufReader::new(b));
    loop {
        let (x, y) = (a.fill_buf()?, b.fill_buf()?);
        let n = x.len().min(y.len());
        if x[..n] != y[..n] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(x.len() == y.len());
        }
        a.consume(n);
        b.consume(n);
    }
}

/// A member name decoded from `<category>/<sanitized original path>/<rel...>`.
struct ParsedMember {
    comps: Vec<OsString>,
    top: String,
    original: PathBuf,
    rel: PathBuf,
}

impl ParsedMember {
    fn full_path(&self) -> PathBuf {
        if self.rel.as_os_str().is_empty() {
            self.original.clone()
        } else {
            self.original.join(&self.rel)
        }
    }
}

fn parse_member_name(name: &Path) -> Option<ParsedMember> {
    let comps: Vec<OsString> = name
        .components()
        .map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect::<Option<_>>()?;
    if comps.len() < 2 {
        return None;
    }
    let top = comps[0].to_string_lossy().into_owned();
    let original = comps[1].to_str().and_then(unsanitize_path)?;
    let rel: PathBuf = comps[2..].iter().collect();
    Some(ParsedMember {
        comps,
        top,
        original,
        rel,
    })
}

pub fn build_plan(manifest: Manifest, members: Vec<Member>, opts: &Options) -> Plan {
    let root = opts.target_root.as_deref();
    let mut warnings = Vec::new();
    let mut files = Vec::new();
    let personal: std::collections::HashSet<PathBuf> = manifest
        .personal_files
        .iter()
        .map(|p| p.path.clone())
        .collect();

    let known: [(&str, &'static str, Vec<PathBuf>); 3] = [
        (
            "dotfiles",
            "dotfile",
            manifest.dotfiles.iter().map(|d| d.path.clone()).collect(),
        ),
        (
            "env",
            "env",
            manifest.env_files.iter().map(|d| d.path.clone()).collect(),
        ),
        ("compose", "compose", manifest.compose_files.clone()),
    ];

    let mut software: Vec<SoftwareItem> = manifest
        .software
        .into_iter()
        .map(|record| SoftwareItem {
            record,
            staged: HashMap::new(),
            generated: HashMap::new(),
        })
        .collect();

    let mut repos: Vec<RepoItem> = manifest
        .repos
        .into_iter()
        .map(|record| {
            let target = map_target(root, &record.path);
            let exists = target.join(".git").exists();
            RepoItem {
                record,
                target,
                exists,
                patch: None,
                staged: None,
                refs: None,
                bundle: None,
                exclude: None,
                created_before: false,
                unfinished: false,
                untracked: vec![],
                binary: vec![],
            }
        })
        .collect();
    // A repo that contains another one goes first.
    repos.sort_by_key(|r| r.target.components().count());
    let repo_index: HashMap<PathBuf, usize> = repos
        .iter()
        .enumerate()
        .map(|(i, r)| (r.record.path.clone(), i))
        .collect();

    for m in members {
        let Some(p) = parse_member_name(&m.name) else {
            warnings.push(format!(
                "ignored unexpected archive member {}",
                m.name.display()
            ));
            continue;
        };

        match known.iter().find(|(t, _, _)| *t == p.top) {
            Some((_, category, paths)) => {
                place_known_member(category, paths, &p, root, m, &mut files, &mut warnings);
            }
            None => match p.top.as_str() {
                "files" => place_software_member(&p.comps, &mut software, m, &mut warnings),
                "personal" => place_personal_member(
                    &personal,
                    &p.original,
                    &p.rel,
                    root,
                    m,
                    &mut files,
                    &mut warnings,
                ),
                "repos" => place_repo_member(
                    &p.comps,
                    &p.original,
                    &repo_index,
                    &mut repos,
                    m,
                    &mut warnings,
                ),
                _ => warnings.push(format!(
                    "ignored unexpected archive member {}",
                    m.name.display()
                )),
            },
        }
    }

    Plan {
        software,
        packages: manifest.packages,
        files,
        repos,
        warnings,
    }
}

fn place_known_member(
    category: &'static str,
    paths: &[PathBuf],
    p: &ParsedMember,
    root: Option<&Path>,
    m: Member,
    files: &mut Vec<FileItem>,
    warnings: &mut Vec<String>,
) {
    if !paths.contains(&p.original) {
        warnings.push(format!(
            "ignored {} not listed in manifest",
            m.name.display()
        ));
        return;
    }
    let target = map_target(root, &p.full_path());
    let state = state_of(&m.source, &target);
    let size = file_size(&m.source);
    files.push(FileItem {
        category,
        size,
        target,
        source: m.source,
        mode: m.mode,
        state,
    });
}

/// `files/<app>/<sanitized path>` or `files/<app>/generated/<name>`.
fn place_software_member(
    comps: &[OsString],
    software: &mut [SoftwareItem],
    m: Member,
    warnings: &mut Vec<String>,
) {
    let app = comps[1].to_string_lossy().into_owned();
    let Some(item) = software.iter_mut().find(|s| s.record.app == app) else {
        warnings.push(format!(
            "ignored {} (app not in manifest)",
            m.name.display()
        ));
        return;
    };
    let (Some(Component::Normal(_)), true) = (m.name.components().nth(2), comps.len() >= 3) else {
        return;
    };
    let third = comps[2].to_string_lossy().into_owned();
    if third == "generated" && comps.len() == 4 {
        let name = comps[3].to_string_lossy().into_owned();
        if item.record.generated.contains(&name) {
            if let Source::File(p) = m.source {
                item.generated.insert(name, p);
            }
        } else {
            warnings.push(format!(
                "ignored {} (not listed in manifest)",
                m.name.display()
            ));
        }
    } else if let (Some(orig), 3) = (unsanitize_path(&third), comps.len()) {
        if item.record.files.contains(&orig) {
            item.staged.insert(orig, (m.source, m.mode));
        } else {
            warnings.push(format!(
                "ignored {} (not listed in manifest)",
                m.name.display()
            ));
        }
    } else {
        warnings.push(format!("ignored unexpected member {}", m.name.display()));
    }
}

fn place_personal_member(
    personal: &std::collections::HashSet<PathBuf>,
    original: &Path,
    rel: &Path,
    root: Option<&Path>,
    m: Member,
    files: &mut Vec<FileItem>,
    warnings: &mut Vec<String>,
) {
    let full = original.join(rel);
    if !personal.contains(&full) {
        warnings.push(format!(
            "ignored {} not listed in manifest",
            m.name.display()
        ));
        return;
    }
    let target = map_target(root, &full);
    let state = state_of(&m.source, &target);
    let size = file_size(&m.source);
    files.push(FileItem {
        category: "personal",
        size,
        target,
        source: m.source,
        mode: m.mode,
        state,
    });
}

fn place_repo_member(
    comps: &[OsString],
    original: &Path,
    repo_index: &HashMap<PathBuf, usize>,
    repos: &mut [RepoItem],
    m: Member,
    warnings: &mut Vec<String>,
) {
    let Some(&i) = repo_index.get(original) else {
        warnings.push(format!(
            "ignored {} (repo not in manifest)",
            m.name.display()
        ));
        return;
    };
    let kind = comps
        .get(2)
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sub: PathBuf = comps[3.min(comps.len())..].iter().collect();
    match kind.as_str() {
        "diff.patch" if comps.len() == 3 => {
            if let Source::File(p) = m.source {
                repos[i].patch = Some(p);
            }
        }
        "staged.patch" if comps.len() == 3 => {
            if let Source::File(p) = m.source {
                repos[i].staged = Some(p);
            }
        }
        gitwork::REFS_FILE | gitwork::BUNDLE_FILE if comps.len() == 3 => {
            if let Source::File(p) = m.source {
                let slot = if kind == gitwork::REFS_FILE {
                    &mut repos[i].refs
                } else {
                    &mut repos[i].bundle
                };
                *slot = Some(p);
            }
        }
        gitwork::EXCLUDE_FILE if comps.len() == 3 => {
            if let Source::File(p) = m.source {
                repos[i].exclude = Some(p);
            }
        }
        "untracked" if comps.len() > 3 => repos[i].untracked.push(RelItem {
            rel: sub,
            source: m.source,
            mode: m.mode,
        }),
        "binary_changes" if comps.len() > 3 => repos[i].binary.push(RelItem {
            rel: sub,
            source: m.source,
            mode: m.mode,
        }),
        _ => warnings.push(format!("ignored unexpected member {}", m.name.display())),
    }
}

#[derive(Default)]
pub struct Report {
    pub ok: Vec<String>,
    pub failed: Vec<String>,
    pub manual: Vec<String>,
    pub compose_commands: Vec<String>,
    /// What does not match the backup afterwards.
    pub different: Vec<String>,
}

impl Report {
    fn ok(&mut self, msg: impl Into<String>) {
        let m = msg.into();
        println!("  {}    {m}", Style::stdout().good("ok"));
        self.ok.push(m);
    }
    fn fail(&mut self, msg: impl Into<String>) {
        let m = msg.into();
        println!("  {}  {m}", Style::stdout().bad("FAIL"));
        self.failed.push(m);
    }
    fn manual(&mut self, msg: impl Into<String>) {
        self.manual.push(msg.into());
    }
}

fn backup_name(target: &Path, ts: &str) -> PathBuf {
    free_name(target, &format!(".husk-backup-{ts}"))
}

/// `<target><suffix>`, with a number if that is taken.
fn free_name(target: &Path, suffix: &str) -> PathBuf {
    let mut n = 0;
    loop {
        let mut s = target.as_os_str().to_owned();
        s.push(suffix);
        if n > 0 {
            s.push(format!("-{n}"));
        }
        let p = PathBuf::from(s);
        if fs::symlink_metadata(&p).is_err() {
            return p;
        }
        n += 1;
    }
}

/// Missing counts as empty.
fn is_empty(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |mut d| d.next().is_none())
}

pub(crate) enum Placed {
    Written,
    Unchanged,
    /// Where the previous entry was moved.
    BackedUp(PathBuf),
}

/// A differing existing entry is moved to `<target>.husk-backup-<ts>` when `backup` is set.
pub(crate) fn place(
    source: &Source,
    target: &Path,
    mode: u32,
    backup: bool,
    ts: &str,
) -> Result<Placed> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let mut moved = None;
    if fs::symlink_metadata(target).is_ok() {
        if same_content(source, target) {
            return Ok(Placed::Unchanged);
        }
        if backup {
            let b = backup_name(target, ts);
            fs::rename(target, &b).with_context(|| {
                format!("cannot back up {} to {}", target.display(), b.display())
            })?;
            moved = Some(b);
        } else {
            fs::remove_file(target)
                .with_context(|| format!("cannot replace {}", target.display()))?;
        }
    }
    match source {
        Source::File(p) => {
            // Renamed into place, so an interruption cannot leave half a file.
            let mut part = target.as_os_str().to_owned();
            part.push(".husk-part");
            let part = PathBuf::from(part);
            fs::copy(p, &part)
                .and_then(|_| fs::set_permissions(&part, fs::Permissions::from_mode(mode)))
                .and_then(|()| fs::rename(&part, target))
                .inspect_err(|_| drop(fs::remove_file(&part)))
                .with_context(|| format!("cannot write {}", target.display()))?;
        }
        Source::Link(t) => {
            symlink(t, target).with_context(|| format!("cannot link {}", target.display()))?;
        }
    }
    Ok(moved.map_or(Placed::Written, Placed::BackedUp))
}

fn run_cmd(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .output()
        .with_context(|| format!("cannot run {:?}", cmd.get_program()))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "{} ({})",
            err.trim().lines().last().unwrap_or("command failed"),
            out.status
        )
    }
}

fn git(repo: &Path, args: &[&str]) -> Result<String> {
    run_cmd(
        Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["-c", "core.fsmonitor=false"])
            .args(args),
    )
}

pub fn apply(plan: &Plan, package_manager: &str, opts: &Options, journal: &mut Journal) -> Report {
    let mut report = Report::default();
    let ts = chrono::Local::now().format("%Y%m%dT%H%M%S").to_string();

    let style = Style::stdout();
    println!("{}", style.stage("(1/5) Installing packages"));
    install_packages(plan, package_manager, opts, journal, &mut report);

    // Files inside a repo wait for it: a clone needs an empty directory, and the repo's patch must apply before whole-file copies overwrite what it changes. Innermost repo wins.
    let owner = |f: &FileItem| {
        plan.repos
            .iter()
            .enumerate()
            .filter(|(_, r)| f.target.starts_with(&r.target))
            .max_by_key(|(_, r)| r.target.components().count())
            .map(|(i, _)| i)
    };

    println!("{}", style.stage("(2/5) Restoring files"));
    let free: Vec<&FileItem> = plan.files.iter().filter(|f| owner(f).is_none()).collect();
    place_batch(&free, &ts, journal, &mut report);

    println!("{}", style.stage("(3/5) Restoring Git repos"));
    for (i, repo) in plan.repos.iter().enumerate() {
        let deferred: Vec<&FileItem> = plan.files.iter().filter(|f| owner(f) == Some(i)).collect();
        let failed = report.failed.len();
        restore_repo(repo, &deferred, &ts, journal, &mut report);
        journal.record(&repo_key(&repo.target), report.failed.len() == failed);
    }

    println!("{}", style.stage("(4/5) Compose files"));
    if report.compose_commands.is_empty() {
        println!("  (no compose files restored)");
    } else {
        println!("  Compose files were written but NOT started. husk never runs");
        println!("  `docker compose up` unattended (this is intentional).");
    }

    println!("{}", style.stage("(5/5) Restoring app settings"));
    let allow_external = opts.target_root.is_none() && !opts.skip_packages;
    if plan.software.is_empty() {
        println!("  (none in backup)");
    }
    for item in &plan.software {
        let app = &item.record.app;
        let failed = report.failed.len();
        let entry = crate::apps::AppConfigEntry {
            app: app.clone(),
            data: item.record.data.clone(),
            files: item.record.files.clone(),
            generated: vec![],
        };
        let ctx = crate::apps::RestoreCtx {
            staged: &item.staged,
            generated: &item.generated,
            target_root: opts.target_root.as_deref(),
            allow_external,
            ts: &ts,
        };
        let restored = match crate::apps::find(app) {
            Some(handler) => handler.restore(&entry, &ctx),
            // Usually an app from the old machine's apps.toml, which is not here yet.
            None if !entry.files.is_empty() => {
                let mut rep = crate::apps::AppRestoreReport::default();
                entry.files.iter().for_each(|f| ctx.place_file(f, &mut rep));
                Ok(rep)
            }
            None => Err(anyhow::anyhow!(
                "this version of husk does not know this app"
            )),
        };
        match restored {
            Ok(rep) => {
                for m in rep.ok {
                    report.ok(format!("{app}: {m}"));
                }
                for m in rep.failed {
                    report.fail(format!("{app}: {m}"));
                }
                for m in rep.manual {
                    report.manual(format!("{app}: {m}"));
                }
            }
            Err(e) => report.fail(format!("software {app}: {e:#}")),
        }
        journal.record(&app_key(app), report.failed.len() == failed);
    }
    check_result(plan, &mut report);
    report
}

/// Personal files are tallied into one line (there can be thousands).
fn place_batch(items: &[&FileItem], ts: &str, journal: &mut Journal, report: &mut Report) {
    let (mut written, mut same, mut replaced, mut failed) = (0usize, 0usize, 0usize, 0usize);
    for item in items {
        if item.category != "personal" {
            let ok = place_item(item, ts, report);
            journal.record(&file_key(&item.target), ok);
            continue;
        }
        let placed = place(&item.source, &item.target, item.mode, true, ts);
        journal.record(&file_key(&item.target), placed.is_ok());
        match placed {
            Ok(Placed::Written) => written += 1,
            Ok(Placed::Unchanged) => same += 1,
            Ok(Placed::BackedUp(_)) => replaced += 1,
            Err(e) => {
                failed += 1;
                report.fail(format!("personal {}: {e:#}", item.target.display()));
            }
        }
    }
    if written + same + replaced + failed > 0 {
        report.ok(format!(
            "personal files: {written} written, {same} already identical, {replaced} replaced \
             (previous versions kept as .husk-backup-<timestamp>), {failed} failed"
        ));
    }
}

fn place_item(item: &FileItem, ts: &str, report: &mut Report) -> bool {
    match place(&item.source, &item.target, item.mode, true, ts) {
        Ok(placed) => {
            let msg = match placed {
                Placed::Written => format!("{} -> {}", item.category, item.target.display()),
                Placed::Unchanged => {
                    format!(
                        "{} {} (already identical)",
                        item.category,
                        item.target.display()
                    )
                }
                Placed::BackedUp(b) => format!(
                    "{} -> {} (previous version saved as {})",
                    item.category,
                    item.target.display(),
                    b.display()
                ),
            };
            report.ok(msg);
            if item.category == "compose" {
                report.compose_commands.push(format!(
                    "docker compose -f '{}' up -d",
                    item.target.display()
                ));
            }
        }
        Err(e) => {
            report.fail(format!(
                "{} {}: {e:#}",
                item.category,
                item.target.display()
            ));
            return false;
        }
    }
    true
}

fn install_packages(
    plan: &Plan,
    pm: &str,
    opts: &Options,
    journal: &mut Journal,
    report: &mut Report,
) {
    if plan.packages.is_empty() {
        println!("  (no packages in backup)");
        return;
    }
    if opts.skip_packages || opts.target_root.is_some() {
        let why = if opts.target_root.is_some() {
            "--target-root set (packages can't be redirected)"
        } else {
            "--skip-packages"
        };
        println!("  skipped {} packages: {why}", plan.packages.len());
        report.manual(format!(
            "{} packages were not installed ({why})",
            plan.packages.len()
        ));
        return;
    }

    let succeeds = |program: &str, args: &[&str]| {
        let mut c = Command::new(program);
        c.args(args).stdout(Stdio::null()).stderr(Stdio::null());
        c.status().is_ok_and(|s| s.success())
    };
    let available = |name: &str| match pm {
        "pacman" => succeeds("pacman", &["-Si", name]),
        "apt" => succeeds("apt-cache", &["show", "--no-all-versions", name]),
        _ => false,
    };
    // Installed by hand since an earlier run, for example from the AUR.
    let installed = |name: &str| match pm {
        "pacman" => succeeds("pacman", &["-Qq", name]),
        "apt" => succeeds("dpkg", &["-s", name]),
        _ => false,
    };

    let (found, missing): (Vec<&String>, Vec<&String>) =
        plan.packages.iter().partition(|p| available(p));
    for p in &missing {
        let here = installed(p);
        journal.record(&package_key(p), here);
        if here {
            report.ok(format!("package {p}: already installed"));
            continue;
        }
        report.fail(format!("package {p}: not found in configured repositories"));
        report.manual(format!("install '{p}' manually (AUR/third-party/renamed?)"));
    }
    if found.is_empty() {
        return;
    }

    let install = |names: &[&String]| -> Result<()> {
        let is_root = run_cmd(Command::new("id").arg("-u"))
            .map(|s| s.trim() == "0")
            .unwrap_or(false);
        let (prog, args): (&str, Vec<&str>) = match pm {
            "pacman" => ("pacman", vec!["-S", "--needed", "--noconfirm"]),
            "apt" => ("apt-get", vec!["install", "-y"]),
            _ => bail!("unsupported package manager {pm}"),
        };
        let mut cmd = if is_root {
            Command::new(prog)
        } else {
            let mut c = Command::new("sudo");
            c.arg(prog);
            c
        };
        cmd.args(args).args(names.iter().map(|s| s.as_str()));
        let status = cmd.status()?;
        if status.success() {
            Ok(())
        } else {
            bail!("exit {status}")
        }
    };

    println!(
        "  installing {} packages ({} not found)",
        found.len(),
        missing.len()
    );
    if install(&found).is_ok() {
        report.ok(format!("installed/verified {} packages", found.len()));
        for p in found {
            journal.record(&package_key(p), true);
        }
    } else {
        println!("  batch install failed; retrying individually");
        // One bad package fails the whole transaction, so isolate it.
        for p in found {
            let result = install(&[p]);
            journal.record(&package_key(p), result.is_ok());
            match result {
                Ok(()) => report.ok(format!("package {p}")),
                Err(e) => report.fail(format!("package {p}: {e:#}")),
            }
        }
    }
}

/// `deferred`: restored files inside this repo that must wait for the clone.
fn restore_repo(
    repo: &RepoItem,
    deferred: &[&FileItem],
    ts: &str,
    journal: &mut Journal,
    report: &mut Report,
) {
    let skipped = |report: &mut Report, name: &str| {
        if !deferred.is_empty() {
            report.manual(format!(
                "{name}: {} file(s) inside this repo (e.g. env/compose) were NOT written because \
                 the repo could not be cloned; they remain in the .husk file",
                deferred.len()
            ));
        }
    };
    let name = repo.record.path.display().to_string();
    let target = &repo.target;
    let mut freshly_cloned = false;

    let work = match read_git_work(repo) {
        Ok(w) => w,
        Err(e) => {
            report.fail(format!("repo {name}: saved Git refs are unreadable: {e:#}"));
            None
        }
    };

    if !repo.exists {
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if repo.unfinished && !is_empty(target) {
            let aside = free_name(target, &format!(".husk-partial-{ts}"));
            match fs::rename(target, &aside) {
                Ok(()) => report.manual(format!(
                    "{name}: an interrupted restore left half of it, now in {}. Delete that when \
                     you have checked it.",
                    aside.display()
                )),
                Err(e) => {
                    report.fail(format!("repo {name}: cannot move the unfinished one: {e}"));
                    return;
                }
            }
        }
        journal.creating(&repo_key(target), is_empty(target));
        if let Some(url) = repo.record.remote_url.as_deref() {
            let clone = clone_repo(url, target, ts);
            let url = safe_url(url);
            if let Err(e) = clone {
                report.fail(format!("repo {name}: git clone {url} failed: {e:#}"));
                report.manual(format!(
                    "{name}: clone failed; re-run restore after fixing access to {url}"
                ));
                skipped(report, &name);
                return;
            }
            report.ok(format!("repo {name}: cloned {url}"));
        } else if let Some(work) = &work {
            if let Err(e) = init_repo(target, work, &repo.record.branch) {
                report.fail(format!("repo {name}: cannot create it: {e:#}"));
                skipped(report, &name);
                return;
            }
            report.ok(format!("repo {name}: created (it has no remote)"));
        } else {
            report.fail(format!(
                "repo {name}: it has no remote and this backup holds no commits for it"
            ));
            report.manual(format!(
                "{name}: nothing to clone. Its patch and untracked files remain in the .husk file."
            ));
            skipped(report, &name);
            return;
        }
        freshly_cloned = true;
    }

    // Before any file is written, so private files are never shown as untracked.
    if let Some(saved) = &repo.exclude {
        let added = fs::read(saved)
            .map_err(anyhow::Error::from)
            .and_then(|rules| gitwork::restore_excludes(target, &rules));
        match added {
            Ok(true) => report.ok(format!("repo {name}: local ignore rules restored")),
            Ok(false) => {}
            Err(e) => report.fail(format!("repo {name}: local ignore rules: {e:#}")),
        }
    }

    if let Some(bundle) = &repo.bundle {
        if let Err(e) = gitwork::import_bundle(target, bundle) {
            report.fail(format!("repo {name}: local commits not restored: {e:#}"));
            save_beside(bundle, target, ".husk-local-commits.bundle", &name, report);
        }
    }

    let clean = || {
        git(target, &["status", "--porcelain", "--untracked-files=no"]).is_ok_and(|s| s.is_empty())
    };
    let mut base_missing = false;
    if freshly_cloned || (repo.created_before && clean()) {
        if let Some(sha) = &repo.record.base_commit_sha {
            let branch = &repo.record.branch;
            let real_branch = !branch.starts_with('(');
            let checkout = gitwork::ensure_commit(target, sha)
                .and_then(|()| {
                    gitwork::make_room(target, sha, &|p| Ok(fs::rename(p, backup_name(p, ts))?))
                })
                .and_then(|()| {
                    if real_branch {
                        git(target, &["checkout", "--quiet", "-B", branch, sha])
                    } else {
                        git(target, &["checkout", "--quiet", "--detach", sha])
                    }
                });
            match checkout {
                Ok(_) => {
                    if real_branch {
                        let _ = git(
                            target,
                            &[
                                "branch",
                                "--set-upstream-to",
                                &format!("origin/{branch}"),
                                branch,
                            ],
                        );
                    }
                    report.ok(format!(
                        "repo {name}: checked out {} at {}",
                        branch,
                        &sha[..sha.len().min(12)]
                    ));
                }
                Err(e) => {
                    report.fail(format!(
                        "repo {name}: cannot check out base commit {sha}: {e:#}"
                    ));
                    report.manual(format!(
                        "{name}: your edits belong to commit {sha}, which could not be checked \
                         out, so they were not applied. If another copy of this repo has it, run\n    \
                         git -C '{}' fetch <other copy> {sha}\n  and start the same restore again.",
                        target.display()
                    ));
                    base_missing = true;
                }
            }
        }
    } else {
        report.ok(format!("repo {name}: already present, restoring in place"));
        if let (Some(sha), Ok(head)) = (
            &repo.record.base_commit_sha,
            git(target, &["rev-parse", "HEAD"]),
        ) {
            if head.trim() != sha {
                report.manual(format!(
                    "{name}: HEAD ({}) differs from the backed-up base commit ({})",
                    &head.trim()[..head.trim().len().min(12)],
                    &sha[..sha.len().min(12)]
                ));
            }
        }
    }

    if let Some(work) = &work {
        let restored = gitwork::restore_refs(target, work);
        if !restored.done.is_empty() {
            report.ok(format!(
                "repo {name}: restored {}",
                restored.done.join(", ")
            ));
        }
        for p in restored.problems {
            report.fail(format!("repo {name}: {p}"));
        }
        gitwork::drop_import_refs(target);
    }

    let edits_in_place = if base_missing {
        if let Some(patch) = &repo.patch {
            save_beside(patch, target, ".husk-unapplied.patch", &name, report);
        }
        false
    } else {
        let applied = apply_patch(repo, &name, report);
        if let Some(work) = &work {
            repeat_deletions(target, &work.deleted, &name, report);
        }
        applied
    };

    let keep_old = !freshly_cloned || base_missing;
    for (label, items, backup) in [
        ("untracked", &repo.untracked, keep_old),
        ("binary change", &repo.binary, keep_old),
    ] {
        if base_missing && label == "binary change" && !items.is_empty() {
            report.manual(format!(
                "{name}: {} changed binary file(s) remain in the .husk file",
                items.len()
            ));
            continue;
        }
        let (mut done, mut bad) = (0, 0);
        for it in items {
            match place(&it.source, &target.join(&it.rel), it.mode, backup, ts) {
                Ok(_) => done += 1,
                Err(e) => {
                    bad += 1;
                    report.fail(format!("repo {name}: {label} {}: {e:#}", it.rel.display()));
                }
            }
        }
        if done > 0 || (bad == 0 && !items.is_empty()) {
            report.ok(format!("repo {name}: {done} {label} file(s) restored"));
        }
    }

    place_batch(deferred, ts, journal, report);
    if edits_in_place {
        restore_staged(repo, &name, report);
    }
}

/// Clones `url` into `target`, also when files or other repos are already in that folder.
fn clone_repo(url: &str, target: &Path, ts: &str) -> Result<()> {
    let clone = |extra: &[&str], to: &Path| {
        run_cmd(
            Command::new("git")
                .args(["clone", "--quiet"])
                .args(extra)
                .args(["--", url])
                .arg(to)
                .env("GIT_TERMINAL_PROMPT", "0")
                // URL comes from the manifest; refuse exotic transports like ext::.
                .env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh"),
        )
    };
    if is_empty(target) {
        return clone(&[], target).map(drop);
    }
    let tmp = target.join(format!(".husk-clone-{ts}"));
    let cloned = clone(&["--no-checkout"], &tmp)
        .and_then(|_| Ok(fs::rename(tmp.join(".git"), target.join(".git"))?));
    let _ = fs::remove_dir_all(&tmp);
    cloned?;
    if git(target, &["rev-parse", "-q", "--verify", "HEAD"]).is_ok() {
        gitwork::make_room(target, "HEAD", &|p| Ok(fs::rename(p, backup_name(p, ts))?))?;
        git(target, &["reset", "--quiet", "--hard"])?;
    }
    Ok(())
}

/// Compares what is on disk with the backup, after everything was restored.
fn check_result(plan: &Plan, report: &mut Report) {
    for f in &plan.files {
        if !same_content(&f.source, &f.target) {
            report.different.push(f.target.display().to_string());
        }
    }
    let (mut ignored, mut repos) = (0, 0);
    for repo in &plan.repos {
        let Ok(Some(work)) = read_git_work(repo) else {
            continue;
        };
        // One that could not be cloned is reported already.
        let (Some(before), true) = (&work.status, repo.target.join(".git").exists()) else {
            continue;
        };
        let name = repo.target.display();
        let head = git(&repo.target, &["rev-parse", "-q", "--verify", "HEAD"]).ok();
        if head.as_deref().map(str::trim) != repo.record.base_commit_sha.as_deref() {
            report.different.push(format!("{name}: on another commit"));
            continue;
        }
        let Ok(now) = gitwork::status(&repo.target) else {
            report.different.push(format!("{name}: cannot be read"));
            continue;
        };
        let (paths, missing) = gitwork::compare_status(before, &now);
        let paths = paths.iter().map(|p| format!("{name}: {p}"));
        report.different.extend(paths);
        ignored += missing;
        repos += usize::from(missing > 0);
    }
    if ignored > 0 {
        report.manual(format!(
            "{ignored} thing(s) Git ignores in {repos} repo(s), such as build output, are not \
             back. They are only saved when you tick them under Other files."
        ));
    }
}

/// Marks what an earlier run of the same restore left behind.
pub fn resume(plan: &mut Plan, journal: &Journal) {
    for r in &mut plan.repos {
        let key = repo_key(&r.target);
        r.created_before = journal.created(&key);
        r.unfinished = journal.unfinished(&key);
        r.exists &= !r.unfinished;
    }
}

/// Keeps only the chosen parts that are not done yet. Files are filtered by `wanted`.
pub fn narrow(manifest: &mut Manifest, only: &Only, done: &Journal, root: Option<&Path>) {
    let left = |key: String| !done.is_done(&key);
    let packages = only.kind("packages");
    manifest
        .packages
        .retain(|p| packages && left(package_key(p)));
    manifest
        .repos
        .retain(|r| only.path("repos", &r.path) && left(repo_key(&map_target(root, &r.path))));
    manifest
        .software
        .retain(|s| only.app(&s.app) && left(app_key(&s.app)));
}

/// Whether a file in the archive is needed, so the rest does not have to be unpacked.
pub fn wanted(name: &Path, only: &Only, done: &Journal, root: Option<&Path>) -> bool {
    let Some(p) = parse_member_name(name) else {
        return true;
    };
    match p.top.as_str() {
        "files" => {
            let app = p.comps[1].to_string_lossy();
            only.app(&app) && !done.is_done(&app_key(&app))
        }
        "repos" => {
            only.path("repos", &p.original)
                && !done.is_done(&repo_key(&map_target(root, &p.original)))
        }
        kind => {
            let full = p.full_path();
            only.path(kind, &full) && !done.is_done(&file_key(&map_target(root, &full)))
        }
    }
}

/// Changes only the index, so a problem here never touches a file.
fn restore_staged(repo: &RepoItem, name: &str, report: &mut Report) {
    let Some(patch) = repo.staged.as_deref().and_then(Path::to_str) else {
        return;
    };
    let apply = |extra: &[&str]| {
        let args = [
            &["apply", "--cached", "--whitespace=nowarn"],
            extra,
            &[patch],
        ]
        .concat();
        git(&repo.target, &args)
    };
    if git(&repo.target, &["diff", "--cached", "--quiet"]).is_err() {
        if apply(&["--reverse", "--check"]).is_err() {
            report.manual(format!(
                "{name}: other changes are staged here; the backup's staged changes are in your \
                 files but not staged"
            ));
        }
        return;
    }
    match apply(&[]) {
        Ok(_) => report.ok(format!("repo {name}: staged changes are staged again")),
        Err(e) => report.manual(format!(
            "{name}: your edits are restored but could not be staged again: {e:#}"
        )),
    }
}

/// Deletes a file only while it is identical to the committed one, so Git can bring it back.
fn repeat_deletions(target: &Path, deleted: &[String], name: &str, report: &mut Report) {
    let mut done = 0;
    for rel in deleted {
        let path = target.join(rel);
        if fs::symlink_metadata(&path).is_err() {
            done += 1;
            continue;
        }
        let inside = Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
        let check = |args: &[&str]| git(target, &[&["--literal-pathspecs"], args].concat()).is_ok();
        let committed = inside
            && check(&["ls-files", "--error-unmatch", "--", rel])
            && check(&["diff", "--no-ext-diff", "--quiet", "HEAD", "--", rel]);
        if !committed {
            report.manual(format!(
                "{name}: {rel} was deleted on the old machine but is different here; left alone"
            ));
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => done += 1,
            Err(e) => report.fail(format!("repo {name}: cannot delete {rel}: {e}")),
        }
    }
    if done > 0 {
        report.ok(format!("repo {name}: {done} deleted file(s) kept deleted"));
    }
}

fn read_git_work(repo: &RepoItem) -> Result<Option<GitWork>> {
    let Some(path) = &repo.refs else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(&fs::read(path)?)?))
}

fn init_repo(target: &Path, work: &GitWork, branch: &str) -> Result<()> {
    if !matches!(work.object_format.as_str(), "sha1" | "sha256") {
        bail!("unknown object format {:?}", work.object_format);
    }
    fs::create_dir_all(target)?;
    let format = format!("--object-format={}", work.object_format);
    git(target, &["init", "--quiet", &format])?;
    if !branch.starts_with('(') {
        git(
            target,
            &["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")],
        )?;
    }
    Ok(())
}

fn save_beside(from: &Path, target: &Path, suffix: &str, name: &str, report: &mut Report) {
    let mut dest = target.as_os_str().to_owned();
    dest.push(suffix);
    let dest = PathBuf::from(dest);
    match fs::copy(from, &dest) {
        Ok(_) => report.manual(format!("{name}: saved a copy as {}", dest.display())),
        Err(e) => report.fail(format!(
            "repo {name}: could not save {}: {e}",
            dest.display()
        )),
    }
}

/// Returns whether the edits are now in the files. `git apply` is all-or-nothing; on failure the
/// raw patch is kept for manual use.
fn apply_patch(repo: &RepoItem, name: &str, report: &mut Report) -> bool {
    let Some(patch) = &repo.patch else {
        return true;
    };
    let apply = |extra: &[&str]| {
        run_cmd(
            Command::new("git")
                .arg("-C")
                .arg(&repo.target)
                .args(["apply", "--whitespace=nowarn"])
                .args(extra)
                .arg(patch),
        )
    };
    match apply(&[]) {
        Ok(_) => {
            report.ok(format!("repo {name}: diff applied"));
            true
        }
        // It can be undone cleanly, so an earlier restore already applied it.
        Err(_) if apply(&["--reverse", "--check"]).is_ok() => {
            report.ok(format!("repo {name}: edits already in place"));
            true
        }
        Err(e) => {
            report.fail(format!("repo {name}: git apply failed: {e:#}"));
            save_beside(patch, &repo.target, ".husk-unapplied.patch", name, report);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(family: &str, id: &str, arch: &str, pm: &str) -> OsInfo {
        OsInfo {
            os_family: family.into(),
            os_id: id.into(),
            os_version: String::new(),
            kernel_arch: arch.into(),
            package_manager: pm.into(),
        }
    }

    #[test]
    fn compat_rules() {
        let here = os("arch", "garuda", "x86_64", "pacman");
        assert!(check_compat(&here_clone(&here), &here, false).is_ok());
        assert!(check_compat(&os("debian", "debian", "x86_64", "apt"), &here, true).is_err());
        assert!(check_compat(&os("arch", "garuda", "aarch64", "pacman"), &here, true).is_err());
        let other = os("arch", "arch", "x86_64", "pacman");
        assert!(check_compat(&other, &here, false).is_err());
        assert!(check_compat(&other, &here, true)
            .unwrap()
            .iter()
            .any(|w| w.contains("--force")));
    }

    fn here_clone(o: &OsInfo) -> OsInfo {
        os(&o.os_family, &o.os_id, &o.kernel_arch, &o.package_manager)
    }

    #[test]
    fn target_mapping() {
        assert_eq!(
            map_target(None, Path::new("/home/a/.bashrc")),
            PathBuf::from("/home/a/.bashrc")
        );
        assert_eq!(
            map_target(Some(Path::new("/r")), Path::new("/home/a/.bashrc")),
            PathBuf::from("/r/home/a/.bashrc")
        );
    }

    #[test]
    fn single_file_members_are_planned_and_written_as_files() {
        let staging = crate::archive::staging::Staging::create().unwrap();
        let root = staging.dir.join("root");
        let original = PathBuf::from("/home/a/.bashrc");
        let staged = staging.dir.join("0");
        fs::write(&staged, "export A=1\n").unwrap();
        fs::create_dir_all(root.join("home/a")).unwrap();
        fs::write(root.join("home/a/.bashrc"), "old\n").unwrap();

        let parsed = parse_member_name(Path::new("dotfiles/%2Fhome%2Fa%2F.bashrc")).unwrap();
        let member = Member {
            name: PathBuf::from("dotfiles/%2Fhome%2Fa%2F.bashrc"),
            source: Source::File(staged),
            mode: 0o644,
        };
        let (mut files, mut warnings) = (vec![], vec![]);
        place_known_member(
            "dotfile",
            std::slice::from_ref(&original),
            &parsed,
            Some(&root),
            member,
            &mut files,
            &mut warnings,
        );

        assert!(warnings.is_empty(), "{warnings:?}");
        let item = &files[0];
        assert!(!item.target.as_os_str().to_string_lossy().ends_with('/'));
        assert_eq!(item.state, State::Differs, "existing file must be noticed");
        let placed = place(&item.source, &item.target, item.mode, true, "ts").unwrap();
        let Placed::BackedUp(saved) = placed else {
            panic!("the previous file must be kept");
        };
        assert_eq!(fs::read_to_string(saved).unwrap(), "old\n");
        assert_eq!(fs::read_to_string(&item.target).unwrap(), "export A=1\n");
    }

    #[test]
    fn only_files_git_can_bring_back_are_deleted() {
        let top = std::env::temp_dir().join(format!("husk-deletions-{}", std::process::id()));
        let repo = top.join("repo");
        fs::create_dir_all(repo.join("dir")).unwrap();
        for f in ["same", "edited", "dir/[x]", "dir/x"] {
            fs::write(repo.join(f), "old").unwrap();
        }
        fs::write(top.join("outside"), "keep").unwrap();
        let id = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
        git(&repo, &["init", "-q"]).unwrap();
        git(&repo, &["add", "-A"]).unwrap();
        git(&repo, &[&id[..], &["commit", "-qm", "c"]].concat()).unwrap();
        fs::write(repo.join("edited"), "new").unwrap();
        fs::write(repo.join("untracked"), "mine").unwrap();

        let list = [
            "same",
            "edited",
            "untracked",
            "dir/[x]",
            "gone",
            "../outside",
        ];
        let mut report = Report::default();
        repeat_deletions(&repo, &list.map(String::from), "r", &mut report);
        assert!(!repo.join("same").exists() && !repo.join("dir/[x]").exists());
        for kept in ["edited", "untracked", "dir/x", "../outside"] {
            assert!(repo.join(kept).exists(), "{kept}");
        }
        assert!(report.failed.is_empty());
        fs::remove_dir_all(&top).unwrap();
    }
}
