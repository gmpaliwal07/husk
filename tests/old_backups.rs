//! Backups made by released versions must keep opening. The files in `tests/data` were made by
//! husk 0.1.1 from made-up data; never regenerate them with a newer version.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use husk::archive::format::{self, HeaderCheck, Manifest, Verification};
use husk::archive::restore::{self, Source};
use husk::archive::staging::Staging;
use husk::keys::{self, KeyPaths};

#[test]
fn a_backup_from_0_1_1_still_verifies_and_opens() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let backup = data.join("husk-0.1.1-backup.bin");
    let paths = KeyPaths {
        signing: data.join("missing"),
        identity: data.join("husk-0.1.1-recovery-key.txt"),
        recipient: data.join("missing"),
        dir: data.clone(),
    };

    // The recovery key alone is enough, as on a new machine.
    let signers = keys::trusted_signers(&paths).unwrap();
    let (sections, outcome) = format::verify(&backup, &signers[0]).unwrap();
    assert_eq!(outcome, Verification::Pass);
    assert_eq!(sections.header_check(), HeaderCheck::Matches);
    let manifest: Manifest = serde_json::from_slice(&sections.manifest).unwrap();
    assert_eq!(manifest.repos[0].path, PathBuf::from("/home/demo/app"));

    let identity = keys::load_identity(&paths).unwrap();
    let staging = Staging::create().unwrap();
    let members = restore::extract(
        &backup,
        sections.payload_offset,
        &identity,
        &staging.dir,
        &|_| true,
    )
    .unwrap();
    let files: BTreeMap<String, Vec<u8>> = members
        .into_iter()
        .filter_map(|m| match m.source {
            Source::File(p) => Some((m.name.display().to_string(), fs::read(p).unwrap())),
            Source::Link(_) => None,
        })
        .collect();

    let text = |name: &str| String::from_utf8_lossy(&files[name]).into_owned();
    assert_eq!(
        text("dotfiles/%2Fhome%2Fdemo%2F.bashrc"),
        "export EDITOR=vim\n"
    );
    assert_eq!(
        text("env/%2Fhome%2Fdemo%2Fapp%2F.env"),
        "DEMO_VALUE=made-up\n"
    );
    assert!(text("repos/%2Fhome%2Fdemo%2Fapp/diff.patch").contains("+two"));
    assert!(files["repos/%2Fhome%2Fdemo%2Fapp/commits.bundle"].starts_with(b"# v2 git bundle"));
}
