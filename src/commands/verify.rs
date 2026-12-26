use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;
use ed25519_dalek::VerifyingKey;

use crate::archive::format::{self, HeaderCheck, SignedSections, Verification};
use crate::keys::{self, KeyPaths};
use crate::ui::Style;

/// Exit codes: 0 verified, 2 verification failed, 1 could not run.
pub fn run(path: &Path, pubkey: Option<&str>) -> Result<ExitCode> {
    let key = resolve_pubkey(pubkey, path)?;
    let style = Style::stdout();

    let (parsed, outcome) = match format::verify(path, &key) {
        Ok(v) => v,
        Err(e) => {
            println!("{} {e:#}", style.bad("FAIL:"));
            return Ok(ExitCode::from(2));
        }
    };

    let os = &parsed.header.os;
    let system = format!("{} {}", os.os_id, os.os_version);
    let system = format!("{} ({})", system.trim_end(), os.kernel_arch);
    println!("{}", style.field("File", &path.display().to_string()));
    println!("{}", style.field("Created", &parsed.header.created_at));
    println!("{}", style.field("Backed up on", &system));
    println!("{}", style.field("Package manager", &os.package_manager));
    println!("{}", style.field("Signer", &keys::to_hex(key.as_bytes())));

    match failure_reason(&outcome) {
        None => {
            note_unsigned_header(&parsed);
            println!(
                "{} signature valid, payload hash matches",
                style.good("PASS:")
            );
            Ok(ExitCode::SUCCESS)
        }
        Some(why) => {
            println!("{} {why}", style.bad("FAIL:"));
            Ok(ExitCode::from(2))
        }
    }
}

pub fn note_unsigned_header(sections: &SignedSections) {
    if sections.header_check() == HeaderCheck::NotSigned {
        println!(
            "{}",
            Style::stdout().warning(
                "made by an older husk: its date and system details are not covered by the signature"
            )
        );
    }
}

/// Why verification failed, or `None` if it passed.
pub fn failure_reason(outcome: &Verification) -> Option<&'static str> {
    match outcome {
        Verification::Pass => None,
        Verification::SignatureInvalid => {
            Some("signature mismatch (tampered, or wrong public key)")
        }
        Verification::HeaderChanged => {
            Some("the date or system details were changed after signing")
        }
        Verification::PayloadHashMismatch => Some("payload hash mismatch (tampered or corrupted)"),
        Verification::ManifestMalformed => Some("signed manifest is malformed"),
    }
}

/// The key to check `path` against. `--pubkey` is a hex string or a file containing one; the default is whichever of the user's own trusted keys signed it, else the first of them.
pub fn resolve_pubkey(arg: Option<&str>, path: &Path) -> Result<VerifyingKey> {
    if let Some(v) = arg {
        let text = std::fs::read_to_string(v).unwrap_or_else(|_| v.to_string());
        return keys::parse_verifying_key(&text);
    }
    let trusted = keys::trusted_signers(&KeyPaths::new()?)?;
    let signer = format::read_signed_sections(path)
        .ok()
        .and_then(|s| trusted.iter().find(|k| format::signed_by(&s, k)).copied());
    Ok(signer.unwrap_or(trusted[0]))
}
