//! Key management: Ed25519 signing key + age X25519 identity, under ~/.config/husk/ (mode 0600).
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};

const IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-";
/// Comment line in `recipient.key` naming the key that signs the backups it decrypts.
const SIGNER_PREFIX: &str = "# signing key: ";

/// age recommends its post-quantum keys for new files. Husk stays with the classic kind for now,
/// so that existing recovery keys and backups go on working.
#[allow(deprecated)]
pub type Recipient = age::x25519::Recipient;

pub struct KeyPaths {
    pub dir: PathBuf,
    pub signing: PathBuf,
    pub identity: PathBuf,
    pub recipient: PathBuf,
}

impl KeyPaths {
    pub fn new() -> Result<Self> {
        let home = env::var_os("HOME").context("$HOME is not set")?;
        let dir = PathBuf::from(home).join(".config/husk");
        Ok(KeyPaths {
            signing: dir.join("signing.key"),
            identity: dir.join("recipient.key"),
            recipient: dir.join("recipient.pub"),
            dir,
        })
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        bail!("invalid hex string");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("invalid hex string"))
        .collect()
}

pub struct Generated {
    pub signing_pubkey_hex: String,
    pub kept: Vec<PathBuf>,
}

/// Generates and writes both keypairs. Refuses if any exist, unless `force`.
pub fn generate(paths: &KeyPaths, force: bool) -> Result<Generated> {
    let existing: Vec<&Path> = [&paths.signing, &paths.identity, &paths.recipient]
        .into_iter()
        .map(PathBuf::as_path)
        .filter(|p| p.exists())
        .collect();
    if !existing.is_empty() && !force {
        let list: Vec<String> = existing.iter().map(|p| p.display().to_string()).collect();
        bail!(
            "keys already exist: {}\nTo restore a backup you already have what you need; do not \
             make new keys. To start over anyway, use --force: the old keys are renamed, and you \
             still need them for older backups.",
            list.join(", ")
        );
    }
    let kept = existing
        .into_iter()
        .map(set_aside)
        .collect::<Result<Vec<_>>>()?;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&paths.dir)
        .with_context(|| format!("cannot create {}", paths.dir.display()))?;

    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).context("cannot get random bytes from the system")?;
    let signing = SigningKey::from_bytes(&seed);
    #[allow(deprecated)] // See `Recipient`.
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public().to_string();
    let signing_pubkey_hex = to_hex(signing.verifying_key().as_bytes());

    write_private(
        &paths.signing,
        format!("{}\n", to_hex(&signing.to_bytes())).as_bytes(),
    )?;
    write_private(
        &paths.identity,
        format!(
            "# husk recovery key. PRIVATE: this file decrypts and checks your backups.\n\
             # public key: {recipient}\n{SIGNER_PREFIX}{signing_pubkey_hex}\n{}\n",
            identity.to_string().expose_secret()
        )
        .as_bytes(),
    )?;
    write_private(&paths.recipient, format!("{recipient}\n").as_bytes())?;

    Ok(Generated {
        signing_pubkey_hex,
        kept,
    })
}

/// Renames an old key to `<name>.old-<time>`. Keys are never overwritten or deleted.
fn set_aside(path: &Path) -> Result<PathBuf> {
    let time = chrono::Local::now().format("%Y%m%dT%H%M%S");
    let mut n = 0;
    loop {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".old-{time}"));
        if n > 0 {
            name.push(format!("-{n}"));
        }
        let old = PathBuf::from(name);
        if fs::symlink_metadata(&old).is_err() {
            fs::rename(path, &old).with_context(|| format!("cannot rename {}", path.display()))?;
            return Ok(old);
        }
        n += 1;
    }
}

pub fn trusted_signers(paths: &KeyPaths) -> Result<Vec<VerifyingKey>> {
    let mut found = Vec::new();
    if paths.signing.exists() {
        found.push(load_signing_key(paths)?.verifying_key());
    }
    if let Ok(text) = fs::read_to_string(&paths.identity) {
        if let Some(hex) = text.lines().find_map(|l| l.strip_prefix(SIGNER_PREFIX)) {
            let key = parse_verifying_key(hex)
                .with_context(|| format!("bad signing key in {}", paths.identity.display()))?;
            if !found.contains(&key) {
                found.push(key);
            }
        }
    }
    if found.is_empty() {
        bail!(
            "there is no key here to check the backup against.\n\
             On a new machine, first copy your recovery key to {}.\n\
             If it is already there, it was made by an older husk: add --pubkey <signing key>. \
             `husk keygen` printed that key, and `husk verify` shows it as Signer on the old \
             machine.",
            paths.identity.display()
        );
    }
    Ok(found)
}

/// Write with mode 0600 from creation, and force if the file already existed.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

pub fn load_signing_key(paths: &KeyPaths) -> Result<SigningKey> {
    let text = fs::read_to_string(&paths.signing).with_context(|| {
        format!(
            "cannot read signing key {} run `husk keygen` first",
            paths.signing.display()
        )
    })?;
    let seed: [u8; 32] = from_hex(&text)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} is not a 32-byte hex key", paths.signing.display()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// The public age recipient to encrypt to. Prefers `recipient.pub`
pub fn load_recipient(paths: &KeyPaths) -> Result<Recipient> {
    let missing = || {
        format!(
            "no age recipient found ({} or {}) run `husk keygen` first",
            paths.recipient.display(),
            paths.identity.display()
        )
    };
    if let Ok(text) = fs::read_to_string(&paths.recipient) {
        return Recipient::from_str(text.trim())
            .map_err(|e| anyhow::anyhow!("{} is invalid: {e}", paths.recipient.display()));
    }
    let text = fs::read_to_string(&paths.identity).with_context(missing)?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with(IDENTITY_PREFIX))
        .with_context(|| format!("no age identity in {}", paths.identity.display()))?;
    let identity = age::x25519::Identity::from_str(line)
        .map_err(|e| anyhow::anyhow!("{} is invalid: {e}", paths.identity.display()))?;
    Ok(identity.to_public())
}

/// The private age identity needed to decrypt. This is the file `husk keygen`
pub fn load_identity(paths: &KeyPaths) -> Result<age::x25519::Identity> {
    let text = fs::read_to_string(&paths.identity).with_context(|| {
        format!(
            "cannot read {}.\nThis is the identity file you were told to back up separately \
             when you ran `husk keygen` it is the only way to decrypt a backup. Copy it back \
             to that path (mode 0600) and retry.",
            paths.identity.display()
        )
    })?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with(IDENTITY_PREFIX))
        .with_context(|| format!("no age identity found in {}", paths.identity.display()))?;
    age::x25519::Identity::from_str(line)
        .map_err(|e| anyhow::anyhow!("{} is invalid: {e}", paths.identity.display()))
}

pub fn parse_verifying_key(hex: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = from_hex(hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be 32 bytes (64 hex chars)"))?;
    VerifyingKey::from_bytes(&bytes).context("not a valid Ed25519 public key")
}

#[cfg(test)]
#[allow(deprecated)] // See `Recipient`.
pub fn test_identity() -> age::x25519::Identity {
    age::x25519::Identity::generate()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(name: &str) -> KeyPaths {
        let dir = env::temp_dir().join(format!("husk-keys-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        KeyPaths {
            signing: dir.join("signing.key"),
            identity: dir.join("recipient.key"),
            recipient: dir.join("recipient.pub"),
            dir,
        }
    }

    #[test]
    fn the_recovery_key_alone_is_enough_on_a_new_machine() {
        let p = paths("recovery");
        let made = generate(&p, false).unwrap();
        fs::remove_file(&p.signing).unwrap();
        fs::remove_file(&p.recipient).unwrap();

        let signers = trusted_signers(&p).unwrap();
        assert_eq!(signers.len(), 1);
        assert_eq!(to_hex(signers[0].as_bytes()), made.signing_pubkey_hex);
        load_identity(&p).unwrap();

        // A key file from before the signer was recorded still decrypts, and says what to do.
        let old: String = fs::read_to_string(&p.identity)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with(SIGNER_PREFIX))
            .map(|l| format!("{l}\n"))
            .collect();
        fs::write(&p.identity, old).unwrap();
        load_identity(&p).unwrap();
        assert!(trusted_signers(&p)
            .unwrap_err()
            .to_string()
            .contains("--pubkey"));
        fs::remove_dir_all(&p.dir).unwrap();
    }

    #[test]
    fn force_keeps_the_old_keys() {
        let p = paths("force");
        generate(&p, false).unwrap();
        let before = fs::read(&p.identity).unwrap();
        assert!(generate(&p, false).is_err());
        let again = generate(&p, true).unwrap();
        assert_eq!(again.kept.len(), 3);
        assert_ne!(fs::read(&p.identity).unwrap(), before);
        assert!(again.kept.iter().any(|k| fs::read(k).unwrap() == before));
        fs::remove_dir_all(&p.dir).unwrap();
    }
}
