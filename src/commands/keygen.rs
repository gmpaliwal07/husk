use anyhow::Result;

use crate::keys::{self, KeyPaths};
use crate::ui::{self, Style};

pub fn run(force: bool) -> Result<()> {
    let paths = KeyPaths::new()?;
    let generated = keys::generate(&paths, force)?;
    let style = Style::stdout();

    if !generated.kept.is_empty() {
        println!(
            "{}",
            style.warning("your old keys were renamed; older backups still need them")
        );
        for old in &generated.kept {
            println!("    {}", style.path(&ui::short_path(old)));
        }
    }
    let recovery = style.path(&ui::short_path(&paths.identity));
    println!("{}", style.stage("Keys created"));
    println!("{}", style.field("Recovery key", &recovery));
    println!(
        "{}",
        style.field("Signing key", &style.path(&ui::short_path(&paths.signing)))
    );
    println!(
        "{}",
        style.field("Public signer", &generated.signing_pubkey_hex)
    );
    println!();
    println!(
        "{}",
        style.warning("copy the recovery key somewhere off this machine, now")
    );
    println!("It is the only file that can open your backups. If you lose it, they are gone.");
    println!("Use a password manager, or a disk that does not also hold the backups.");
    println!("Keep the signing key private too: whoever has it can forge a backup you'd trust.");
    Ok(())
}
