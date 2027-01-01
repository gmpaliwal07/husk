use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::builder::styling::{AnsiColor, Styles};
use clap::{CommandFactory, Parser, Subcommand};
use husk::commands;

const STYLES: Styles = Styles::styled()
    .header(AnsiColor::Blue.on_default().bold())
    .usage(AnsiColor::Blue.on_default().bold())
    .literal(AnsiColor::Green.on_default().bold());

const EXAMPLES: &str = "\
Examples:
  husk                                 open the full-screen interface
  husk keygen                          create your keys (once)
  husk backup                          choose what to save, then save it
  husk verify backup.husk              check a backup without opening it
  husk restore backup.husk             show the plan, ask, then restore
  husk restore backup.husk --only ~/app
                                       restore one repo, file or folder
  husk restore backup.husk --target-root /tmp/try
                                       restore into a separate folder";

#[derive(Parser)]
#[command(
    name = "husk",
    version,
    about = "Back up a Linux setup to one encrypted file, and restore it",
    styles = STYLES,
    after_help = EXAMPLES
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Ui,
    Init,
    Backup {
        #[arg(long, short)]
        interactive: bool,
        #[arg(long)]
        configure: bool,
        #[arg(long, short, value_name = "FILE")]
        output: Option<PathBuf>,
        #[arg(long, short)]
        verbose: bool,
    },
    /// Edit what gets backed up and where
    Configure,
    /// Restore from a backup, after showing a plan
    Restore {
        /// The backup to restore
        #[arg(value_name = "FILE")]
        path: PathBuf,
        /// Restore even if the distro differs within the same family
        #[arg(long)]
        force: bool,
        /// Write everything under this folder instead, and install nothing
        #[arg(long, value_name = "DIR")]
        target_root: Option<PathBuf>,
        /// Do not install packages, apps or extensions
        #[arg(long)]
        skip_packages: bool,
        /// Restore only this: a path, an app, or packages, dotfiles, repos, compose, env, apps or
        /// personal. Can be given more than once
        #[arg(long, value_name = "WHAT")]
        only: Vec<String>,
        /// Show what is in the backup and stop
        #[arg(long)]
        list: bool,
        /// Check against this signing key instead of your own
        #[arg(long, value_name = "KEY")]
        pubkey: Option<String>,
    },
    /// Create your signing and recovery keys
    Keygen {
        #[arg(long)]
        force: bool,
    },
    /// Check that a backup is intact and signed
    Verify {
        #[arg(value_name = "FILE")]
        path: PathBuf,
        #[arg(long, value_name = "KEY")]
        pubkey: Option<String>,
    },
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();

    let Some(command) = cli.command else {
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            husk::tui::run()?;
            return Ok(ExitCode::SUCCESS);
        }
        eprint!("{}", Cli::command().render_help());
        return Ok(ExitCode::from(2));
    };
    let code = match command {
        Command::Ui => {
            husk::tui::run()?;
            ExitCode::SUCCESS
        }
        Command::Init => {
            commands::init::run()?;
            ExitCode::SUCCESS
        }
        Command::Backup {
            interactive,
            configure,
            output,
            verbose,
        } => {
            commands::backup::run(commands::backup::Args {
                interactive,
                configure,
                output,
                verbose,
            })?;
            ExitCode::SUCCESS
        }
        Command::Configure => {
            commands::configure::run()?;
            ExitCode::SUCCESS
        }
        Command::Restore {
            path,
            force,
            target_root,
            skip_packages,
            only,
            list,
            pubkey,
        } => {
            let options = husk::archive::restore::Options {
                target_root,
                skip_packages,
            };
            commands::restore::run(
                &path,
                &commands::restore::Args {
                    force,
                    pubkey,
                    only,
                    list,
                    options,
                },
            )?
        }
        Command::Keygen { force } => {
            commands::keygen::run(force)?;
            ExitCode::SUCCESS
        }
        Command::Verify { path, pubkey } => commands::verify::run(&path, pubkey.as_deref())?,
    };
    Ok(code)
}
