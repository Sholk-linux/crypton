use clap::{CommandFactory, Parser, ValueHint};
use clap_complete::{Shell, generate};
use std::io::{self, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

use rpassword::read_password;

mod crypto;

#[derive(Parser, Debug)]
#[command(author, version, about = "File encryption tool")]
struct Cli {
    /// Encrypt file
    #[arg(short = 'E', long = "encrypt")]
    encrypt: bool,

    /// Decrypt file
    #[arg(short = 'D', long = "decrypt")]
    decrypt: bool,

    /// Password (optional; if not provided, read from stdin)
    #[arg(short = 'P', long = "password")]
    password: Option<String>,

    /// Delete original after operation and use original filename (no .crypt extension)
    #[arg(long = "rewrite")]
    rewrite: bool,

    /// Force decryption of a file without .crypt extension
    #[arg(short = 'F', long = "force")]
    force: bool,

    /// Generate shell completion script and exit
    #[arg(long = "completions", value_name = "SHELL")]
    completions: Option<Shell>,

    /// Input file
    #[arg(value_hint = ValueHint::FilePath)]
    file: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    // Shell completion request: emit the script and exit.
    if let Some(shell) = cli.completions {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "crypton", &mut io::stdout());
        return Ok(());
    }

    if !cli.encrypt && !cli.decrypt {
        return Err("Either --encrypt (-E) or --decrypt (-D) must be specified".into());
    }
    if cli.encrypt && cli.decrypt {
        return Err("Cannot use --encrypt and --decrypt at the same time".into());
    }

    let file = cli
        .file
        .ok_or("Input file must be specified (use --help for usage)")?;

    let password: Zeroizing<String> = match cli.password {
        Some(p) => Zeroizing::new(p),
        None => {
            eprint!("Password: ");
            io::stderr().flush()?;
            let p = read_password()?;
            Zeroizing::new(p)
        }
    };

    if cli.encrypt {
        crypto::encrypt_file(&file, &password, cli.rewrite)?;
    } else {
        crypto::decrypt_file(&file, &password, cli.rewrite, cli.force)?;
    }

    Ok(())
}
