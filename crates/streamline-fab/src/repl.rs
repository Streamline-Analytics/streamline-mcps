//! Interactive REPL shell (`streamline-fab` with no arguments), matching `microsoft/fabric-cli` interactive mode.

use crate::{dispatch, Cli};
use clap::Parser;
use rustyline::error::ReadlineError;
use rustyline::DefaultEditor;
use std::sync::Arc;
use streamline_fab_core::{ErrorCode, FabContext, FabError, FabResult, UPSTREAM_FAB_VERSION};

pub async fn run_repl(ctx: Arc<FabContext>) -> FabResult<()> {
    let mut rl = DefaultEditor::new()
        .map_err(|e| FabError::new(ErrorCode::UnexpectedError, format!("REPL init error: {}", e)))?;
    let hist_path = ctx.config.read().await.config_dir.join("history.txt");
    let _ = rl.load_history(&hist_path);

    println!(
        "streamline-fab {} (upstream microsoft/fabric-cli v{} parity) — interactive mode",
        env!("CARGO_PKG_VERSION"),
        UPSTREAM_FAB_VERSION
    );
    println!("Type 'help' for commands, 'exit' or Ctrl-D to quit.");

    loop {
        let cwd = ctx.cwd().await;
        let prompt = format!("fab:{}$ ", cwd);
        match rl.readline(&prompt) {
            Ok(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                if !lower.starts_with("auth login") && !lower.contains("--password") && !lower.contains("--federated-token") {
                    let _ = rl.add_history_entry(trimmed);
                }

                match trimmed.to_ascii_lowercase().as_str() {
                    "quit" | "q" | "exit" => {
                        println!("Exiting interactive mode. Goodbye!");
                        break;
                    }
                    "help" | "h" => {
                        let _ = Cli::try_parse_from(["streamline-fab", "--help"])
                            .map_err(|e| print!("{}", e));
                        continue;
                    }
                    "version" | "v" => {
                        println!(
                            "streamline-fab {} (upstream microsoft/fabric-cli v{} parity)",
                            env!("CARGO_PKG_VERSION"),
                            UPSTREAM_FAB_VERSION
                        );
                        continue;
                    }
                    _ => {}
                }

                let Some(mut tokens) = shlex::split(trimmed) else {
                    eprintln!("x [InvalidInput] Unterminated quote in command.");
                    continue;
                };
                tokens.insert(0, "streamline-fab".to_string());

                match Cli::try_parse_from(&tokens) {
                    Ok(parsed) => {
                        let json_override = parsed
                            .output_format
                            .as_deref()
                            .map(|s| s.eq_ignore_ascii_case("json"));
                        if let Some(cmd) = parsed.command {
                            match dispatch(&ctx, cmd, json_override).await {
                                Ok(out) => {
                                    if !out.is_empty() {
                                        println!("{}", out);
                                    }
                                }
                                Err(e) => eprintln!("{}", e),
                            }
                        }
                    }
                    Err(e) => {
                        eprint!("{}", e);
                    }
                }
            }
            Err(ReadlineError::Interrupted) => continue,
            Err(ReadlineError::Eof) => {
                println!("Exiting interactive mode. Goodbye!");
                break;
            }
            Err(e) => {
                return Err(FabError::new(ErrorCode::UnexpectedError, e.to_string()));
            }
        }
    }

    if let Some(parent) = hist_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = rl.save_history(&hist_path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&hist_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
