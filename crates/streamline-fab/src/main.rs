//! Pure-Rust Microsoft Fabric CLI & MCP Server (`streamline-fab`).
//! 100% command & type parity with `microsoft/fabric-cli` `v1.9.0`.

mod fabriciq;
mod mcp;
mod repl;

use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use streamline_fab_core::auth::{AuthManager, LoginOptions};
use streamline_fab_core::client::FabricClient;
use streamline_fab_core::config::FabConfig;
use streamline_fab_core::error::{FabError, FabResult, EXIT_CODE_SUCCESS};
use streamline_fab_core::ops::{self, api::ApiOptions, fs::GetOptions, fs::LsOptions, jobs::JobRunOptions, jobs::ScheduleOptions, tables::TableLoadOptions, FabContext};
use streamline_fab_core::query::{format_table, format_value};
use streamline_fab_core::UPSTREAM_FAB_VERSION;

#[derive(Parser, Debug)]
#[command(
    name = "streamline-fab",
    version = env!("CARGO_PKG_VERSION"),
    about = "Pure-Rust Microsoft Fabric CLI & MCP Server (100% parity with microsoft/fabric-cli v1.9.0)",
    after_help = "Run without arguments to launch interactive mode, or `streamline-fab mcp` for the MCP server."
)]
pub struct Cli {
    /// Override output format (text or json)
    #[arg(long = "output_format", global = true)]
    pub output_format: Option<String>,

    /// Enable debug HTTP logging
    #[arg(long, global = true)]
    pub debug: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Authenticate with Fabric.
    Auth {
        #[command(subcommand)]
        cmd: AuthCommands,
    },
    /// Manage CLI configuration.
    Config {
        #[command(subcommand)]
        cmd: ConfigCommands,
    },
    /// List workspaces, items, and files.
    #[command(visible_alias = "dir")]
    Ls {
        #[arg(num_args = 0..)]
        path: Vec<String>,
        #[arg(short = 'l', long)]
        long: bool,
        #[arg(short = 'a', long)]
        all: bool,
        #[arg(short = 'q', long)]
        query: Option<String>,
    },
    /// Change current Fabric virtual working directory.
    Cd {
        #[arg(num_args = 1..)]
        path: Vec<String>,
    },
    /// Print current Fabric virtual working directory.
    Pwd,
    /// Check if a workspace, item, or file exists.
    Exists {
        #[arg(num_args = 1..)]
        path: Vec<String>,
    },
    /// Get workspace, item, or virtual resource properties.
    Get {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'q', long, num_args = 1..)]
        query: Option<Vec<String>>,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(short = 'v', long)]
        verbose: bool,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Set workspace or item properties.
    Set {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'q', long)]
        query: String,
        #[arg(short = 'i', long, num_args = 1..)]
        input: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Create a workspace, item, folder, or OneLake directory.
    Mkdir {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'P', long, num_args = 0..)]
        params: Vec<String>,
    },
    /// Delete a workspace, item, folder, or OneLake path.
    #[command(visible_alias = "del")]
    Rm {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(long)]
        hard: bool,
    },
    /// Copy an item, folder, or OneLake file (supports local <-> OneLake and parallel recursive copy).
    #[command(visible_alias = "copy")]
    Cp {
        from_path: String,
        to_path: String,
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(short = 'r', long)]
        recursive: bool,
        #[arg(long = "block_on_path_collision", visible_short_alias = 'b')]
        block_on_path_collision: bool,
    },
    /// Move an item, folder, or OneLake file.
    #[command(visible_alias = "move")]
    Mv {
        from_path: String,
        to_path: String,
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(short = 'r', long)]
        recursive: bool,
    },
    /// Create a OneLake shortcut.
    #[command(visible_alias = "mklink")]
    Ln {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long = "type")]
        shortcut_type: String,
        #[arg(long, num_args = 1..)]
        target: Option<Vec<String>>,
        #[arg(short = 'i', long, num_args = 1..)]
        input: Option<Vec<String>>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Export an item definition (or whole workspace with -a).
    Export {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(short = 'a', long)]
        all: bool,
        #[arg(long)]
        format: Option<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Bulk-export a workspace or folder while preserving folder structure.
    #[command(name = "bulk-export")]
    BulkExport {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(long)]
        recursive: bool,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Import a local item definition (PBIP/TMDL/Notebook/Pipeline/etc.) into Fabric.
    Import {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'i', long)]
        input: PathBuf,
        #[arg(long)]
        format: Option<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Deploy items using a YAML/JSON configuration file.
    Deploy {
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "target_env", default_value = "N/A")]
        target_env: String,
        #[arg(short = 'P', long, num_args = 1..)]
        params: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(long = "bulk_publish")]
        bulk_publish: bool,
    },
    /// Open a workspace or item in the Fabric / Power BI browser portal.
    Open {
        #[arg(num_args = 1..)]
        path: Vec<String>,
    },
    /// Start a Fabric Capacity or Mirrored Database.
    Start {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Stop a Fabric Capacity or Mirrored Database.
    Stop {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Assign a Capacity or Domain to a workspace.
    Assign {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'W', long, num_args = 1..)]
        workspace: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Unassign a Capacity or Domain from a workspace.
    Unassign {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'W', long, num_args = 1..)]
        workspace: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Clear the terminal screen.
    #[command(visible_alias = "cls")]
    Clear,
    /// Manage and schedule Fabric jobs (and Semantic Model refreshes).
    Job {
        #[command(subcommand)]
        cmd: JobCommands,
    },
    /// Manage Access Control Lists [admin].
    Acl {
        #[command(subcommand)]
        cmd: AclCommands,
    },
    /// Manage sensitivity labels [admin].
    Label {
        #[command(subcommand)]
        cmd: LabelCommands,
    },
    /// Manage Delta Lake tables.
    Table {
        #[command(subcommand)]
        cmd: TableCommands,
    },
    /// Make raw authenticated REST requests (fabric, powerbi, storage, azure).
    Api {
        endpoint: String,
        #[arg(short = 'X', long, default_value = "get")]
        method: String,
        #[arg(short = 'i', long, num_args = 1..)]
        input: Option<Vec<String>>,
        #[arg(short = 'A', long)]
        audience: Option<String>,
        #[arg(short = 'P', long, num_args = 1..)]
        params: Vec<String>,
        #[arg(short = 'H', long, num_args = 1..)]
        headers: Vec<String>,
        #[arg(short = 'q', long, num_args = 1..)]
        query: Option<Vec<String>>,
        #[arg(long = "show_headers")]
        show_headers: bool,
    },
    /// Show supported commands and capabilities for a Fabric path or item type.
    Desc {
        #[arg(num_args = 0..)]
        path: Vec<String>,
    },
    /// Search workspaces and items across the tenant (parallel async).
    Find {
        search_text: String,
        #[arg(short = 'P', long, num_args = 0..)]
        params: Vec<String>,
        #[arg(short = 'l', long)]
        long: bool,
        #[arg(short = 'q', long, num_args = 1..)]
        query: Option<Vec<String>>,
    },
    /// Manage CLI extensions (info/compatibility).
    Extension,
    /// Start the native JSON-RPC 2.0 stdio MCP server for AI agents.
    Mcp,
    /// Start the auto-refreshing Fabric IQ MCP stdio proxy (replaces static bearer token scripts).
    #[command(name = "fabriciq-mcp")]
    FabriciqMcp {
        #[arg(long, default_value = fabriciq::DEFAULT_FABRICIQ_URL)]
        url: String,
        #[arg(long, default_value = fabriciq::DEFAULT_FABRICIQ_VARIANTS)]
        variants: String,
    },
    /// Validate Fabric Data Pipeline DAGs (*.DataPipeline/pipeline-content.json) for Wait-0, cycles, broken deps, and Try-Catch swallows.
    #[command(name = "dag-validate")]
    DagValidate {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Show CLI and upstream parity version info.
    Version,
}

#[derive(Subcommand, Debug)]
pub enum AuthCommands {
    /// Sign in via interactive Entra PKCE SSO, Azure CLI, Service Principal, or Managed Identity.
    Login {
        #[arg(short = 'u', long)]
        username: Option<String>,
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(short = 't', long)]
        tenant: Option<String>,
        #[arg(short = 'I', long)]
        identity: bool,
        #[arg(long)]
        certificate: Option<String>,
        #[arg(long = "federated-token")]
        federated_token: Option<String>,
        #[arg(long = "azure-cli")]
        azure_cli: bool,
    },
    /// Sign out and clear stored credentials.
    Logout,
    /// Display active account and authentication state.
    Status,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommands {
    /// Set a configuration key.
    Set { key: String, value: String },
    /// Get a configuration key.
    Get { key: String },
    /// List all configuration values.
    #[command(visible_alias = "dir")]
    Ls,
    /// Clear the local workspace/metadata cache.
    #[command(name = "clear-cache")]
    ClearCache,
}

#[derive(Args, Debug)]
pub struct JobStartArgs {
    #[arg(num_args = 1..)]
    pub path: Vec<String>,
    #[arg(short = 'P', long, num_args = 1..)]
    pub params: Vec<String>,
    #[arg(short = 'C', long, num_args = 1..)]
    pub config: Vec<String>,
    #[arg(short = 'i', long, num_args = 1..)]
    pub input: Option<Vec<String>>,
    #[arg(short = 'w', long)]
    pub wait: bool,
    #[arg(long)]
    pub timeout: Option<u64>,
    #[arg(long = "polling_interval")]
    pub polling_interval: Option<u64>,
}

#[derive(Subcommand, Debug)]
pub enum JobCommands {
    /// Start a job asynchronously (or wait with -w).
    Start(JobStartArgs),
    /// Run a job synchronously and wait until completion.
    Run(JobStartArgs),
    /// List job runs or schedules (`--schedule`).
    #[command(name = "run-list")]
    RunList {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long)]
        schedule: bool,
    },
    /// Get status of a specific job instance or schedule.
    #[command(name = "run-status")]
    RunStatus {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long)]
        id: String,
        #[arg(long)]
        schedule: bool,
    },
    /// Cancel a running job instance.
    #[command(name = "run-cancel")]
    RunCancel {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long)]
        id: String,
        #[arg(short = 'w', long)]
        wait: bool,
    },
    /// Create a job schedule.
    #[command(name = "run-sch")]
    RunSch {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'i', long, num_args = 1..)]
        input: Option<Vec<String>>,
        #[arg(long)]
        enable: bool,
        #[arg(long = "type")]
        sch_type: Option<String>,
        #[arg(long)]
        interval: Option<u64>,
        #[arg(long)]
        start: Option<String>,
        #[arg(long)]
        end: Option<String>,
        #[arg(long)]
        days: Option<String>,
    },
    /// Update an existing job schedule.
    #[command(name = "run-update")]
    RunUpdate {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long)]
        id: String,
        #[arg(short = 'i', long, num_args = 1..)]
        input: Option<Vec<String>>,
        #[arg(long)]
        enable: bool,
        #[arg(long)]
        disable: bool,
        #[arg(long = "type")]
        sch_type: Option<String>,
        #[arg(long)]
        interval: Option<u64>,
        #[arg(long)]
        start: Option<String>,
        #[arg(long)]
        end: Option<String>,
        #[arg(long)]
        days: Option<String>,
    },
    /// Delete a job schedule.
    #[command(name = "run-rm")]
    RunRm {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long)]
        id: String,
        #[arg(short = 'f', long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AclCommands {
    #[command(visible_alias = "dir")]
    Ls {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'l', long)]
        long: bool,
        #[arg(short = 'q', long)]
        query: Option<String>,
    },
    Get {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'q', long, num_args = 1..)]
        query: Option<Vec<String>>,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    Set {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'I', long)]
        identity: String,
        #[arg(short = 'R', long)]
        role: String,
        #[arg(short = 'f', long)]
        force: bool,
    },
    #[command(visible_alias = "del")]
    Rm {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'I', long)]
        identity: String,
        #[arg(short = 'f', long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum LabelCommands {
    Set {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'n', long, num_args = 1..)]
        name: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    #[command(visible_alias = "del")]
    Rm {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(short = 'f', long)]
        force: bool,
    },
    #[command(name = "list-local")]
    ListLocal,
}

#[derive(Subcommand, Debug)]
pub enum TableCommands {
    /// Inspect Delta table schema from _delta_log.
    Schema {
        #[arg(num_args = 1..)]
        path: Vec<String>,
    },
    /// Load files/folders from OneLake into a Delta table.
    Load {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long)]
        file: String,
        #[arg(long)]
        extension: Option<String>,
        #[arg(long, default_value = "overwrite")]
        mode: String,
        #[arg(long)]
        format: Option<String>,
    },
    /// Optimize a Delta table (V-Order / Z-Order).
    Optimize {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long)]
        vorder: bool,
        #[arg(long)]
        zorder: Option<String>,
    },
    /// Vacuum stale files from a Delta table.
    Vacuum {
        #[arg(num_args = 1..)]
        path: Vec<String>,
        #[arg(long = "retain_n_hours", default_value_t = 168)]
        retain_n_hours: u64,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let cfg = match FabConfig::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(e.exit_code());
        }
    };
    let debug = cli.debug || cfg.get_bool("debug_enabled");
    let json_override = cli
        .output_format
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("json"));
    let auth = match AuthManager::new(&cfg) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(e.exit_code());
        }
    };
    let client = match FabricClient::new(auth, debug) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(e.exit_code());
        }
    };
    let ctx = Arc::new(FabContext::new(client, cfg));

    let code = match cli.command {
        None => {
            if let Err(e) = repl::run_repl(ctx).await {
                eprintln!("{}", e);
                e.exit_code()
            } else {
                EXIT_CODE_SUCCESS
            }
        }
        Some(Commands::Mcp) => {
            if let Err(e) = mcp::run_mcp_server(ctx).await {
                eprintln!("MCP server error: {}", e);
                1
            } else {
                EXIT_CODE_SUCCESS
            }
        }
        Some(Commands::FabriciqMcp { url, variants }) => {
            if let Err(e) = fabriciq::run_fabriciq_proxy(ctx, url, variants).await {
                eprintln!("FabricIQ proxy error: {}", e);
                1
            } else {
                EXIT_CODE_SUCCESS
            }
        }
        Some(cmd) => match dispatch(&ctx, cmd, json_override).await {
            Ok(out) => {
                if !out.is_empty() {
                    println!("{}", out);
                }
                EXIT_CODE_SUCCESS
            }
            Err(e) => {
                eprintln!("{}", e);
                e.exit_code()
            }
        },
    };
    std::process::exit(code);
}

pub async fn dispatch(
    ctx: &FabContext,
    cmd: Commands,
    json_override: Option<bool>,
) -> FabResult<String> {
    let json_mode = match json_override {
        Some(b) => b,
        None => ctx.config.read().await.output_is_json(),
    };

    match cmd {
        Commands::Version => {
            let v = json!({
                "streamline_fab": env!("CARGO_PKG_VERSION"),
                "upstream_fabric_cli_parity": UPSTREAM_FAB_VERSION,
                "engine": "pure-rust"
            });
            if json_mode {
                Ok(serde_json::to_string_pretty(&v).unwrap())
            } else {
                Ok(format!(
                    "streamline-fab {} (upstream microsoft/fabric-cli v{} parity)",
                    env!("CARGO_PKG_VERSION"),
                    UPSTREAM_FAB_VERSION
                ))
            }
        }
        Commands::Clear => {
            print!("\x1B[2J\x1B[1;1H");
            Ok(String::new())
        }
        Commands::Extension => Ok(
            "streamline-fab is a single static binary with built-in MCP (`streamline-fab mcp`). External Python extensions are not required."
                .to_string(),
        ),
        Commands::Auth { cmd } => match cmd {
            AuthCommands::Login {
                username,
                password,
                tenant,
                identity,
                certificate,
                federated_token,
                azure_cli,
            } => {
                let status = ctx
                    .client
                    .auth()
                    .login(LoginOptions {
                        username,
                        password,
                        tenant,
                        identity,
                        certificate,
                        federated_token,
                        azure_cli,
                    })
                    .await?;
                let val = serde_json::to_value(&status).unwrap();
                Ok(format_value(&val, json_mode))
            }
            AuthCommands::Logout => {
                ctx.client.auth().logout().await?;
                Ok(format_value(&json!({"logged_out": true}), json_mode))
            }
            AuthCommands::Status => {
                let status = ctx.client.auth().status().await;
                let val = serde_json::to_value(&status).unwrap();
                Ok(format_value(&val, json_mode))
            }
        },
        Commands::Config { cmd } => match cmd {
            ConfigCommands::Set { key, value } => {
                ctx.config.write().await.set(&key, &value)?;
                Ok(format_value(&json!({key: value}), json_mode))
            }
            ConfigCommands::Get { key } => {
                let val = ctx.config.read().await.get(&key)?;
                Ok(format_value(
                    &val.map(Value::String).unwrap_or(Value::Null),
                    json_mode,
                ))
            }
            ConfigCommands::Ls => {
                let map = ctx.config.read().await.list();
                if json_mode {
                    Ok(serde_json::to_string_pretty(&map).unwrap())
                } else {
                    let rows: Vec<Vec<String>> = map
                        .into_iter()
                        .map(|(k, v)| vec![k, v])
                        .collect();
                    Ok(format_table(&["key", "value"], &rows))
                }
            }
            ConfigCommands::ClearCache => {
                ctx.invalidate_cache().await;
                let removed = ctx.config.read().await.clear_cache()?;
                Ok(format_value(&json!({"cleared_entries": removed}), json_mode))
            }
        },
        Commands::Ls { path, long, all, query } => {
            let joined = join_opt(&path);
            let val = ops::fs::ls(
                ctx,
                joined.as_deref(),
                &LsOptions { long, all, query },
            )
            .await?;
            if json_mode {
                Ok(serde_json::to_string_pretty(&val).unwrap())
            } else {
                Ok(ops::fs::format_ls_text(&val, long))
            }
        }
        Commands::Cd { path } => {
            let p = path.join(" ");
            let new_cwd = ops::fs::cd(ctx, &p).await?;
            Ok(format_value(&json!(new_cwd), json_mode))
        }
        Commands::Pwd => {
            let cwd = ops::fs::pwd(ctx).await;
            Ok(format_value(&json!(cwd), json_mode))
        }
        Commands::Exists { path } => {
            let p = path.join(" ");
            let ok = ops::fs::exists(ctx, &p).await?;
            Ok(format_value(&json!(ok), json_mode))
        }
        Commands::Get {
            path,
            query,
            output,
            verbose,
            force,
        } => {
            let p = path.join(" ");
            let q = query.map(|v| v.join(" "));
            let val = ops::fs::get(
                ctx,
                &p,
                &GetOptions {
                    query: q,
                    output,
                    verbose,
                    force,
                },
            )
            .await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Set {
            path,
            query,
            input,
            force,
        } => {
            let p = path.join(" ");
            let inp = input.join(" ");
            let val = ops::fs::set(ctx, &p, &query, &inp, force).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Mkdir { path, params } => {
            let p = path.join(" ");
            let val = ops::fs::mkdir(ctx, &p, &params).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Rm { path, force, hard } => {
            let p = path.join(" ");
            let val = ops::fs::rm(ctx, &p, force, hard).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Cp {
            from_path,
            to_path,
            force,
            recursive,
            block_on_path_collision,
        } => {
            let val =
                ops::fs::cp(ctx, &from_path, &to_path, force, recursive, block_on_path_collision)
                    .await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Mv {
            from_path,
            to_path,
            force,
            recursive,
        } => {
            let val = ops::fs::mv(ctx, &from_path, &to_path, force, recursive).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Ln {
            path,
            shortcut_type,
            target,
            input,
            force,
        } => {
            let p = path.join(" ");
            let tgt = target.map(|v| v.join(" "));
            let inp = input.map(|v| v.join(" "));
            let val = ops::fs::ln(
                ctx,
                &p,
                &shortcut_type,
                tgt.as_deref(),
                inp.as_deref(),
                force,
            )
            .await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Export {
            path,
            output,
            all,
            format,
            force,
        } => {
            let p = path.join(" ");
            let val = ops::fs::export(ctx, &p, &output, all, format.as_deref(), force).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::BulkExport {
            path,
            output,
            recursive,
            force,
        } => {
            let p = path.join(" ");
            let val = ops::fs::bulk_export(ctx, &p, &output, recursive, force).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Import {
            path,
            input,
            format,
            force,
        } => {
            let p = path.join(" ");
            let val = ops::fs::import(ctx, &p, &input, format.as_deref(), force).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Deploy {
            config,
            target_env,
            params,
            force,
            bulk_publish,
        } => {
            let val =
                ops::fs::deploy(ctx, &config, &target_env, &params, force, bulk_publish).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Open { path } => {
            let p = path.join(" ");
            let url = ops::fs::open_in_browser(ctx, &p).await?;
            Ok(format_value(&json!({"opened": url}), json_mode))
        }
        Commands::Start { path, .. } => {
            let p = path.join(" ");
            let val = ops::fs::start_or_stop(ctx, &p, true).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Stop { path, .. } => {
            let p = path.join(" ");
            let val = ops::fs::start_or_stop(ctx, &p, false).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Assign { path, workspace, .. } => {
            let p = path.join(" ");
            let ws = workspace.join(" ");
            let val = ops::fs::assign_or_unassign(ctx, &p, &ws, true).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Unassign { path, workspace, .. } => {
            let p = path.join(" ");
            let ws = workspace.join(" ");
            let val = ops::fs::assign_or_unassign(ctx, &p, &ws, false).await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Job { cmd } => match cmd {
            JobCommands::Start(args) => {
                let p = args.path.join(" ");
                let val = ops::jobs::start_or_run(
                    ctx,
                    &p,
                    &JobRunOptions {
                        params: args.params,
                        config: args.config,
                        input: args.input.map(|v| v.join(" ")),
                        wait: args.wait,
                        timeout_secs: args.timeout,
                        polling_interval_secs: args.polling_interval,
                    },
                )
                .await?;
                Ok(format_value(&val, json_mode))
            }
            JobCommands::Run(args) => {
                let p = args.path.join(" ");
                let val = ops::jobs::start_or_run(
                    ctx,
                    &p,
                    &JobRunOptions {
                        params: args.params,
                        config: args.config,
                        input: args.input.map(|v| v.join(" ")),
                        wait: true,
                        timeout_secs: args.timeout,
                        polling_interval_secs: args.polling_interval,
                    },
                )
                .await?;
                Ok(format_value(&val, json_mode))
            }
            JobCommands::RunList { path, schedule } => {
                let p = path.join(" ");
                let val = ops::jobs::run_list(ctx, &p, schedule).await?;
                Ok(format_value(&val, json_mode))
            }
            JobCommands::RunStatus { path, id, schedule } => {
                let p = path.join(" ");
                let val = ops::jobs::run_status(ctx, &p, &id, schedule).await?;
                Ok(format_value(&val, json_mode))
            }
            JobCommands::RunCancel { path, id, wait } => {
                let p = path.join(" ");
                let val = ops::jobs::run_cancel(ctx, &p, &id, wait).await?;
                Ok(format_value(&val, json_mode))
            }
            JobCommands::RunSch {
                path,
                input,
                enable,
                sch_type,
                interval,
                start,
                end,
                days,
            } => {
                let p = path.join(" ");
                let val = ops::jobs::run_sch(
                    ctx,
                    &p,
                    &ScheduleOptions {
                        input: input.map(|v| v.join(" ")),
                        enabled: Some(enable),
                        sch_type,
                        interval,
                        start,
                        end,
                        days,
                    },
                )
                .await?;
                Ok(format_value(&val, json_mode))
            }
            JobCommands::RunUpdate {
                path,
                id,
                input,
                enable,
                disable,
                sch_type,
                interval,
                start,
                end,
                days,
            } => {
                let p = path.join(" ");
                let enabled = if disable {
                    Some(false)
                } else if enable {
                    Some(true)
                } else {
                    None
                };
                let val = ops::jobs::run_update(
                    ctx,
                    &p,
                    &id,
                    &ScheduleOptions {
                        input: input.map(|v| v.join(" ")),
                        enabled,
                        sch_type,
                        interval,
                        start,
                        end,
                        days,
                    },
                )
                .await?;
                Ok(format_value(&val, json_mode))
            }
            JobCommands::RunRm { path, id, .. } => {
                let p = path.join(" ");
                let val = ops::jobs::run_rm(ctx, &p, &id).await?;
                Ok(format_value(&val, json_mode))
            }
        },
        Commands::Acl { cmd } => match cmd {
            AclCommands::Ls { path, query, .. } => {
                let p = path.join(" ");
                let val = ops::acls::ls(ctx, &p, query.as_deref()).await?;
                Ok(format_value(&val, json_mode))
            }
            AclCommands::Get {
                path,
                query,
                output,
                force,
            } => {
                let p = path.join(" ");
                let q = query.map(|v| v.join(" "));
                let val = ops::acls::get(ctx, &p, q.as_deref(), output.as_deref(), force).await?;
                Ok(format_value(&val, json_mode))
            }
            AclCommands::Set {
                path,
                identity,
                role,
                ..
            } => {
                let p = path.join(" ");
                let val = ops::acls::set(ctx, &p, &identity, &role).await?;
                Ok(format_value(&val, json_mode))
            }
            AclCommands::Rm { path, identity, .. } => {
                let p = path.join(" ");
                let val = ops::acls::rm(ctx, &p, &identity).await?;
                Ok(format_value(&val, json_mode))
            }
        },
        Commands::Label { cmd } => match cmd {
            LabelCommands::Set { path, name, .. } => {
                let p = path.join(" ");
                let n = name.join(" ");
                let val = ops::labels::set(ctx, &p, &n).await?;
                Ok(format_value(&val, json_mode))
            }
            LabelCommands::Rm { path, .. } => {
                let p = path.join(" ");
                let val = ops::labels::rm(ctx, &p).await?;
                Ok(format_value(&val, json_mode))
            }
            LabelCommands::ListLocal => {
                let val = ops::labels::list_local(ctx).await?;
                Ok(format_value(&val, json_mode))
            }
        },
        Commands::Table { cmd } => match cmd {
            TableCommands::Schema { path } => {
                let p = path.join(" ");
                let val = ops::tables::schema(ctx, &p).await?;
                Ok(format_value(&val, json_mode))
            }
            TableCommands::Load {
                path,
                file,
                extension,
                mode,
                format,
            } => {
                let p = path.join(" ");
                let val = ops::tables::load(
                    ctx,
                    &p,
                    &TableLoadOptions {
                        file,
                        extension,
                        mode,
                        format,
                    },
                )
                .await?;
                Ok(format_value(&val, json_mode))
            }
            TableCommands::Optimize {
                path,
                vorder,
                zorder,
            } => {
                let p = path.join(" ");
                let val = ops::tables::optimize(ctx, &p, vorder, zorder.as_deref()).await?;
                Ok(format_value(&val, json_mode))
            }
            TableCommands::Vacuum {
                path,
                retain_n_hours,
            } => {
                let p = path.join(" ");
                let val = ops::tables::vacuum(ctx, &p, retain_n_hours).await?;
                Ok(format_value(&val, json_mode))
            }
        },
        Commands::Api {
            endpoint,
            method,
            input,
            audience,
            params,
            headers,
            query,
            show_headers,
        } => {
            let val = ops::api::request(
                ctx,
                &endpoint,
                &ApiOptions {
                    method,
                    input: input.map(|v| v.join(" ")),
                    audience,
                    params,
                    headers,
                    query: query.map(|v| v.join(" ")),
                    show_headers,
                    allow_file_input: true,
                },
            )
            .await?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Desc { path } => {
            let joined = join_opt(&path);
            let cwd = ctx.cwd().await;
            let val = ops::describe::describe(joined.as_deref(), &cwd)?;
            Ok(format_value(&val, json_mode))
        }
        Commands::Find {
            search_text,
            params,
            long,
            query,
        } => {
            let q = query.map(|v| v.join(" "));
            let val = ops::find::find(ctx, &search_text, &params, q.as_deref()).await?;
            if json_mode {
                Ok(serde_json::to_string_pretty(&val).unwrap())
            } else if let Some(arr) = val.as_array() {
                if !long {
                    Ok(arr
                        .iter()
                        .filter_map(|v| v.get("path").and_then(|s| s.as_str()))
                        .collect::<Vec<_>>()
                        .join("\n"))
                } else {
                    let rows: Vec<Vec<String>> = arr
                        .iter()
                        .map(|v| {
                            vec![
                                v.get("path").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                                v.get("id").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                                v.get("type").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                            ]
                        })
                        .collect();
                    Ok(format_table(&["path", "id", "type"], &rows))
                }
            } else {
                Ok(format_value(&val, false))
            }
        }
        Commands::DagValidate { path } => {
            let report = ops::dag::validate_path(&path)?;
            let val = serde_json::to_value(&report).unwrap();
            if report.errors > 0 {
                let rendered = format_value(&val, json_mode);
                return Err(FabError::new(
                    streamline_fab_core::ErrorCode::InvalidInput,
                    format!(
                        "DAG validation found {} error(s), {} warning(s):\n{}",
                        report.errors, report.warnings, rendered
                    ),
                ));
            }
            if json_mode {
                Ok(serde_json::to_string_pretty(&val).unwrap())
            } else {
                Ok(format!(
                    "DAG OK: {} pipeline(s), {} activity(s), 0 errors, {} warning(s)",
                    report.pipelines_scanned, report.activities_scanned, report.warnings
                ))
            }
        }
        Commands::Mcp | Commands::FabriciqMcp { .. } => Err(FabError::new(
            streamline_fab_core::ErrorCode::InvalidOperation,
            "Cannot start MCP server inside interactive REPL.",
        )),
    }
}

fn join_opt(parts: &[String]) -> Option<String> {
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}
