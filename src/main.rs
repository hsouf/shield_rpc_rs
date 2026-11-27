use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use alloy_primitives::Address;
use anyhow::{Context, bail};
use clap::Parser;
use shield_rpc::alert_list::{self, DEFAULT_ALERT_LIST};
use shield_rpc::screen::{ADDRESS_NIBBLES, LookalikePolicy, Screener};
use shield_rpc::server::{self, AppState};
use shield_rpc::store::AddressBook;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use url::Url;

/// A JSON-RPC proxy that blocks transactions to scam addresses and address-poisoning lookalikes.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Address to listen on.
    #[arg(long, env = "SHIELD_LISTEN", default_value = "127.0.0.1:3030")]
    listen: SocketAddr,

    /// Upstream RPC used when a request has no `?rpc=` parameter.
    #[arg(
        long,
        env = "SHIELD_UPSTREAM",
        default_value = "https://rpc.flashbots.net/fast"
    )]
    upstream: Url,

    /// Reject requests that try to choose their own upstream with `?rpc=`.
    #[arg(long, env = "SHIELD_DISABLE_RPC_OVERRIDE")]
    disable_rpc_override: bool,

    /// SQLite database holding the trusted address book.
    #[arg(long, env = "SHIELD_DB", default_value = "shield.db")]
    db: PathBuf,

    /// Scam alert list: an http(s) URL or a local TSV file with an `Entity` column.
    #[arg(long, env = "SHIELD_ALERT_LIST", default_value = DEFAULT_ALERT_LIST)]
    alert_list: alert_list::Source,

    /// Leading hex characters a new address must share with a trusted one to be a lookalike.
    #[arg(long, env = "SHIELD_MIN_PREFIX", default_value_t = LookalikePolicy::default().min_prefix,
          value_parser = nibble_count)]
    min_prefix: usize,

    /// Trailing hex characters a new address must share with a trusted one to be a lookalike.
    #[arg(long, env = "SHIELD_MIN_SUFFIX", default_value_t = LookalikePolicy::default().min_suffix,
          value_parser = nibble_count)]
    min_suffix: usize,

    /// Timeout for upstream requests, in seconds.
    #[arg(long, env = "SHIELD_UPSTREAM_TIMEOUT", default_value_t = 30)]
    upstream_timeout: u64,
}

fn nibble_count(s: &str) -> Result<usize, String> {
    let n: usize = s.parse().map_err(|e| format!("{e}"))?;
    if (1..ADDRESS_NIBBLES / 2).contains(&n) {
        Ok(n)
    } else {
        Err(format!("must be between 1 and {}", ADDRESS_NIBBLES / 2 - 1))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("shield_rpc=info,tower_http=info")),
        )
        .init();

    let cli = Cli::parse();

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(cli.upstream_timeout))
        .user_agent(concat!("shield-rpc/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to build HTTP client")?;

    let book = AddressBook::open(&cli.db)
        .with_context(|| format!("failed to open database {}", cli.db.display()))?;
    let flagged = load_alert_list(&cli.alert_list, &http, &book).await?;

    let policy = LookalikePolicy {
        min_prefix: cli.min_prefix,
        min_suffix: cli.min_suffix,
    };
    tracing::info!(
        flagged = flagged.len(),
        trusted = book.trusted_count(),
        ?policy,
        upstream = cli.upstream.host_str().unwrap_or_default(),
        "shield ready"
    );

    let config = server::Config {
        default_upstream: cli.upstream,
        allow_upstream_override: !cli.disable_rpc_override,
    };
    let state = AppState::new(config, http, Screener::new(flagged, policy), book);

    let listener = TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("failed to bind {}", cli.listen))?;
    tracing::info!("listening on http://{}", listener.local_addr()?);

    axum::serve(listener, server::router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")
}

/// Fetches the alert list, falling back to the copy cached from the last successful fetch.
async fn load_alert_list(
    source: &alert_list::Source,
    http: &reqwest::Client,
    book: &AddressBook,
) -> anyhow::Result<HashSet<Address>> {
    match alert_list::load(source, http).await {
        Ok(list) if !list.is_empty() => {
            book.replace_flagged(&list)
                .context("failed to cache alert list")?;
            Ok(list)
        }
        Ok(_) => bail!("alert list {source} contains no addresses"),
        Err(e) => {
            let e =
                anyhow::Error::new(e).context(format!("failed to load alert list from {source}"));
            let cached = book
                .cached_flagged()
                .context("failed to read cached alert list")?;
            if cached.is_empty() {
                return Err(e);
            }
            tracing::warn!(
                error = format!("{e:#}"),
                cached = cached.len(),
                "using cached alert list"
            );
            Ok(cached)
        }
    }
}

async fn shutdown_signal() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %e, "failed to listen for shutdown signal");
        std::future::pending::<()>().await;
    }
    tracing::info!("shutting down");
}
