use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use autocert::acme::{Acme, AcmeConfig};
use autocert::dns::DnsProvider;
use autocert::http;
use autocert::issue::{self, App, Settings};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tokio_util::sync::CancellationToken;
use tracing::info;

#[derive(Parser)]
#[command(
    name = "autocert",
    version,
    about = "Issue and renew HTTPS certificates over ACME DNS-01"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    config: Config,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the page and API until stopped (the default).
    Run,
    /// Print a new ACME account key, a P-256 private JWK, for ACME_ACCOUNT_KEY_JWK.
    AccountKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DnsKind {
    Cloudflare,
    /// `<hook> create|delete <name> <value>`, both idempotent.
    Exec,
    Challtestsrv,
}

#[derive(Debug, Clone, Args)]
struct Config {
    /// HTTP address for the page and API.
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,

    /// Secret typed into the page. Requests send it as `Authorization: Bearer`.
    #[arg(long, env = "API_KEY", hide_env_values = true)]
    api_key: Option<String>,

    /// Directory for the account key and one subdirectory of PEM files per domain.
    #[arg(long, env = "STATE_DIR", default_value = "certs")]
    state_dir: PathBuf,

    /// Domains to create on startup, if they are not already on disk.
    /// Repeat the flag, or set DOMAINS to a comma-separated list.
    /// Further names are added from the page.
    #[arg(long = "domain", env = "DOMAINS", value_delimiter = ',')]
    domains: Vec<String>,

    #[arg(
        long,
        env = "ACME_URL",
        default_value = "https://acme.zerossl.com/v2/DV90"
    )]
    acme_url: String,

    #[arg(long, env = "ACME_EMAIL")]
    acme_email: Option<String>,

    #[arg(long, env = "ACME_EAB_KID", hide_env_values = true)]
    acme_eab_kid: Option<String>,

    #[arg(long, env = "ACME_EAB_HMAC_KEY", hide_env_values = true)]
    acme_eab_hmac_key: Option<String>,

    /// P-256 private JWK. Without it, one is generated at `<state-dir>/account.jwk`.
    #[arg(long, env = "ACME_ACCOUNT_KEY_JWK", hide_env_values = true)]
    acme_account_key_jwk: Option<String>,

    /// Extra PEM roots for the ACME server, in addition to the bundled Mozilla roots.
    #[arg(long, env = "ACME_CA_BUNDLE")]
    acme_ca_bundle: Option<PathBuf>,

    #[arg(
        long,
        env = "ACME_DNS_PROPAGATION_TIMEOUT_MS",
        default_value_t = 10_000
    )]
    acme_dns_propagation_timeout_ms: u64,

    #[arg(long, env = "ACME_POLL_INTERVAL_MS", default_value_t = 5_000)]
    acme_poll_interval_ms: u64,

    #[arg(long, env = "DNS_PROVIDER", value_enum, default_value = "cloudflare")]
    dns_provider: DnsKind,

    /// Executable for `--dns-provider exec`.
    #[arg(long, env = "DNS_HOOK")]
    dns_hook: Option<PathBuf>,

    #[arg(long, env = "CLOUDFLARE_ZONE_ID")]
    cloudflare_zone_id: Option<String>,

    #[arg(long, env = "CLOUDFLARE_API_TOKEN", hide_env_values = true)]
    cloudflare_api_token: Option<String>,

    #[arg(
        long,
        env = "CLOUDFLARE_API_URL",
        default_value = "https://api.cloudflare.com/client/v4"
    )]
    cloudflare_api_url: String,

    #[arg(
        long,
        env = "CHALLTESTSRV_URL",
        default_value = "http://127.0.0.1:8055"
    )]
    challtestsrv_url: String,

    #[arg(long, env = "ISSUANCE_RETRY_DELAY_MS", default_value_t = 15_000)]
    issuance_retry_delay_ms: u64,

    /// Renew this many days before the certificate expires.
    #[arg(long, env = "RENEW_BEFORE_DAYS", default_value_t = 30)]
    renew_before_days: u64,

    /// Port browsers use for HTTPS. Nginx listens on 443 in the container.
    #[arg(long, env = "NGINX_PUBLIC_PORT", default_value_t = 443)]
    nginx_public_port: u16,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    autocert::install_crypto_provider();
    match cli.command.unwrap_or(Command::Run) {
        Command::AccountKey => {
            println!("{}", autocert::acme::generate_account_jwk()?);
            Ok(())
        }
        Command::Run => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(run(cli.config))
        }
    }
}

async fn run(config: Config) -> Result<()> {
    if config.nginx_public_port == 0 {
        anyhow::bail!("NGINX_PUBLIC_PORT must be between 1 and 65535");
    }
    let api_key = nonempty(config.api_key.as_deref()).context("API_KEY is required")?;
    let email = nonempty(config.acme_email.as_deref()).context("ACME_EMAIL is required")?;
    let eab_kid = nonempty(config.acme_eab_kid.as_deref()).context("ACME_EAB_KID is required")?;
    let eab_hmac_key =
        nonempty(config.acme_eab_hmac_key.as_deref()).context("ACME_EAB_HMAC_KEY is required")?;
    let http_client = http_client(config.acme_ca_bundle.as_deref())?;
    let dns = dns_provider(&config, http_client.clone())?;
    let account = issue::account_key(&config.state_dir, config.acme_account_key_jwk.as_deref())?;
    let poll = Duration::from_millis(config.acme_poll_interval_ms);
    let acme = std::sync::Arc::new(Acme::new(
        AcmeConfig {
            directory: config.acme_url,
            email,
            eab_kid: Some(eab_kid),
            eab_hmac_key: Some(eab_hmac_key),
            account_key_jwk: Some(account),
            dns_propagation_timeout: Duration::from_millis(config.acme_dns_propagation_timeout_ms),
            authorization_poll: poll,
            order_poll: poll.mul_f32(0.6),
        },
        http_client,
        Some(dns),
    ));
    let app = App::new(
        Settings {
            state_dir: config.state_dir,
            renew_before_ms: config
                .renew_before_days
                .saturating_mul(autocert::clock::DAY_MS),
            retry_base_ms: config.issuance_retry_delay_ms,
            nginx_public_port: config.nginx_public_port,
        },
        api_key,
    );
    app.seed(&config.domains)?;
    let listener = http::bind(config.listen).await?;
    let address = listener.local_addr()?;
    info!(%address, "listening");

    let cancel = CancellationToken::new();
    let http_cancel = cancel.clone();
    let issuer_cancel = cancel.clone();
    let page = app.clone();
    let issuer = app.clone();
    let issuing = std::sync::Arc::clone(&acme);
    let http_task = tokio::spawn(async move { http::serve(listener, page, http_cancel).await });
    let issuer_task = tokio::spawn(async move { issuer.run(&issuing, &issuer_cancel).await });

    wait_for_stop().await.ok();
    info!("shutting down");
    cancel.cancel();
    acme.stop();
    app.wake();
    http_task.await.context("http task")??;
    issuer_task.await.context("issuer task")??;
    Ok(())
}

async fn wait_for_stop() -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    Ok(())
}

fn nonempty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn dns_provider(config: &Config, http: reqwest::Client) -> Result<DnsProvider> {
    match config.dns_provider {
        DnsKind::Cloudflare => {
            let token = nonempty(config.cloudflare_api_token.as_deref())
                .context("CLOUDFLARE_API_TOKEN is required with DNS_PROVIDER=cloudflare")?;
            let zone_id = nonempty(config.cloudflare_zone_id.as_deref())
                .context("CLOUDFLARE_ZONE_ID is required with DNS_PROVIDER=cloudflare")?;
            Ok(DnsProvider::Cloudflare {
                http,
                api: config.cloudflare_api_url.trim_end_matches('/').to_owned(),
                zone_id,
                token,
            })
        }
        DnsKind::Exec => Ok(DnsProvider::Exec {
            hook: config
                .dns_hook
                .clone()
                .filter(|hook| !hook.as_os_str().is_empty())
                .context("DNS_HOOK is required with DNS_PROVIDER=exec")?,
        }),
        DnsKind::Challtestsrv => Ok(DnsProvider::ChallTestSrv {
            http,
            url: config.challtestsrv_url.trim_end_matches('/').to_owned(),
        }),
    }
}

fn http_client(extra: Option<&std::path::Path>) -> Result<reqwest::Client> {
    let mut roots: Vec<reqwest::Certificate> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|certificate| reqwest::Certificate::from_der(certificate).ok())
        .collect();
    if let Some(path) = extra {
        let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        roots.extend(reqwest::Certificate::from_pem_bundle(&pem)?);
    }
    Ok(reqwest::Client::builder()
        .tls_certs_only(roots)
        .user_agent(concat!("autocert/", env!("CARGO_PKG_VERSION")))
        .build()?)
}
