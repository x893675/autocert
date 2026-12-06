//! One directory per domain: a private key created once, and a certificate renewed 30 days before expiry.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::acme::{Acme, Stopped, expiry, pem_der};
use crate::clock::{self, HOUR_MS};
use crate::retry::{self, Class, classify};

/// Files written for one domain.
pub const PRIVATE_KEY: &str = "private-key.pem";
pub const CSR: &str = "csr.pem";
pub const CERTIFICATE: &str = "certificate.pem";
pub const CHAIN: &str = "chain.pem";
const STATE: &str = "state.json";
const NAME: &str = "name.txt";
pub(crate) const FULLCHAIN: &str = "fullchain.pem";

/// How long a finished campaign waits before the next one, matching the service's hourly check.
const CAMPAIGN_PAUSE_MS: u64 = HOUR_MS;

pub struct Settings {
    pub state_dir: PathBuf,
    /// Renew when expiry is at most this far away.
    pub renew_before_ms: u64,
    /// Base delay for [`retry::backoff`].
    pub retry_base_ms: u64,
    /// Port browsers use to reach nginx. Sent as `X-Forwarded-Port`.
    pub nginx_public_port: u16,
}

/// Shared by the issuer loop and the HTTP API. Domains live as directories under `state_dir`.
#[derive(Clone)]
pub struct App {
    inner: Arc<Inner>,
}

struct Inner {
    settings: Settings,
    api_key: String,
    notify: Notify,
    gate: Mutex<()>,
}

/// What the page shows for one domain.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainInfo {
    pub domain: String,
    /// `ready`, `issuing`, `renewing`, or `waiting`.
    pub status: String,
    pub expiry: Option<String>,
    pub last_error: Option<String>,
    pub next_attempt: Option<String>,
}

/// Bookkeeping for the current issuance campaign. The certificate on disk is the expiry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Persist {
    attempts: u32,
    queued_at: u64,
    next_attempt: u64,
    #[serde(default)]
    last_error: Option<String>,
    /// Set by a manual issuance. Stays set until a certificate is written.
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Nothing to do until this Unix millisecond.
    Wake(u64),
    Shutdown,
}

/// Lowercase DNS name, or `*.` plus a lowercase DNS name.
pub fn normalize_domain(raw: &str) -> Result<String> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let (wildcard, rest) = match name.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, name.as_str()),
    };
    if (wildcard && rest.contains('*')) || (!wildcard && name.contains('*')) {
        bail!("invalid domain {raw}");
    }
    if rest.is_empty() || !rest.contains('.') || rest.starts_with('.') || rest.contains("..") {
        bail!("invalid domain {raw}");
    }
    for label in rest.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if !ok {
            bail!("invalid domain {raw}");
        }
    }
    Ok(name)
}

pub fn normalize_domains(domains: &[String]) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for domain in domains {
        if domain.is_empty() {
            continue;
        }
        let name = normalize_domain(domain)?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        bail!("pass --domain or set DOMAINS");
    }
    Ok(names)
}

/// Directory name for `domain`. `*` is not a safe path character on every filesystem.
pub fn directory_name(domain: &str) -> String {
    domain.replace('*', "_wildcard_")
}

/// A certificate with this expiry needs renewal at `now`.
pub fn renewal_due(expiry_ms: Option<u64>, now: u64, renew_before_ms: u64) -> bool {
    match expiry_ms {
        Some(expiry) => expiry.saturating_sub(renew_before_ms) <= now,
        None => true,
    }
}

/// Creates the key and CSR when they are missing. An existing pair is left as it is, so renewals keep the key.
pub fn ensure_material(state_dir: &Path, domain: &str) -> Result<PathBuf> {
    let dir = state_dir.join(directory_name(domain));
    ensure_dir(&dir)?;
    let key_path = dir.join(PRIVATE_KEY);
    let csr_path = dir.join(CSR);
    if key_path.is_file() && csr_path.is_file() {
        if !dir.join(NAME).is_file() {
            write_file(&dir.join(NAME), &format!("{domain}\n"), 0o644)?;
        }
        return Ok(dir);
    }
    if key_path.is_file() {
        let pem = fs::read_to_string(&key_path)
            .with_context(|| format!("reading {}", key_path.display()))?;
        let key = rcgen::KeyPair::from_pem(&pem)
            .with_context(|| format!("reading {}", key_path.display()))?;
        write_file(&csr_path, &csr_pem(&key, domain)?, 0o644)?;
        write_file(&dir.join(NAME), &format!("{domain}\n"), 0o644)?;
        return Ok(dir);
    }
    if csr_path.exists() {
        bail!("private key missing for {domain} in {}", dir.display());
    }
    let key = rcgen::KeyPair::generate().context("generating a private key")?;
    write_file(&key_path, &key.serialize_pem(), 0o600)?;
    write_file(&csr_path, &csr_pem(&key, domain)?, 0o644)?;
    write_file(&dir.join(NAME), &format!("{domain}\n"), 0o644)?;
    info!(domain, path = %key_path.display(), "generated a certificate private key");
    Ok(dir)
}

fn csr_pem(key: &rcgen::KeyPair, domain: &str) -> Result<String> {
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])
        .with_context(|| format!("invalid domain {domain}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, domain);
    params
        .serialize_request(key)
        .context("building the certificate request")?
        .pem()
        .context("encoding the certificate request")
}

impl App {
    pub fn new(settings: Settings, api_key: String) -> Self {
        Self {
            inner: Arc::new(Inner {
                settings,
                api_key,
                notify: Notify::new(),
                gate: Mutex::new(()),
            }),
        }
    }

    pub fn api_key(&self) -> &str {
        &self.inner.api_key
    }

    pub fn wake(&self) {
        self.inner.notify.notify_one();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.inner
            .gate
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Creates any domains given at startup. An empty list leaves the disk as it is.
    pub fn seed(&self, domains: &[String]) -> Result<()> {
        let _guard = self.lock();
        let mut added = false;
        for domain in domains {
            if domain.is_empty() {
                continue;
            }
            ensure_material(&self.inner.settings.state_dir, &normalize_domain(domain)?)?;
            added = true;
        }
        drop(_guard);
        if added {
            self.wake();
        }
        Ok(())
    }

    pub fn add_domain(&self, raw: &str) -> Result<String> {
        let domain = normalize_domain(raw)?;
        let _guard = self.lock();
        ensure_material(&self.inner.settings.state_dir, &domain)?;
        drop(_guard);
        self.wake();
        Ok(domain)
    }

    pub fn remove_domain(&self, raw: &str) -> Result<()> {
        let domain = normalize_domain(raw)?;
        let dir = self.domain_dir(&domain)?;
        let _guard = self.lock();
        if !dir.is_dir() {
            bail!("unknown domain {domain}");
        }
        crate::nginx::unpublish(&self.inner.settings.state_dir, &domain)?;
        fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
        drop(_guard);
        self.wake();
        Ok(())
    }

    /// Queues an issuance even when the current certificate is not due yet.
    pub fn request_issue(&self, raw: &str) -> Result<()> {
        let domain = normalize_domain(raw)?;
        let dir = self.domain_dir(&domain)?;
        let _guard = self.lock();
        if !still_there(&dir) {
            bail!("unknown domain {domain}");
        }
        let mut state = load_state(&dir)?;
        state.force = true;
        state.attempts = 0;
        state.queued_at = 0;
        state.next_attempt = 0;
        store_state(&dir, &state)?;
        drop(_guard);
        self.wake();
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<DomainInfo>> {
        let _guard = self.lock();
        let now = clock::Clock::system().now_ms();
        let mut found = Vec::new();
        let state_dir = &self.inner.settings.state_dir;
        if !state_dir.is_dir() {
            return Ok(found);
        }
        for entry in
            fs::read_dir(state_dir).with_context(|| format!("reading {}", state_dir.display()))?
        {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            let Some(domain) = domain_of(&path) else {
                continue;
            };
            found.push(describe(
                &domain,
                &path,
                now,
                self.inner.settings.renew_before_ms,
            )?);
        }
        found.sort_by(|left, right| left.domain.cmp(&right.domain));
        Ok(found)
    }

    pub fn read_file(&self, raw: &str, which: &str) -> Result<Vec<u8>> {
        let file_name = match which {
            "fullchain" => FULLCHAIN,
            "certificate" => CERTIFICATE,
            "chain" => CHAIN,
            "private-key" => PRIVATE_KEY,
            _ => bail!("unknown file {which}"),
        };
        let domain = normalize_domain(raw)?;
        let path = self.domain_dir(&domain)?.join(file_name);
        let _guard = self.lock();
        if !path.is_file() {
            bail!("还没有这份文件");
        }
        fs::read(&path).with_context(|| format!("reading {}", path.display()))
    }

    pub fn add_route(&self, raw: &str, upstream: &str, directives: &str) -> Result<String> {
        let domain = normalize_domain(raw)?;
        let upstream = crate::nginx::normalize_upstream(upstream)?;
        let directives = crate::nginx::normalize_directives(directives)?;
        let _guard = self.lock();
        ensure_material(&self.inner.settings.state_dir, &domain)?;
        let dir = self.inner.settings.state_dir.join(directory_name(&domain));
        crate::nginx::save_proxy(
            &dir,
            &crate::nginx::Proxy {
                upstream,
                directives,
            },
        )?;
        crate::nginx::publish(
            &self.inner.settings.state_dir,
            &domain,
            self.inner.settings.nginx_public_port,
        )?;
        drop(_guard);
        self.wake();
        Ok(domain)
    }

    pub fn list_routes(&self) -> Result<crate::nginx::RouteList> {
        let _guard = self.lock();
        let now = clock::Clock::system().now_ms();
        let state_dir = &self.inner.settings.state_dir;
        let mut routes = Vec::new();
        if state_dir.is_dir() {
            for entry in fs::read_dir(state_dir)
                .with_context(|| format!("reading {}", state_dir.display()))?
            {
                let path = entry?.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(domain) = domain_of(&path) else {
                    continue;
                };
                let Some(proxy) = crate::nginx::load_proxy(&path)? else {
                    continue;
                };
                let info = describe(&domain, &path, now, self.inner.settings.renew_before_ms)?;
                routes.push(crate::nginx::RouteInfo {
                    domain: info.domain,
                    upstream: proxy.upstream,
                    directives: proxy.directives,
                    status: info.status,
                    expiry: info.expiry,
                    last_error: info.last_error,
                    published: crate::nginx::is_published(state_dir, &domain),
                });
            }
        }
        routes.sort_by(|left, right| left.domain.cmp(&right.domain));
        Ok(crate::nginx::RouteList {
            routes,
            nginx_error: crate::nginx::read_error(state_dir),
        })
    }

    fn domain_dir(&self, domain: &str) -> Result<PathBuf> {
        let root = self
            .inner
            .settings
            .state_dir
            .canonicalize()
            .unwrap_or_else(|_| self.inner.settings.state_dir.clone());
        let dir = root.join(directory_name(domain));
        Ok(dir)
    }

    /// Renews whatever is on disk until `cancel`. A notification starts another pass immediately.
    pub async fn run(&self, acme: &Acme, cancel: &CancellationToken) -> Result<()> {
        {
            let _guard = self.lock();
            crate::nginx::publish_all(
                &self.inner.settings.state_dir,
                self.inner.settings.nginx_public_port,
            )?;
        }
        loop {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            let now = clock::Clock::system().now_ms();
            let domains = {
                let _guard = self.lock();
                domain_names(&self.inner.settings.state_dir)?
            };
            let mut wake = now.saturating_add(HOUR_MS);
            for domain in domains {
                match self.step(acme, &domain, now, cancel).await? {
                    Step::Shutdown => return Ok(()),
                    Step::Wake(at) => wake = wake.min(at),
                }
            }
            let wait = wake
                .saturating_sub(clock::Clock::system().now_ms())
                .max(1_000);
            tokio::select! {
                () = cancel.cancelled() => return Ok(()),
                () = &mut notified => {}
                () = tokio::time::sleep(Duration::from_millis(wait)) => {}
            }
        }
    }

    async fn step(
        &self,
        acme: &Acme,
        domain: &str,
        now: u64,
        cancel: &CancellationToken,
    ) -> Result<Step> {
        let prepared = {
            let _guard = self.lock();
            prepare(&self.inner.settings, domain, now, cancel)?
        };
        let Prepared::Issue { dir, csr, state } = prepared else {
            return Ok(prepared.step());
        };
        info!(domain, "requesting a certificate");
        let names = [domain.to_owned()];
        let outcome = acme.issue(&names, &csr, async |_| Ok(())).await;
        let _guard = self.lock();
        finish(&self.inner.settings, domain, &dir, &state, now, outcome)
    }
}

enum Prepared {
    Wake(u64),
    Shutdown,
    Issue {
        dir: PathBuf,
        csr: String,
        state: Persist,
    },
}

impl Prepared {
    fn step(self) -> Step {
        match self {
            Self::Wake(at) => Step::Wake(at),
            Self::Shutdown => Step::Shutdown,
            Self::Issue { .. } => Step::Wake(0),
        }
    }
}

fn prepare(
    settings: &Settings,
    domain: &str,
    now: u64,
    cancel: &CancellationToken,
) -> Result<Prepared> {
    let dir = settings.state_dir.join(directory_name(domain));
    if !still_there(&dir) {
        return Ok(Prepared::Wake(now.saturating_add(HOUR_MS)));
    }
    let mut state = load_state(&dir)?;
    if !state.force
        && let Some(expiry) = certificate_expiry(&dir)?
    {
        let renew_at = expiry.saturating_sub(settings.renew_before_ms);
        if now < renew_at {
            return Ok(Prepared::Wake(renew_at));
        }
    }
    if state.next_attempt > now {
        return Ok(Prepared::Wake(state.next_attempt));
    }
    if cancel.is_cancelled() {
        return Ok(Prepared::Shutdown);
    }
    if state.attempts == 0 {
        state.queued_at = now;
        store_state(&dir, &state)?;
    }
    let csr = fs::read_to_string(dir.join(CSR))
        .with_context(|| format!("reading the certificate request for {domain}"))?;
    Ok(Prepared::Issue { dir, csr, state })
}

fn finish(
    settings: &Settings,
    domain: &str,
    dir: &Path,
    state: &Persist,
    now: u64,
    outcome: Result<crate::acme::Issued>,
) -> Result<Step> {
    if !still_there(dir) {
        return Ok(Step::Wake(now.saturating_add(HOUR_MS)));
    }
    match outcome {
        Ok(issued) => {
            write_certificate(dir, &issued.certificate, &issued.chain)?;
            store_state(dir, &Persist::default())?;
            crate::nginx::publish(&settings.state_dir, domain, settings.nginx_public_port)?;
            info!(domain, expiry = %issued.expiry, path = %dir.display(), "wrote a certificate");
            let wake = clock::parse_iso(&issued.expiry)
                .map(|expiry| expiry.saturating_sub(settings.renew_before_ms))
                .unwrap_or_else(|| now.saturating_add(HOUR_MS));
            Ok(Step::Wake(wake))
        }
        Err(error) if error.is::<Stopped>() => Ok(Step::Shutdown),
        Err(error) => {
            let class = classify(&error);
            let reason = format!("{error:#}");
            let state = on_failure(
                state,
                class,
                now,
                settings.retry_base_ms,
                &reason,
                retry::jitter(),
            );
            store_state(dir, &state)?;
            warn!(domain, error = %reason, next_ms = state.next_attempt, "certificate request failed");
            Ok(Step::Wake(state.next_attempt))
        }
    }
}

/// The next campaign state after one failed attempt. A campaign that should stop waits an hour, then starts over.
fn on_failure(
    state: &Persist,
    class: Class,
    now: u64,
    base_ms: u64,
    reason: &str,
    jitter: f64,
) -> Persist {
    let attempts = state.attempts + 1;
    let queued_at = if state.attempts == 0 {
        now
    } else {
        state.queued_at
    };
    match retry::next_attempt(class, attempts, base_ms, queued_at, now, jitter) {
        Some(next_attempt) => Persist {
            attempts,
            queued_at,
            next_attempt,
            last_error: Some(reason.to_owned()),
            force: state.force,
        },
        None => Persist {
            attempts: 0,
            queued_at: 0,
            next_attempt: now.saturating_add(CAMPAIGN_PAUSE_MS),
            last_error: Some(reason.to_owned()),
            force: state.force,
        },
    }
}

fn still_there(dir: &Path) -> bool {
    dir.join(NAME).is_file() || dir.join(PRIVATE_KEY).is_file()
}

fn domain_names(state_dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    if !state_dir.is_dir() {
        return Ok(names);
    }
    for entry in
        fs::read_dir(state_dir).with_context(|| format!("reading {}", state_dir.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && let Some(domain) = domain_of(&entry.path())
        {
            names.push(domain);
        }
    }
    names.sort();
    Ok(names)
}

pub(crate) fn domain_of(dir: &Path) -> Option<String> {
    if let Ok(text) = fs::read_to_string(dir.join(NAME))
        && let Ok(domain) = normalize_domain(text.trim())
    {
        return Some(domain);
    }
    if !dir.join(PRIVATE_KEY).is_file() {
        return None;
    }
    let file_name = dir.file_name()?.to_str()?;
    normalize_domain(&file_name.replacen("_wildcard_", "*", 1)).ok()
}

fn describe(domain: &str, dir: &Path, now: u64, renew_before_ms: u64) -> Result<DomainInfo> {
    let expiry = certificate_stamp(dir)?;
    let expiry_ms = expiry.as_deref().and_then(clock::parse_iso);
    let state = load_state(dir)?;
    let due = state.force || renewal_due(expiry_ms, now, renew_before_ms);
    let status = if !due {
        "ready"
    } else if state.next_attempt > now {
        "waiting"
    } else if expiry_ms.is_some() {
        "renewing"
    } else {
        "issuing"
    };
    Ok(DomainInfo {
        domain: domain.to_owned(),
        status: status.to_owned(),
        expiry,
        last_error: state.last_error,
        next_attempt: (state.next_attempt > 0).then(|| clock::iso(state.next_attempt)),
    })
}

fn certificate_stamp(dir: &Path) -> Result<Option<String>> {
    let path = dir.join(CERTIFICATE);
    if !path.is_file() {
        return Ok(None);
    }
    let pem = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let der = pem_der(&pem).context("certificate is not PEM")?;
    Ok(Some(expiry(&der)?))
}

fn certificate_expiry(dir: &Path) -> Result<Option<u64>> {
    let path = dir.join(CERTIFICATE);
    if !path.is_file() {
        return Ok(None);
    }
    let pem = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let der = pem_der(&pem).context("certificate is not PEM")?;
    let stamp = expiry(&der)?;
    clock::parse_iso(&stamp)
        .with_context(|| format!("certificate expiry {stamp} is not a timestamp"))
        .map(Some)
}

fn write_certificate(dir: &Path, certificate: &str, chain: &str) -> Result<()> {
    write_file(&dir.join(CERTIFICATE), &ensure_newline(certificate), 0o644)?;
    write_file(&dir.join(CHAIN), &ensure_newline(chain), 0o644)?;
    let mut fullchain = ensure_newline(certificate);
    if !chain.is_empty() {
        fullchain.push_str(&ensure_newline(chain));
    }
    write_file(&dir.join(FULLCHAIN), &fullchain, 0o644)?;
    Ok(())
}

fn ensure_newline(pem: &str) -> String {
    if pem.is_empty() || pem.ends_with('\n') {
        pem.to_owned()
    } else {
        format!("{pem}\n")
    }
}

fn load_state(dir: &Path) -> Result<Persist> {
    let path = dir.join(STATE);
    if !path.is_file() {
        return Ok(Persist::default());
    }
    let text = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("reading {}", path.display()))
}

fn store_state(dir: &Path, state: &Persist) -> Result<()> {
    let text = serde_json::to_string_pretty(state).context("encoding issuance state")?;
    write_file(&dir.join(STATE), &format!("{text}\n"), 0o644)
}

fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn write_file(path: &Path, contents: &str, mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let name = path
        .file_name()
        .context("certificate path has no file name")?;
    let tmp = path.with_file_name(format!("{}.tmp", name.to_string_lossy()));
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Loads the account key from the environment or `state_dir/account.jwk`, generating one on first use.
pub fn account_key(state_dir: &Path, from_env: Option<&str>) -> Result<String> {
    if let Some(jwk) = from_env.map(str::trim).filter(|jwk| !jwk.is_empty()) {
        return Ok(jwk.to_owned());
    }
    ensure_dir(state_dir)?;
    let path = state_dir.join("account.jwk");
    if path.is_file() {
        let jwk =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        return Ok(jwk.trim().to_owned());
    }
    let jwk = crate::acme::generate_account_jwk()?;
    write_file(&path, &format!("{jwk}\n"), 0o600)?;
    info!(path = %path.display(), "generated an ACME account key");
    Ok(jwk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_hostnames_and_wildcards() {
        assert_eq!(normalize_domain(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(normalize_domain("*.Example.com").unwrap(), "*.example.com");
        assert!(normalize_domain("example").is_err());
        assert!(normalize_domain("*.com").is_err());
        assert!(normalize_domain("ex ample.com").is_err());
        assert!(normalize_domain("-example.com").is_err());
        assert_eq!(directory_name("*.example.com"), "_wildcard_.example.com");
    }

    #[test]
    fn renews_thirty_days_before_expiry() {
        let renew = 30 * clock::DAY_MS;
        let expiry = 100 * clock::DAY_MS;
        assert!(!renewal_due(Some(expiry), expiry - renew - 1, renew));
        assert!(renewal_due(Some(expiry), expiry - renew, renew));
        assert!(renewal_due(None, 0, renew));
    }

    #[test]
    fn permanent_failure_starts_a_new_campaign_an_hour_later() {
        let next = on_failure(
            &Persist::default(),
            Class::Permanent,
            5_000,
            15_000,
            "bad CSR",
            0.0,
        );
        assert_eq!(next.attempts, 0);
        assert_eq!(next.next_attempt, 5_000 + HOUR_MS);
        assert_eq!(next.last_error.as_deref(), Some("bad CSR"));
    }

    #[test]
    fn unknown_failure_retries_then_pauses() {
        let first = on_failure(
            &Persist::default(),
            Class::Unknown,
            1_000,
            15_000,
            "nope",
            0.0,
        );
        assert_eq!(first.attempts, 1);
        assert!(first.next_attempt > 1_000);
        let mut state = first;
        state.attempts = 2;
        let paused = on_failure(&state, Class::Unknown, 2_000, 15_000, "nope", 0.0);
        assert_eq!(paused.attempts, 0);
        assert_eq!(paused.next_attempt, 2_000 + HOUR_MS);
    }

    #[test]
    fn private_key_is_created_once() {
        crate::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let domain = "*.example.com";
        let first = ensure_material(dir.path(), domain).unwrap();
        let key = fs::read_to_string(first.join(PRIVATE_KEY)).unwrap();
        let csr = fs::read_to_string(first.join(CSR)).unwrap();
        assert!(key.contains("PRIVATE KEY"));
        assert!(csr.contains("CERTIFICATE REQUEST"));
        let second = ensure_material(dir.path(), domain).unwrap();
        assert_eq!(fs::read_to_string(second.join(PRIVATE_KEY)).unwrap(), key);
        assert_eq!(fs::read_to_string(second.join(CSR)).unwrap(), csr);
        assert_eq!(first.file_name().unwrap(), "_wildcard_.example.com");

        let mode = fs::metadata(first.join(PRIVATE_KEY)).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(mode.mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn the_page_can_add_reissue_and_remove_a_domain() {
        crate::install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(
            Settings {
                state_dir: dir.path().into(),
                renew_before_ms: 30 * clock::DAY_MS,
                retry_base_ms: 15_000,
                nginx_public_port: 9443,
            },
            "desk-key".into(),
        );
        assert!(app.list().unwrap().is_empty());
        assert_eq!(app.add_domain(" Example.COM ").unwrap(), "example.com");
        let listed = app.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].domain, "example.com");
        assert_eq!(listed[0].status, "issuing");
        app.request_issue("example.com").unwrap();
        let state = fs::read_to_string(dir.path().join("example.com").join("state.json")).unwrap();
        assert!(state.contains("\"force\": true"), "{state}");
        app.remove_domain("example.com").unwrap();
        assert!(app.list().unwrap().is_empty());
        assert!(app.remove_domain("example.com").is_err());
    }
}
