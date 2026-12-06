//! Nginx site files for domains that have a proxy rule.
//!
//! A rule is `proxy.json` in the domain directory. The site file is written only
//! after the certificate exists, into `nginx/desired`. Nginx copies that directory
//! over the live one after `nginx -t` succeeds.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::issue::{self, FULLCHAIN, PRIVATE_KEY};

const PROXY: &str = "proxy.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    pub upstream: String,
    pub directives: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteInfo {
    pub domain: String,
    pub upstream: String,
    pub directives: String,
    pub status: String,
    pub expiry: Option<String>,
    pub last_error: Option<String>,
    pub published: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteList {
    pub routes: Vec<RouteInfo>,
    pub nginx_error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    upstream: String,
    #[serde(default)]
    directives: String,
}

pub fn normalize_upstream(raw: &str) -> Result<String> {
    let value = raw.trim();
    if value.is_empty()
        || value.chars().any(|byte| {
            byte.is_whitespace() || matches!(byte, ';' | '\'' | '"' | '$' | '`' | '\\' | '{' | '}')
        })
    {
        bail!("上游地址无效");
    }
    let url = url::Url::parse(value).context("上游地址无效")?;
    if url.scheme() != "http" && url.scheme() != "https" {
        bail!("上游地址需要以 http:// 或 https:// 开头");
    }
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        bail!("上游地址无效");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("上游地址不能带查询参数");
    }
    Ok(value.to_owned())
}

pub fn normalize_directives(raw: &str) -> Result<String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    if text.chars().any(|byte| matches!(byte, '{' | '}' | '\0')) {
        bail!("转发配置不能包含大括号");
    }
    Ok(text.to_owned())
}

pub fn load_proxy(dir: &Path) -> Result<Option<Proxy>> {
    let path = dir.join(PROXY);
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let stored: Stored =
        serde_json::from_str(&text).with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(Proxy {
        upstream: stored.upstream,
        directives: stored.directives,
    }))
}

pub fn save_proxy(dir: &Path, proxy: &Proxy) -> Result<()> {
    let stored = Stored {
        upstream: proxy.upstream.clone(),
        directives: proxy.directives.clone(),
    };
    let text = serde_json::to_string_pretty(&stored).context("encoding proxy rule")?;
    issue::write_file(&dir.join(PROXY), &format!("{text}\n"), 0o644)
}

/// Writes the site file when the certificate is on disk. Returns whether nginx should reload.
pub fn publish(state_dir: &Path, domain: &str, public_port: u16) -> Result<()> {
    if sync_site(state_dir, domain, public_port)? {
        stamp(state_dir)?;
    }
    Ok(())
}

pub fn publish_all(state_dir: &Path, public_port: u16) -> Result<()> {
    let mut reload = false;
    for domain in proxied_domains(state_dir)? {
        if sync_site(state_dir, &domain, public_port)? {
            reload = true;
        }
    }
    if reload {
        stamp(state_dir)?;
    }
    Ok(())
}

pub fn unpublish(state_dir: &Path, domain: &str) -> Result<()> {
    let path = desired_path(state_dir, domain);
    if path.is_file() {
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        stamp(state_dir)?;
    }
    Ok(())
}

pub fn is_published(state_dir: &Path, domain: &str) -> bool {
    desired_path(state_dir, domain).is_file()
}

pub fn read_error(state_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(state_dir.join("nginx/error")).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub fn render(
    domain: &str,
    upstream: &str,
    directives: &str,
    fullchain: &Path,
    key: &Path,
    public_port: u16,
) -> String {
    let fullchain = fullchain.display();
    let key = key.display();
    let redirects = redirect_lines(domain, upstream, public_port);
    let mut body = format!(
        "\
server {{
    listen 443 ssl;
    http2 on;
    server_name {domain};

    ssl_certificate {fullchain};
    ssl_certificate_key {key};

    location / {{
        set $autocert_upstream {upstream};
        proxy_pass $autocert_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Port {public_port};
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
{redirects}"
    );
    for line in directives.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        body.push_str("        ");
        body.push_str(line);
        body.push('\n');
    }
    body.push_str("    }\n}\n");
    body
}

/// Rewrites absolute redirects onto the address the browser used.
/// Nginx listens on 443 inside the container, so its default rewrite drops a public port such as 9443.
fn redirect_lines(domain: &str, upstream: &str, public_port: u16) -> String {
    let base = if public_port == 443 {
        format!("https://{domain}/")
    } else {
        format!("https://{domain}:{public_port}/")
    };
    let upstream = format!("{}/", upstream.trim_end_matches('/'));
    let mut lines = format!("        proxy_redirect {upstream} {base};\n");
    if public_port != 443 {
        lines.push_str(&format!("        proxy_redirect http://{domain}/ {base};\n"));
        lines.push_str(&format!("        proxy_redirect https://{domain}/ {base};\n"));
    }
    lines
}

fn sync_site(state_dir: &Path, domain: &str, public_port: u16) -> Result<bool> {
    let dir = state_dir.join(issue::directory_name(domain));
    let Some(proxy) = load_proxy(&dir)? else {
        return Ok(false);
    };
    let fullchain = dir.join(FULLCHAIN);
    let key = dir.join(PRIVATE_KEY);
    if !fullchain.is_file() || !key.is_file() {
        let path = desired_path(state_dir, domain);
        if path.is_file() {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            return Ok(true);
        }
        return Ok(false);
    }
    let text = render(
        domain,
        &proxy.upstream,
        &proxy.directives,
        &fullchain,
        &key,
        public_port,
    );
    issue::write_file(&desired_path(state_dir, domain), &text, 0o644)?;
    Ok(true)
}

fn proxied_domains(state_dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    if !state_dir.is_dir() {
        return Ok(names);
    }
    for entry in
        fs::read_dir(state_dir).with_context(|| format!("reading {}", state_dir.display()))?
    {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        if load_proxy(&path)?.is_none() {
            continue;
        }
        if let Some(domain) = issue::domain_of(&path) {
            names.push(domain);
        }
    }
    names.sort();
    Ok(names)
}

fn desired_path(state_dir: &Path, domain: &str) -> PathBuf {
    state_dir
        .join("nginx/desired")
        .join(format!("{}.conf", issue::directory_name(domain)))
}

fn stamp(state_dir: &Path) -> Result<()> {
    let path = state_dir.join("nginx/reload");
    let next = fs::read_to_string(&path)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_add(1);
    issue::write_file(&path, &format!("{next}\n"), 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_and_directives_reject_config_injection() {
        assert_eq!(
            normalize_upstream("  http://servicea:8080 ").unwrap(),
            "http://servicea:8080"
        );
        assert!(normalize_upstream("http://user:secret@servicea").is_err());
        assert!(normalize_upstream("http://servicea:8080;proxy_pass http://evil").is_err());
        assert!(normalize_upstream("file:///etc/passwd").is_err());
        assert_eq!(
            normalize_directives("proxy_read_timeout 300s;\n").unwrap(),
            "proxy_read_timeout 300s;"
        );
        assert!(normalize_directives("location / { alias /; }").is_err());
    }

    #[test]
    fn a_site_is_written_only_after_the_certificate_exists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let domain = "servicea.home.example.com";
        let domain_dir = root.join(issue::directory_name(domain));
        fs::create_dir_all(&domain_dir).unwrap();
        fs::write(domain_dir.join("name.txt"), format!("{domain}\n")).unwrap();
        save_proxy(
            &domain_dir,
            &Proxy {
                upstream: "http://servicea:8080".into(),
                directives: "proxy_read_timeout 300s;".into(),
            },
        )
        .unwrap();

        publish(root, domain, 9443).unwrap();
        assert!(!is_published(root, domain));
        assert!(!root.join("nginx/reload").is_file());

        fs::write(domain_dir.join(FULLCHAIN), "cert\n").unwrap();
        fs::write(domain_dir.join(PRIVATE_KEY), "key\n").unwrap();
        publish(root, domain, 9443).unwrap();

        let conf = fs::read_to_string(desired_path(root, domain)).unwrap();
        let rendered = render(
            domain,
            "http://servicea:8080",
            "proxy_read_timeout 300s;",
            &domain_dir.join(FULLCHAIN),
            &domain_dir.join(PRIVATE_KEY),
            9443,
        );
        assert_eq!(conf, rendered);
        assert!(conf.contains("server_name servicea.home.example.com;"));
        assert!(conf.contains("set $autocert_upstream http://servicea:8080;"));
        assert!(conf.contains("proxy_pass $autocert_upstream;"));
        assert!(conf.contains("proxy_set_header Host $http_host;"));
        assert!(conf.contains(
            "proxy_redirect http://servicea:8080/ https://servicea.home.example.com:9443/;"
        ));
        assert!(conf.contains(
            "proxy_redirect https://servicea.home.example.com/ https://servicea.home.example.com:9443/;"
        ));
        assert!(conf.contains("X-Forwarded-Port 9443;"));
        assert!(conf.contains("proxy_read_timeout 300s;"));
        assert_eq!(
            fs::read_to_string(root.join("nginx/reload"))
                .unwrap()
                .trim(),
            "1"
        );

        unpublish(root, domain).unwrap();
        assert!(!is_published(root, domain));
        assert_eq!(
            fs::read_to_string(root.join("nginx/reload"))
                .unwrap()
                .trim(),
            "2"
        );
    }
}
