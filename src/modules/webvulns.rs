#![allow(clippy::collapsible_if)]

use crate::config::Config;
use crate::finding::{Finding, Severity};
use crate::modules::Module;
use crate::target::Target;
use anyhow::Result;
use async_trait::async_trait;
use log::debug;
use reqwest::{Client, Method};
use std::sync::Arc;

pub struct WebVulns;

#[async_trait]
impl Module for WebVulns {
    fn name(&self) -> &'static str {
        "webvulns"
    }

    fn description(&self) -> &'static str {
        "Built-in web vulnerability checks (CORS, open redirect, HTTP methods, sensitive files, verbose errors, framework paths)"
    }

    async fn run(&self, target: &Target, config: &Config) -> Result<Vec<Finding>> {
        let cfg = &config.modules.webvulns;
        if !cfg.enabled {
            return Ok(Vec::new());
        }

        let mut findings = Vec::new();
        let host = target.to_string();
        let client = build_client(config)?;

        let mut bases = Vec::new();
        if cfg.check_http {
            bases.push(format!("http://{}/", host));
        }
        if cfg.check_https {
            bases.push(format!("https://{}/", host));
        }
        if bases.is_empty() {
            bases.push(format!("http://{}/", host));
        }

        if cfg.check_cors {
            for base in &bases {
                findings.append(&mut check_cors(&client, base).await);
            }
        }

        if cfg.check_open_redirect {
            for base in &bases {
                findings.append(&mut check_open_redirect(&client, base).await);
            }
        }

        if cfg.check_trace {
            for base in &bases {
                findings.append(&mut check_trace(&client, base).await);
            }
        }

        if cfg.check_options {
            for base in &bases {
                findings.append(&mut check_options(&client, base).await);
            }
        }

        if cfg.check_sensitive_files {
            let paths = sensitive_path_wordlist();
            // Own semaphore: the scanner already holds a permit of the global one
            // for this module, so sharing it deadlocks when -r <= module count.
            let semaphore = Arc::new(tokio::sync::Semaphore::new(
                config.scanner.concurrency.max(1),
            ));
            let mut handles = Vec::new();

            for base in &bases {
                let baseline = Arc::new(soft_404_baseline(&client, base).await);
                for path in &paths {
                    let permit = semaphore.clone().acquire_owned().await?;
                    let client = client.clone();
                    let path = path.to_string();
                    let base = base.clone();
                    let baseline = Arc::clone(&baseline);
                    let url = format!("{}{}", base, path.trim_start_matches('/'));
                    let handle = tokio::spawn(async move {
                        let _permit = permit;
                        check_sensitive_path(&client, &url, &path, baseline.as_deref()).await
                    });
                    handles.push(handle);
                }
            }

            for handle in handles {
                if let Ok(Some(finding)) = handle.await {
                    findings.push(finding);
                }
            }

            // The verbose error probe is part of the sensitive-files check group
            // because it relies on probing paths that are not part of normal content.
            for base in &bases {
                findings.append(&mut check_verbose_error(&client, base).await);
            }
        }

        Ok(findings)
    }
}

fn build_client(config: &Config) -> Result<Client> {
    config
        .http_client_builder()?
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(Into::into)
}

/// Probe for CORS origin reflection and wildcard misconfiguration.
///
/// A reflected Origin header (especially with
/// `Access-Control-Allow-Credentials: true`) allows an attacker to make
/// authenticated cross-origin requests.
async fn check_cors(client: &Client, base_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let test_origin = "https://wasp-cors-test.example";

    // Test the root and a common API path; many APIs enable CORS only under
    // /api or /graphql.
    let targets = [base_url.trim_end_matches('/'), "/api", "/graphql"];

    for target in &targets {
        let url = if target.starts_with('/') {
            format!("{}{}", base_url.trim_end_matches('/'), target)
        } else {
            target.to_string()
        };

        let resp = match client.get(&url).header("Origin", test_origin).send().await {
            Ok(r) => r,
            Err(e) => {
                debug!("CORS check request to {} failed: {}", url, e);
                continue;
            }
        };

        let allow_origin = resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let allow_credentials = resp
            .headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        if let Some(origin) = allow_origin {
            let reflected = origin.eq_ignore_ascii_case(test_origin);
            let wildcard = origin == "*";

            if reflected {
                let creds = allow_credentials
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let (severity, description, remediation) = if creds {
                    (
                        Severity::High,
                        "The server reflects the Origin header and allows credentials, enabling cross-origin authenticated requests",
                        "Implement an explicit whitelist of allowed origins and disable Access-Control-Allow-Credentials unless strictly required.",
                    )
                } else {
                    (
                        Severity::Medium,
                        "The server reflects the Origin header, allowing arbitrary origins to read responses",
                        "Validate the Origin header against an allow-list instead of echoing it back.",
                    )
                };
                findings.push(
                    Finding::new("webvulns", "CORS misconfiguration: Origin reflection", severity, description)
                        .with_evidence(format!(
                            "URL: {} | Origin sent: {} | Access-Control-Allow-Origin: {} | Access-Control-Allow-Credentials: {}",
                            url,
                            test_origin,
                            origin,
                            allow_credentials.as_deref().unwrap_or("not set")
                        ))
                        .with_remediation(remediation),
                );
            } else if wildcard {
                let creds = allow_credentials
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let severity = if creds { Severity::High } else { Severity::Low };
                findings.push(
                    Finding::new("webvulns", "CORS misconfiguration: wildcard origin", severity, "Access-Control-Allow-Origin is set to *")
                        .with_evidence(format!(
                            "URL: {} | Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: {}",
                            url,
                            allow_credentials.as_deref().unwrap_or("not set")
                        ))
                        .with_remediation("Replace the wildcard with an explicit allow-list of origins. Never combine * with Access-Control-Allow-Credentials: true."),
                );
            }
        }
    }

    findings
}

/// Probe for open redirect via common query parameters.
///
/// The test payloads include a full URL and a protocol-relative URL. A 3xx
/// response whose Location header points to the external host is reported.
async fn check_open_redirect(client: &Client, base_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let params = ["redirect", "url", "next", "return", "returnUrl"];
    let payloads = ["http://evil.com", "//evil.com"];
    let root = base_url.trim_end_matches('/');

    for param in &params {
        for payload in &payloads {
            let url = format!("{}?{}={}", root, param, payload);
            let resp = match client.get(&url).send().await {
                Ok(r) => r,
                Err(e) => {
                    debug!("open redirect request to {} failed: {}", url, e);
                    continue;
                }
            };

            let status = resp.status();
            if status.is_redirection() {
                if let Some(location) = resp.headers().get("location").and_then(|v| v.to_str().ok())
                {
                    if redirects_to_evil(&url, location) {
                        findings.push(
                            Finding::new(
                                "webvulns",
                                "Open redirect via query parameter",
                                Severity::Medium,
                                &format!(
                                    "The parameter '{}' accepts an external URL and the server redirects to it",
                                    param
                                ),
                            )
                            .with_evidence(format!(
                                "URL: {} | Payload: {} | Status: {} | Location: {}",
                                url, payload, status, location
                            ))
                            .with_remediation("Validate redirect destinations against an allow-list of trusted URLs or use indirect mapping (tokens)."),
                        );
                        return findings;
                    }
                }
            }
        }
    }

    findings
}

/// True when `location`, resolved against the request URL, points at evil.com.
/// A same-origin redirect that merely keeps the payload in its query string
/// (e.g. an HTTP-to-HTTPS upgrade) does not count.
fn redirects_to_evil(request_url: &str, location: &str) -> bool {
    url::Url::parse(request_url)
        .and_then(|base| base.join(location))
        .map(|u| u.host_str() == Some("evil.com"))
        .unwrap_or(false)
}

/// Probe for HTTP TRACE support.
///
/// TRACE is generally unnecessary and enables cross-site tracing (XST) when
/// combined with other weaknesses.
async fn check_trace(client: &Client, base_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let url = base_url.trim_end_matches('/').to_string();

    let marker = format!("wasp-trace-{}", std::process::id());
    let resp = match client
        .request(Method::TRACE, &url)
        .header("X-Wasp-Trace", &marker)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            debug!("TRACE request to {} failed: {}", url, e);
            return findings;
        }
    };

    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = resp.text().await.unwrap_or_default();
    if status.is_success() && trace_echoed(&content_type, &body, &marker) {
        findings.push(
            Finding::new(
                "webvulns",
                "HTTP TRACE method enabled",
                Severity::Medium,
                "The server accepts TRACE requests, which can facilitate cross-site tracing (XST) attacks",
            )
            .with_evidence(format!(
                "TRACE {} returned HTTP {}\nBody snippet: {}",
                url,
                status,
                body.chars().take(256).collect::<String>()
            ))
            .with_remediation("Disable the TRACE method in the web server configuration."),
        );
    }

    findings
}

/// A TRACE response only proves XST when it reflects the request back.
fn trace_echoed(content_type: &str, body: &str, marker: &str) -> bool {
    content_type
        .to_ascii_lowercase()
        .starts_with("message/http")
        || body.contains(marker)
        || body.starts_with("TRACE ")
}

/// Probe for HTTP OPTIONS support and dangerous allowed methods.
async fn check_options(client: &Client, base_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let url = base_url.trim_end_matches('/').to_string();

    let resp = match client.request(Method::OPTIONS, &url).send().await {
        Ok(r) => r,
        Err(e) => {
            debug!("OPTIONS request to {} failed: {}", url, e);
            return findings;
        }
    };

    let status = resp.status();
    if !status.is_success() {
        return findings;
    }

    let allow = resp
        .headers()
        .get("allow")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if allow.to_ascii_uppercase().contains("TRACE") {
        findings.push(
            Finding::new(
                "webvulns",
                "OPTIONS response allows TRACE method",
                Severity::Medium,
                "The server reports TRACE as an allowed HTTP method",
            )
            .with_evidence(format!(
                "OPTIONS {} returned HTTP {}\nAllow: {}",
                url, status, allow
            ))
            .with_remediation(
                "Disable TRACE and restrict the Allow header to methods that are actually required.",
            ),
        );
    } else {
        findings.push(
            Finding::new(
                "webvulns",
                "OPTIONS method supported",
                Severity::Info,
                "The server responds to OPTIONS requests",
            )
            .with_evidence(format!(
                "OPTIONS {} returned HTTP {}\nAllow: {}",
                url, status, allow
            ))
            .with_remediation(
                "Ensure OPTIONS responses do not expose unnecessary methods or sensitive information.",
            ),
        );
    }

    findings
}

/// Probe a single sensitive path and report it when the server returns a
/// successful response that is neither a soft 404 nor implausible content.
async fn check_sensitive_path(
    client: &Client,
    url: &str,
    path: &str,
    baseline: Option<&str>,
) -> Option<Finding> {
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            debug!("sensitive path request to {} failed: {}", url, e);
            return None;
        }
    };

    let status = resp.status();
    if !status.is_success() {
        return None;
    }

    let body = resp.text().await.unwrap_or_default();
    if is_soft_404(&body, baseline) || !content_plausible(path, &body) {
        return None;
    }
    let severity = sensitive_path_severity(path);
    let snippet: String = body.chars().take(256).collect();

    Some(
        Finding::new(
            "webvulns",
            &format!("Sensitive path exposed: {}", path),
            severity,
            &format!("{} returned HTTP {}", url, status),
        )
        .with_evidence(format!(
            "URL: {}\nStatus: {}\nFirst 256 chars:\n{}",
            url, status, snippet
        ))
        .with_remediation(
            "Remove or restrict access to sensitive files, directories, and framework artifacts.",
        ),
    )
}

/// Fetch a random path that cannot exist. If the server answers it with 2xx it
/// has a catch-all route, and the body is returned as the soft-404 baseline.
pub(crate) async fn soft_404_baseline(client: &Client, base_url: &str) -> Option<String> {
    let url = format!(
        "{}/wasp-nonexistent-{}-{}",
        base_url.trim_end_matches('/'),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.text().await.ok()
}

/// True when `body` looks like the catch-all page captured by
/// [`soft_404_baseline`]. Small length differences cover per-request nonces.
pub(crate) fn is_soft_404(body: &str, baseline: Option<&str>) -> bool {
    match baseline {
        Some(b) => body == b || body.len().abs_diff(b.len()) <= (b.len() / 50).max(16),
        None => false,
    }
}

/// For well-known files, require content that matches the file format.
pub(crate) fn content_plausible(path: &str, body: &str) -> bool {
    let p = path.trim_start_matches('/').to_ascii_lowercase();
    let trimmed = body.trim_start();
    if p == ".git/head" {
        trimmed.starts_with("ref:")
            || trimmed
                .get(..40)
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
    } else if p == ".git/config" {
        body.contains("[core]")
    } else if p.starts_with(".env") {
        body.lines().any(|l| {
            l.trim().split_once('=').is_some_and(|(k, _)| {
                let k = k.trim_start_matches("export ").trim();
                !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        })
    } else if p.ends_with("id_rsa") {
        body.contains("PRIVATE KEY")
    } else {
        true
    }
}

/// Combined wordlist of sensitive files, backups, configuration artifacts, and
/// known framework-specific paths.
fn sensitive_path_wordlist() -> Vec<&'static str> {
    vec![
        // Environment and configuration files
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        ".env.bak",
        "config.json",
        "config.yaml",
        "config.yml",
        "settings.json",
        "settings.py",
        "appsettings.json",
        "secrets.json",
        "credentials.json",
        "web.config",
        ".htaccess",
        ".htpasswd",
        // Source control
        ".git/HEAD",
        ".git/config",
        ".git/index",
        ".svn/entries",
        // Backups and dumps
        "backup.zip",
        "backup.tar.gz",
        "backup.sql",
        "dump.sql",
        "site.zip",
        "id_rsa",
        ".ssh/id_rsa",
        // Administrative and framework paths
        "admin/",
        "administrator/",
        "login/",
        "wp-login.php",
        "wp-admin/",
        "wp-json/",
        "phpmyadmin/",
        "pma/",
        "server-status",
        "server-info",
        "phpinfo.php",
        "info.php",
        // API and documentation
        "api/",
        "v1/",
        "v2/",
        "swagger.json",
        "openapi.json",
        "swagger-ui.html",
        "api-docs/",
        "graphql",
        "graphiql",
        ".well-known/openid-configuration",
        // Spring Boot actuators
        "actuator/health",
        "actuator/env",
        "actuator/configprops",
        "actuator/mappings",
        // Misc exposure
        "robots.txt",
        "sitemap.xml",
        ".DS_Store",
        // .NET specific
        "Trace.axd",
        "elmah.axd",
    ]
}

fn sensitive_path_severity(path: &str) -> Severity {
    let p = path.to_ascii_lowercase();
    if p.starts_with(".well-known/") {
        // Published metadata (e.g. openid-configuration), not a leak.
        Severity::Low
    } else if p.contains(".env")
        || p.contains(".git")
        || p.contains("backup")
        || p.contains(".sql")
        || p.contains(".zip")
        || p.contains(".tar")
        || p.contains(".htpasswd")
        || p.contains("credentials")
        || p.contains("secrets")
        || p.contains("id_rsa")
        || p.contains("config")
        || p.contains("settings")
        || p.contains("appsettings")
    {
        Severity::High
    } else if p.contains("admin")
        || p.contains("login")
        || p.contains("phpmyadmin")
        || p.contains("pma")
        || p.contains("server-status")
        || p.contains("server-info")
        || p.contains("actuator")
        || p.contains("trace.axd")
        || p.contains("elmah.axd")
    {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// Probe for verbose error pages by requesting paths that are likely to
/// trigger errors and inspecting the response body for stack traces or
/// implementation details.
async fn check_verbose_error(client: &Client, base_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let probes = ["/?page=error", "/%00", "/test%2e%2e%2fetc%2fpasswd"];

    for probe in &probes {
        let url = format!("{}{}", base_url.trim_end_matches('/'), probe);
        let resp = match client.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                debug!("verbose error probe to {} failed: {}", url, e);
                continue;
            }
        };

        let body = match resp.text().await {
            Ok(b) => b,
            Err(_) => continue,
        };

        if is_verbose_error_page(&body) {
            findings.push(
                Finding::new(
                    "webvulns",
                    "Verbose error page",
                    Severity::Medium,
                    "The application returns detailed error information that may reveal implementation details",
                )
                .with_evidence(format!(
                    "URL: {}\nSnippet:\n{}",
                    url,
                    body.chars().take(512).collect::<String>()
                ))
                .with_remediation(
                    "Configure custom error pages, disable debug mode, and avoid exposing stack traces or file paths in production.",
                ),
            );
            break;
        }
    }

    findings
}

fn is_verbose_error_page(body: &str) -> bool {
    let lower = body.to_lowercase();
    let patterns = [
        "stack trace",
        "traceback",
        "sql syntax",
        "exception in",
        "runtime error",
        "on line <b>",
        "/var/www",
        "c:\\",
        "undefined index",
        "fatal error",
        "warning</b>:",
        "php warning:",
        "error details",
        "trace information",
    ];
    patterns.iter().any(|p| lower.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_path_severity_classifications() {
        assert_eq!(sensitive_path_severity(".env"), Severity::High);
        assert_eq!(sensitive_path_severity(".git/HEAD"), Severity::High);
        assert_eq!(sensitive_path_severity("backup.zip"), Severity::High);
        assert_eq!(sensitive_path_severity("config.json"), Severity::High);
        assert_eq!(sensitive_path_severity("admin/"), Severity::Medium);
        assert_eq!(sensitive_path_severity("wp-login.php"), Severity::Medium);
        assert_eq!(sensitive_path_severity("actuator/health"), Severity::Medium);
        assert_eq!(sensitive_path_severity("api/"), Severity::Low);
        assert_eq!(sensitive_path_severity("robots.txt"), Severity::Low);
    }

    #[test]
    fn detects_verbose_error_page_patterns() {
        assert!(is_verbose_error_page(
            "Runtime Error: stack trace at /var/www/app.rb:42"
        ));
        assert!(is_verbose_error_page("Traceback (most recent call last):"));
        assert!(is_verbose_error_page(
            "SQL syntax error near 'SELECT' on line 12"
        ));
        assert!(is_verbose_error_page("Exception in ApplicationController"));
        assert!(!is_verbose_error_page("Page not found"));
    }

    #[test]
    fn verbose_error_patterns_windows_paths_and_no_generic_text() {
        assert!(is_verbose_error_page(
            "Server Error in '/' Application. C:\\inetpub\\wwwroot\\app.aspx"
        ));
        assert!(is_verbose_error_page(
            "<b>Warning</b>:  include(x.php) in <b>/srv/a.php</b> on line <b>3</b>"
        ));
        assert!(!is_verbose_error_page("Warning: this site uses cookies"));
        assert!(!is_verbose_error_page("Place your order on line 2 below"));
    }

    #[test]
    fn open_redirect_requires_external_host() {
        // Same-origin HTTPS upgrade that keeps the payload in the query.
        assert!(!redirects_to_evil(
            "http://host/?redirect=http://evil.com",
            "https://host/?redirect=http://evil.com"
        ));
        assert!(!redirects_to_evil(
            "http://host/?next=http://evil.com",
            "/login?next=http://evil.com"
        ));
        assert!(redirects_to_evil(
            "http://host/?url=http://evil.com",
            "http://evil.com"
        ));
        assert!(redirects_to_evil(
            "https://host/?url=//evil.com",
            "//evil.com/x"
        ));
        assert!(!redirects_to_evil("http://host/", "http://evil.com.host/"));
    }

    #[test]
    fn trace_requires_reflection() {
        assert!(!trace_echoed("text/html", "<html>app</html>", "m-1"));
        assert!(trace_echoed("message/http", "", "m-1"));
        assert!(trace_echoed(
            "text/plain",
            "TRACE / HTTP/1.1\r\nX-Wasp-Trace: m-1",
            "m-1"
        ));
    }

    #[test]
    fn soft_404_and_content_checks() {
        let page = "<html><body>SPA index</body></html>";
        assert!(is_soft_404(page, Some(page)));
        assert!(!is_soft_404(page, None));
        assert!(!is_soft_404(&"x".repeat(5000), Some(page)));
        assert!(!content_plausible(".git/HEAD", page));
        assert!(content_plausible(".git/HEAD", "ref: refs/heads/main\n"));
        assert!(!content_plausible(".env", page));
        assert!(content_plausible(".env", "# c\nAPP_KEY=abc\n"));
        assert!(content_plausible("robots.txt", page));
    }

    #[test]
    fn well_known_paths_are_low() {
        assert_eq!(
            sensitive_path_severity(".well-known/openid-configuration"),
            Severity::Low
        );
    }

    /// The scanner holds the only global permit while the module runs (-r 1);
    /// the module must still finish instead of waiting on that same semaphore.
    #[tokio::test]
    async fn sensitive_probe_does_not_deadlock_on_global_semaphore() {
        let mut config = Config::load(None).unwrap();
        config.scanner.concurrency = 1;
        config.scanner.timeout_ms = 500;
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        config.scanner.concurrency_semaphore = Some(sem.clone());
        let _held = sem.acquire_owned().await.unwrap();
        config.modules.webvulns.enabled = true;
        config.modules.webvulns.check_sensitive_files = true;
        config.modules.webvulns.check_http = true;
        config.modules.webvulns.check_https = false;
        // Port 1 on loopback refuses immediately; only the permit logic matters.
        let target = Target::parse("127.0.0.1:1").unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            WebVulns.run(&target, &config),
        )
        .await;
        assert!(res.is_ok(), "webvulns deadlocked on the global semaphore");
    }

    #[test]
    fn sensitive_wordlist_contains_expected_paths() {
        let paths = sensitive_path_wordlist();
        assert!(paths.contains(&".env"));
        assert!(paths.contains(&".git/HEAD"));
        assert!(paths.contains(&"backup.zip"));
        assert!(paths.contains(&"wp-login.php"));
        assert!(paths.contains(&"actuator/health"));
        assert!(paths.contains(&"swagger.json"));
        // No duplicates
        let unique: std::collections::HashSet<_> = paths.iter().collect();
        assert_eq!(paths.len(), unique.len());
    }
}
