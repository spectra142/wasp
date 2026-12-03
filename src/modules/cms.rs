#![allow(clippy::collapsible_if)]

use crate::config::Config;
use crate::finding::{Finding, Severity};
use crate::modules::cms_common::{self, CmsKind};
use crate::modules::Module;
use crate::target::Target;
use anyhow::{Context, Result};
use async_trait::async_trait;
use log::{debug, warn};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::timeout;

/// CMS scanner that fingerprints WordPress, Drupal, and Joomla via HTTP
/// indicators and, when WordPress is found, invokes WPScan for deeper analysis.
pub struct Cms;

#[async_trait]
impl Module for Cms {
    fn name(&self) -> &'static str {
        "cms"
    }

    fn description(&self) -> &'static str {
        "CMS fingerprinting (WordPress/Drupal/Joomla) with WPScan integration"
    }

    async fn run(&self, target: &Target, config: &Config) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let client = cms_common::build_client(config)?;
        let host = target.to_string();

        let mut schemes = Vec::new();
        if config.modules.cms.check_https {
            schemes.push("https");
        }
        if config.modules.cms.check_http {
            schemes.push("http");
        }
        if schemes.is_empty() {
            debug!("[cms] both HTTP and HTTPS checks are disabled; skipping");
            return Ok(findings);
        }

        let mut wordpress_url: Option<String> = None;

        for scheme in schemes {
            let base = format!("{}://{}/", scheme, host);
            debug!("[cms] fingerprinting {}", base);

            let hits = cms_common::fingerprint(&client, &base).await;
            if hits.is_empty() {
                continue;
            }

            for hit in &hits {
                if hit.kind == CmsKind::WordPress && wordpress_url.is_none() {
                    wordpress_url = Some(hit.url.clone());
                }
                findings.push(hit.to_finding("cms"));
            }
        }

        if let Some(url) = wordpress_url {
            match run_wpscan(&url, &config.tools.wpscan_path, config).await {
                Ok(mut wpscan_findings) => findings.append(&mut wpscan_findings),
                Err(e) if config.tools.skip_missing_tools => {
                    debug!("[cms] WPScan skipped: {}", e);
                    findings.push(
                        Finding::new(
                            "cms",
                            "WPScan unavailable",
                            Severity::Info,
                            "WordPress was detected but WPScan could not be executed",
                        )
                        .with_evidence(format!("Error: {}", e))
                        .with_remediation(
                            "Install WPScan or verify the configured wpscan_path in the config file.",
                        ),
                    );
                }
                Err(e) => return Err(e),
            }
        }

        Ok(findings)
    }
}

/// Build WPScan arguments, carrying over the scanner's TLS, proxy, user agent
/// and header settings so WPScan sees the target the same way WASP does.
fn wpscan_args(url: &str, config: &Config) -> Vec<String> {
    let scanner = &config.scanner;
    let mut args: Vec<String> = vec!["--url".into(), url.into(), "--format".into(), "json".into()];
    if !scanner.verify_tls_certificates {
        args.push("--disable-tls-checks".into());
    }
    let proxy = if url.starts_with("https://") {
        scanner.https_proxy.as_deref()
    } else {
        scanner.http_proxy.as_deref()
    };
    if let Some(p) = proxy.filter(|p| !p.is_empty()) {
        args.extend(["--proxy".into(), p.into()]);
    }
    if !scanner.user_agent.is_empty() {
        args.extend(["--user-agent".into(), scanner.user_agent.clone()]);
    }
    let mut headers: Vec<(&String, &String)> = scanner.custom_headers.iter().collect();
    headers.sort();
    let mut extra = Vec::new();
    for (name, value) in headers {
        // WPScan splits --headers on ';', which would mangle cookie lists.
        if name.eq_ignore_ascii_case("cookie") {
            args.extend(["--cookie-string".into(), value.clone()]);
        } else {
            extra.push(format!("{}: {}", name, value));
        }
    }
    if !extra.is_empty() {
        args.extend(["--headers".into(), extra.join("; ")]);
    }
    args
}

async fn run_wpscan(url: &str, path: &Path, config: &Config) -> Result<Vec<Finding>> {
    let args = wpscan_args(url, config);
    debug!(
        "[cms] running WPScan: {} {}",
        path.display(),
        args.join(" ")
    );

    let output = match timeout(
        Duration::from_secs(config.tools.wpscan_timeout_secs),
        Command::new(path).kill_on_drop(true).args(&args).output(),
    )
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            if e.kind() == std::io::ErrorKind::NotFound && config.tools.skip_missing_tools {
                debug!("[cms] WPScan binary not found at {}", path.display());
                return Ok(vec![Finding::new(
                    "cms",
                    "WPScan unavailable",
                    Severity::Info,
                    "WordPress was detected but WPScan could not be executed",
                )
                .with_evidence(format!("Error: {}", e))
                .with_remediation(
                    "Install WPScan or verify the configured wpscan_path in the config file.",
                )]);
            }
            return Err(e).with_context(|| format!("failed to run WPScan at {}", path.display()));
        }
        Err(_) => {
            warn!(
                "[cms] WPScan timed out after {:?}",
                Duration::from_secs(config.tools.wpscan_timeout_secs)
            );
            return Ok(vec![Finding::new(
                "cms",
                "WPScan timed out",
                Severity::Info,
                "WPScan did not complete within the configured timeout",
            )
            .with_evidence(format!(
                "Timeout: {:?}",
                Duration::from_secs(config.tools.wpscan_timeout_secs)
            ))
            .with_remediation(
                "Increase tools.wpscan_timeout_secs or run WPScan manually for deeper analysis.",
            )]);
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!(
            "[cms] WPScan exited with status {}: {}",
            output.status, stderr
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return Ok(vec![Finding::new(
            "cms",
            "WPScan produced no output",
            Severity::Info,
            "WPScan ran but returned no JSON output",
        )
        .with_evidence(format!("Exit status: {}", output.status))
        .with_remediation(
            "Verify WPScan is installed and the target is reachable.",
        )]);
    }

    let mut findings = parse_wpscan_json(&stdout, url);
    if findings.is_empty() && !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        findings.push(
            Finding::new(
                "cms",
                "WPScan failed",
                Severity::Info,
                "WPScan exited with an error and reported no results; the WordPress site was not fully assessed",
            )
            .with_evidence(format!(
                "Exit status: {} | Stderr: {}",
                output.status,
                stderr.trim()
            ))
            .with_remediation("Run WPScan manually against the target to investigate the failure."),
        );
    }
    Ok(findings)
}

fn parse_wpscan_json(json: &str, target_url: &str) -> Vec<Finding> {
    let value: Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            warn!("[cms] failed to parse WPScan JSON: {}", e);
            return vec![Finding::new(
                "cms",
                "WPScan output is not valid JSON",
                Severity::Info,
                "WPScan returned output that could not be parsed as JSON",
            )
            .with_evidence(format!("Error: {}", e))
            .with_remediation("Check WPScan installation and command-line arguments.")];
        }
    };

    let mut findings = Vec::new();

    if let Some(reason) = value.get("scan_aborted").and_then(|v| v.as_str()) {
        findings.push(
            Finding::new(
                "cms",
                "WPScan scan aborted",
                Severity::Info,
                "WPScan aborted the scan; the WordPress site was not assessed",
            )
            .with_evidence(format!("Target: {} | Reason: {}", target_url, reason))
            .with_remediation(
                "Resolve the reported issue (e.g. TLS, redirects, detection) and rerun WPScan.",
            ),
        );
    }

    if let Some(err) = value.get("vuln_api").and_then(|v| v.get("error")) {
        findings.push(
            Finding::new(
                "cms",
                "WPScan vulnerability data unavailable",
                Severity::Info,
                "WPScan could not query its vulnerability API, so no vulnerabilities were reported",
            )
            .with_evidence(format!("Error: {}", format_value(Some(err))))
            .with_remediation("Configure a valid WPScan API token to retrieve vulnerability data."),
        );
    }

    // WordPress core version vulnerabilities.
    if let Some(version) = value.get("version") {
        let number = version.get("number").and_then(|v| v.as_str());
        if let Some(vulns) = version.get("vulnerabilities").and_then(|v| v.as_array()) {
            add_vulns("WordPress core", number, vulns, &mut findings);
        }
    }

    // Top-level core vulnerabilities (older WPScan schema).
    if let Some(vulns) = value.get("vulnerabilities").and_then(|v| v.as_array()) {
        add_vulns("WordPress core", None, vulns, &mut findings);
    }

    // Active theme.
    if let Some(theme) = value.get("main_theme") {
        let slug = theme
            .get("slug")
            .and_then(|v| v.as_str())
            .unwrap_or("theme");
        let number = theme
            .get("version")
            .and_then(|v| v.get("number"))
            .and_then(|v| v.as_str());
        let vuln_array = theme
            .get("version")
            .and_then(|v| v.get("vulnerabilities"))
            .and_then(|v| v.as_array())
            .or_else(|| theme.get("vulnerabilities").and_then(|v| v.as_array()));
        if let Some(vulns) = vuln_array {
            add_vulns(
                &format!("WordPress theme: {}", slug),
                number,
                vulns,
                &mut findings,
            );
        }
    }

    // Plugins.
    if let Some(plugins) = value.get("plugins").and_then(|v| v.as_object()) {
        for (slug, plugin) in plugins {
            let number = plugin
                .get("version")
                .and_then(|v| v.get("number"))
                .and_then(|v| v.as_str());
            let vuln_array = plugin
                .get("version")
                .and_then(|v| v.get("vulnerabilities"))
                .and_then(|v| v.as_array())
                .or_else(|| plugin.get("vulnerabilities").and_then(|v| v.as_array()));
            if let Some(vulns) = vuln_array {
                add_vulns(
                    &format!("WordPress plugin: {}", slug),
                    number,
                    vulns,
                    &mut findings,
                );
            }
        }
    }

    // Interesting findings (exposed files, debug info, etc.).
    if let Some(items) = value.get("interesting_findings").and_then(|v| v.as_array()) {
        for item in items {
            let finding_type = item
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("interesting finding");
            let found_by = item
                .get("found_by")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let url = format_value(item.get("url"));
            let details = format_value(item.get("to_s"));
            let entries = flatten_references(item.get("interesting_entries")).join(", ");
            let severity =
                interesting_finding_severity(finding_type, &format!("{} {}", details, entries));

            findings.push(
                Finding::new(
                    "cms",
                    &format!("WPScan: {}", finding_type),
                    severity,
                    "WPScan reported an interesting finding",
                )
                .with_evidence(format!(
                    "URL: {} | Found by: {} | Details: {} | Entries: {}",
                    if url.is_empty() { target_url } else { &url },
                    found_by,
                    details,
                    entries
                ))
                .with_remediation(
                    "Review the finding and restrict or remove exposed resources as appropriate.",
                ),
            );
        }
    }

    findings
}

fn add_vulns(component: &str, version: Option<&str>, vulns: &[Value], findings: &mut Vec<Finding>) {
    for vuln in vulns {
        let title = vuln
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown vulnerability");
        let cvss_score = vuln
            .get("cvss")
            .and_then(|v| v.get("score"))
            // WPScan emits the score as a string ("9.8"); accept numbers too.
            .and_then(|v| {
                v.as_f64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            });
        let fixed_in = format_value(vuln.get("fixed_in"));
        let references = flatten_references(vuln.get("references"));

        let severity = cvss_score
            .map(severity_from_cvss)
            .unwrap_or(Severity::Medium);

        let mut description = format!("{} vulnerability: {}", component, title);
        if let Some(v) = version {
            description.push_str(&format!(" (version {})", v));
        }

        let mut finding = Finding::new(
            "cms",
            &format!("{} - {}", component, title),
            severity,
            &description,
        );

        if let Some(score) = cvss_score {
            finding = finding.with_evidence(format!("CVSS score: {}", score));
        }
        if !fixed_in.is_empty() && fixed_in != "null" {
            finding = finding.with_evidence(format!("Fixed in: {}", fixed_in));
        }
        if !references.is_empty() {
            finding = finding.with_evidence(format!("References: {}", references.join(", ")));
        }

        let remediation = if !fixed_in.is_empty() && fixed_in != "null" {
            format!("Update {} to version {} or later.", component, fixed_in)
        } else {
            "Review the vulnerability and apply the vendor patch or mitigation guidance."
                .to_string()
        };

        findings.push(finding.with_remediation(remediation));
    }
}

fn severity_from_cvss(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Medium
    }
}

fn interesting_finding_severity(finding_type: &str, data: &str) -> Severity {
    let text = format!("{} {}", finding_type, data).to_lowercase();
    if text.contains("backup")
        || text.contains("database")
        || text.contains("sql")
        || text.contains("dump")
        || text.contains("listing")
        || text.contains("debug")
        || text.contains("emergency")
        || text.contains("export")
    {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn flatten_references(value: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(v) = value {
        flatten_value_strings(v, &mut out);
    }
    out
}

fn flatten_value_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for v in arr {
                flatten_value_strings(v, out);
            }
        }
        Value::Object(obj) => {
            for v in obj.values() {
                flatten_value_strings(v, out);
            }
        }
        _ => {}
    }
}

fn format_value(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_from_cvss_mapping() {
        assert_eq!(severity_from_cvss(9.5), Severity::Critical);
        assert_eq!(severity_from_cvss(8.0), Severity::High);
        assert_eq!(severity_from_cvss(5.5), Severity::Medium);
        assert_eq!(severity_from_cvss(2.0), Severity::Low);
        assert_eq!(severity_from_cvss(0.0), Severity::Medium);
    }

    #[test]
    fn parses_wpscan_vulnerabilities() {
        let json = r#"{
            "target_url": "http://example.com/",
            "version": {
                "number": "6.4.2",
                "vulnerabilities": [
                    {
                        "title": "Test Core Vuln",
                        "cvss": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                        "fixed_in": "6.4.3",
                        "references": {"url": ["https://example.com/cve"], "cve": "CVE-2024-0001"}
                    }
                ]
            },
            "plugins": {
                "contact-form-7": {
                    "version": {"number": "5.8.1"},
                    "vulnerabilities": [
                        {
                            "title": "Test Plugin Vuln",
                            "cvss": {"score": 4.2},
                            "fixed_in": "5.8.2",
                            "references": {"url": "https://example.com/plugin-cve"}
                        }
                    ]
                }
            },
            "main_theme": {
                "slug": "twentytwentyfour",
                "version": {"number": "1.0"},
                "vulnerabilities": [
                    {
                        "title": "Test Theme Vuln",
                        "fixed_in": "1.1",
                        "references": {}
                    }
                ]
            },
            "interesting_findings": [
                {
                    "url": "http://example.com/wp-content/uploads/",
                    "to_s": "Upload directory has listing enabled: http://example.com/wp-content/uploads/",
                    "type": "upload_directory_listing",
                    "found_by": "Direct Access (Aggressive Detection)",
                    "interesting_entries": []
                }
            ]
        }"#;

        let findings = parse_wpscan_json(json, "http://example.com/");
        assert!(!findings.is_empty());

        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles
            .iter()
            .any(|t| t.contains("WordPress core - Test Core Vuln")));
        assert!(titles
            .iter()
            .any(|t| t.contains("WordPress plugin: contact-form-7 - Test Plugin Vuln")));
        assert!(titles
            .iter()
            .any(|t| t.contains("WordPress theme: twentytwentyfour - Test Theme Vuln")));
        assert!(titles
            .iter()
            .any(|t| t.contains("WPScan: upload_directory_listing")));

        let core = findings
            .iter()
            .find(|f| f.title.contains("WordPress core - Test Core Vuln"))
            .unwrap();
        assert_eq!(core.severity, Severity::High);
        assert!(core.evidence.iter().any(|e| e.contains("6.4.3")));

        let theme = findings
            .iter()
            .find(|f| {
                f.title
                    .contains("WordPress theme: twentytwentyfour - Test Theme Vuln")
            })
            .unwrap();
        assert_eq!(theme.severity, Severity::Medium);

        let listing = findings
            .iter()
            .find(|f| f.title == "WPScan: upload_directory_listing")
            .unwrap();
        assert_eq!(listing.severity, Severity::Low);
        assert!(listing.evidence[0].contains("URL: http://example.com/wp-content/uploads/"));
    }

    #[test]
    fn interesting_finding_uses_url_and_entries() {
        let json = r#"{"interesting_findings": [{
            "url": "http://example.com/wp-content/debug.log",
            "to_s": "Debug Log found: http://example.com/wp-content/debug.log",
            "type": "debug_log",
            "found_by": "Direct Access (Aggressive Detection)",
            "interesting_entries": ["PHP Fatal error"]
        }]}"#;
        let findings = parse_wpscan_json(json, "http://example.com/");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
        let ev = &findings[0].evidence[0];
        assert!(
            ev.contains("URL: http://example.com/wp-content/debug.log"),
            "{}",
            ev
        );
        assert!(ev.contains("PHP Fatal error"), "{}", ev);
    }

    #[test]
    fn string_cvss_score_sets_severity() {
        let json = r#"{"version": {"number": "6.0", "vulnerabilities": [
            {"title": "RCE", "cvss": {"score": "9.8", "vector": "AV:N"}}
        ]}}"#;
        let findings = parse_wpscan_json(json, "http://example.com/");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].evidence.iter().any(|e| e == "CVSS score: 9.8"));
    }

    #[test]
    fn scan_aborted_and_api_error_are_reported() {
        let json = r#"{"scan_aborted": "The remote website is up, but does not seem to be running WordPress.",
            "vuln_api": {"error": "No WPScan API Token given"}}"#;
        let findings = parse_wpscan_json(json, "http://example.com/");
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"WPScan scan aborted"), "{:?}", titles);
        assert!(
            titles.contains(&"WPScan vulnerability data unavailable"),
            "{:?}",
            titles
        );
        assert!(findings[0].evidence[0].contains("does not seem to be running WordPress"));
    }

    #[test]
    fn wpscan_args_follow_scanner_config() {
        let mut config = Config::load(None).unwrap();
        config.scanner.verify_tls_certificates = false;
        config.scanner.https_proxy = Some("http://proxy:8080".into());
        config.scanner.http_proxy = Some("http://plain:3128".into());
        config.scanner.user_agent = "wasp-test".into();
        config.scanner.custom_headers.clear();
        config
            .scanner
            .custom_headers
            .insert("X-Test".into(), "1".into());
        config
            .scanner
            .custom_headers
            .insert("Cookie".into(), "a=1; b=2".into());

        let args = wpscan_args("https://example.com/", &config);
        let joined = args.join(" ");
        assert!(args.contains(&"--disable-tls-checks".to_string()));
        assert!(joined.contains("--proxy http://proxy:8080"), "{}", joined);
        assert!(joined.contains("--user-agent wasp-test"), "{}", joined);
        assert!(joined.contains("--headers X-Test: 1"), "{}", joined);
        assert!(joined.contains("--cookie-string a=1; b=2"), "{}", joined);

        config.scanner.verify_tls_certificates = true;
        let args = wpscan_args("http://example.com/", &config);
        assert!(!args.contains(&"--disable-tls-checks".to_string()));
        assert!(args.join(" ").contains("--proxy http://plain:3128"));
    }
}
