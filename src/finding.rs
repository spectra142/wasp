use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub module: String,
    pub title: String,
    pub severity: Severity,
    pub description: String,
    pub evidence: Vec<String>,
    pub remediation: String,
    pub timestamp: DateTime<Utc>,
}

impl Finding {
    pub fn new(module: &str, title: &str, severity: Severity, description: &str) -> Self {
        Self {
            module: module.to_string(),
            title: title.to_string(),
            severity,
            description: description.to_string(),
            evidence: Vec::new(),
            remediation: String::new(),
            timestamp: Utc::now(),
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence.push(evidence.into());
        self
    }

    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = remediation.into();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub target: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            started_at: Utc::now(),
            finished_at: Utc::now(),
            findings: Vec::new(),
        }
    }

    pub fn add_findings(&mut self, mut findings: Vec<Finding>) {
        self.findings.append(&mut findings);
    }

    pub fn finalize(&mut self) {
        self.finished_at = Utc::now();
        self.findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    }

    /// Remove near-duplicate findings, keeping the highest-severity instance of
    /// each logical issue. This reduces noise when multiple modules flag the same
    /// exposed file or configuration weakness.
    pub fn deduplicate(&mut self) {
        self.findings = deduplicate_findings(std::mem::take(&mut self.findings));
    }
}

/// Deduplicate findings by grouping on (normalized URL, finding category).
/// The highest-severity finding in each group is retained.
pub fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut sorted = findings;
    sorted.sort_by_key(|f| std::cmp::Reverse(f.severity));

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut result = Vec::with_capacity(sorted.len());

    for finding in sorted {
        let url = extract_url(&finding).unwrap_or_default();
        let category = category_for(&finding);
        let url = normalize_url(&url, &category);
        let key = (url, category);
        if seen.insert(key) {
            result.push(finding);
        }
    }

    result
}

fn extract_url(finding: &Finding) -> Option<String> {
    // Prefer an explicit "URL:" label written by a module at the start of an
    // evidence entry. Labels elsewhere may come from target-controlled bodies.
    if let Some(cap) = finding
        .evidence
        .iter()
        .find_map(|ev| URL_LABEL_RE.captures(ev))
    {
        return cap.get(1).map(|m| m.as_str().to_string());
    }

    let haystack = format!("{}\n{}", finding.description, finding.evidence.join("\n"));

    // Fall back to the first absolute URL in the description or evidence.
    URL_RE
        .find(&haystack)
        .map(|m| m.as_str().trim_end_matches(['.', ',']).to_string())
}

fn normalize_url(url: &str, category: &str) -> String {
    // For header and cookie findings, the same issue reported over HTTP and HTTPS
    // should be treated as one logical finding.
    if category.ends_with("header") || category.starts_with("Cookie missing") {
        url.replacen("http://", "http(s)://", 1)
            .replacen("https://", "http(s)://", 1)
    } else {
        url.to_string()
    }
}

fn category_for(finding: &Finding) -> String {
    let title = &finding.title;
    if title.starts_with("Possible ") && title.ends_with(" leaked") {
        // Keep one finding per leaked secret pattern per URL.
        title.clone()
    } else if title.starts_with("Exposed path found:")
        || title.starts_with("Sensitive path exposed:")
    {
        // Collapse overlapping secrets/webvulns "exposed path" reports.
        "exposed_path".to_string()
    } else if title.starts_with("Cookie missing") {
        // One finding per cookie name, not per URL.
        let cookie = finding
            .evidence
            .iter()
            .find_map(|ev| COOKIE_RE.captures(ev))
            .and_then(|cap| cap.get(1))
            .map_or("", |m| m.as_str());
        format!("{}|{}", title, cookie)
    } else {
        // Everything else is keyed by its title.
        title.clone()
    }
}

static URL_LABEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\AURL: *(https?://\S+)").unwrap());

/// Matches web.rs cookie evidence: `URL: <url> | Cookie: <name>=...`.
static COOKIE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\AURL: *\S+ \| Cookie: *([^=;\s]+)").unwrap());

static URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"https?://[^\s<>\"'\)]+"#).unwrap());

#[cfg(test)]
mod dedup_tests {
    use super::*;

    #[test]
    fn keeps_distinct_findings() {
        let findings = vec![
            Finding::new("web", "Missing HSTS header", Severity::High, "No HSTS"),
            Finding::new("web", "Missing CSP header", Severity::Medium, "No CSP"),
        ];
        let deduped = deduplicate_findings(findings);
        assert_eq!(deduped.len(), 2);
    }

    #[test]
    fn drops_exact_duplicate() {
        let findings = vec![
            Finding::new("web", "Missing HSTS header", Severity::High, "No HSTS")
                .with_evidence("URL: http://example.com/"),
            Finding::new("web", "Missing HSTS header", Severity::High, "No HSTS")
                .with_evidence("URL: http://example.com/"),
        ];
        let deduped = deduplicate_findings(findings);
        assert_eq!(deduped.len(), 1);
    }

    #[test]
    fn normalizes_scheme_for_header_findings() {
        let http = Finding::new("web", "Missing HSTS header", Severity::High, "No HSTS")
            .with_evidence("URL: http://example.com/");
        let https = Finding::new("web", "Missing HSTS header", Severity::High, "No HSTS")
            .with_evidence("URL: https://example.com/");

        let deduped = deduplicate_findings(vec![http, https]);
        assert_eq!(deduped.len(), 1);
    }

    #[test]
    fn normalizes_scheme_for_cookie_findings() {
        let http = Finding::new(
            "web",
            "Cookie missing HttpOnly flag",
            Severity::Medium,
            "No HttpOnly",
        )
        .with_evidence("URL: http://example.com/");
        let https = Finding::new(
            "web",
            "Cookie missing HttpOnly flag",
            Severity::Medium,
            "No HttpOnly",
        )
        .with_evidence("URL: https://example.com/");

        let deduped = deduplicate_findings(vec![http, https]);
        assert_eq!(deduped.len(), 1);
    }

    #[test]
    fn keeps_different_schemes_for_non_header_findings() {
        let http = Finding::new(
            "web",
            "Server banner disclosed",
            Severity::Low,
            "Server: nginx",
        )
        .with_evidence("URL: http://example.com/");
        let https = Finding::new(
            "web",
            "Server banner disclosed",
            Severity::Low,
            "Server: nginx",
        )
        .with_evidence("URL: https://example.com/");

        let deduped = deduplicate_findings(vec![http, https]);
        assert_eq!(deduped.len(), 2);
    }

    #[test]
    fn collapses_overlapping_exposed_path_findings() {
        let mut secrets = Finding::new(
            "secrets",
            "Exposed path found: .env",
            Severity::High,
            "http://example.com/.env returned HTTP 200 OK",
        );
        secrets.evidence.push("First 256 chars:\nKEY=val".into());

        let mut webvulns = Finding::new(
            "webvulns",
            "Sensitive path exposed: .env",
            Severity::High,
            "http://example.com/.env returned HTTP 200 OK",
        );
        webvulns
            .evidence
            .push("URL: http://example.com/.env\nStatus: 200 OK".into());

        let deduped = deduplicate_findings(vec![secrets, webvulns]);
        assert_eq!(deduped.len(), 1);
    }

    #[test]
    fn url_label_in_response_body_does_not_merge_exposed_paths() {
        let exposed = |path: &str| {
            Finding::new(
                "secrets",
                &format!("Exposed path found: {}", path),
                Severity::High,
                &format!("http://example.com/{} returned HTTP 200 OK", path),
            )
            .with_evidence("First 256 chars:\nurl: https://db.internal/\n")
        };
        let deduped = deduplicate_findings(vec![
            exposed("config.yml"),
            exposed("application.yml"),
            exposed("docker-compose.yml"),
        ]);
        assert_eq!(deduped.len(), 3);
    }

    #[test]
    fn keeps_cookie_findings_for_different_cookies() {
        let cookie = |url: &str, raw: &str| {
            Finding::new(
                "web",
                "Cookie missing HttpOnly flag",
                Severity::Medium,
                "No HttpOnly",
            )
            .with_evidence(format!("URL: {} | Cookie: {}", url, raw))
        };
        let deduped = deduplicate_findings(vec![
            cookie("http://example.com/", "session=abc; Path=/"),
            cookie("http://example.com/", "csrftoken=def"),
            cookie("https://example.com/", "session=abc; Secure"),
        ]);
        assert_eq!(deduped.len(), 2);
    }
}
