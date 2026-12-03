use clap::Parser;
use log::info;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::Semaphore;
use wasp::cli::{format_summary, Args};
use wasp::config::Config;
use wasp::scanner::Scanner;
use wasp::target::Target;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Install a default Rustls crypto provider so TLS modules work without
    // requiring users to configure Cargo features or environment variables.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let args = Args::parse();
    init_logger(args.verbose);

    let mut config = Config::load(args.config.as_deref())?;

    if let Some(rate) = args.rate {
        config.scanner.concurrency = rate;
        // The semaphore was already built inside Config::load with the original
        // value; rebuild it so -r/--rate actually affects concurrency.
        config.scanner.concurrency_semaphore =
            Some(Arc::new(Semaphore::new(config.scanner.concurrency.max(1))));
    }

    if args.insecure {
        log::warn!("TLS certificate verification disabled; connections are vulnerable to MITM");
        config.scanner.verify_tls_certificates = false;
    }

    apply_profile(&mut config, &args)?;

    if args.safe_mode {
        info!("safe mode enabled: disabling port scanning, path probing and intrusive tools");
        apply_safe_mode(&mut config);
    }

    let target = Target::parse(&args.target)?;
    info!("target: {}", target);

    let scanner = Scanner::new(config);
    let report = scanner.run(&target).await?;

    wasp::report::write_reports(&report, &args.output)?;
    info!("reports written to {:?}", args.output);

    println!("{}", format_summary(&report, &args.output, 5));

    Ok(())
}

/// Apply the user's chosen module profile (--full, --quick, --modules) on top
/// of the loaded configuration. When none of these flags are supplied the
/// embedded config defaults are used unchanged.
fn apply_profile(config: &mut Config, args: &Args) -> anyhow::Result<()> {
    if args.full {
        enable_all_modules(config);
    } else if args.quick {
        enable_quick_modules(config);
    } else if let Some(ref modules) = args.modules {
        enable_selected_modules(config, modules)?;
    }
    Ok(())
}

/// Turn off everything that actively probes or brute-forces the target.
fn apply_safe_mode(config: &mut Config) {
    config.modules.portscan.enabled = false;
    config.modules.secrets.enabled = false;
    config.modules.nmap.enabled = false;
    config.modules.nuclei.enabled = false;
    config.modules.testssl.enabled = false;
    config.modules.cms.enabled = false;
    config.modules.cmsenum.enabled = false;
    config.modules.webvulns.check_sensitive_files = false;
    config.modules.webvulns.check_trace = false;
    config.modules.webvulns.check_open_redirect = false;
}

const KNOWN_MODULES: &[&str] = &[
    "recon", "portscan", "web", "secrets", "tlsaudit", "webvulns", "cms", "cmsenum", "nmap",
    "nuclei", "testssl",
];

fn enable_all_modules(config: &mut Config) {
    config.modules.recon.enabled = true;
    config.modules.portscan.enabled = true;
    config.modules.web.enabled = true;
    config.modules.secrets.enabled = true;
    config.modules.tlsaudit.enabled = true;
    config.modules.webvulns.enabled = true;
    config.modules.cms.enabled = true;
    config.modules.cmsenum.enabled = true;
    config.modules.nmap.enabled = true;
    config.modules.nuclei.enabled = true;
    config.modules.testssl.enabled = true;
}

fn enable_quick_modules(config: &mut Config) {
    config.modules.recon.enabled = true;
    config.modules.web.enabled = true;
    config.modules.tlsaudit.enabled = true;
    config.modules.webvulns.enabled = true;

    config.modules.portscan.enabled = false;
    config.modules.secrets.enabled = false;
    config.modules.cms.enabled = false;
    config.modules.cmsenum.enabled = false;
    config.modules.nmap.enabled = false;
    config.modules.nuclei.enabled = false;
    config.modules.testssl.enabled = false;
}

fn enable_selected_modules(config: &mut Config, modules: &[String]) -> anyhow::Result<()> {
    let wanted: HashSet<String> = modules.iter().map(|m| m.trim().to_lowercase()).collect();
    let mut unknown: Vec<&str> = wanted
        .iter()
        .map(String::as_str)
        .filter(|m| !KNOWN_MODULES.contains(m))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        anyhow::bail!(
            "unknown module(s): {} (valid: {})",
            unknown.join(", "),
            KNOWN_MODULES.join(", ")
        );
    }
    config.modules.recon.enabled = wanted.contains("recon");
    config.modules.portscan.enabled = wanted.contains("portscan");
    config.modules.web.enabled = wanted.contains("web");
    config.modules.secrets.enabled = wanted.contains("secrets");
    config.modules.tlsaudit.enabled = wanted.contains("tlsaudit");
    config.modules.webvulns.enabled = wanted.contains("webvulns");
    config.modules.cms.enabled = wanted.contains("cms");
    config.modules.cmsenum.enabled = wanted.contains("cmsenum");
    config.modules.nmap.enabled = wanted.contains("nmap");
    config.modules.nuclei.enabled = wanted.contains("nuclei");
    config.modules.testssl.enabled = wanted.contains("testssl");
    Ok(())
}

fn init_logger(verbose: u8) {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level))
        .format_timestamp_secs()
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_disabled_config() -> Config {
        let mut config = Config::load(None).unwrap();
        config.modules.recon.enabled = false;
        config.modules.portscan.enabled = false;
        config.modules.web.enabled = false;
        config.modules.secrets.enabled = false;
        config.modules.tlsaudit.enabled = false;
        config.modules.webvulns.enabled = false;
        config.modules.cms.enabled = false;
        config.modules.cmsenum.enabled = false;
        config.modules.nmap.enabled = false;
        config.modules.nuclei.enabled = false;
        config.modules.testssl.enabled = false;
        config
    }

    fn args_with_target() -> Args {
        Args::try_parse_from(["wasp", "example.com"]).unwrap()
    }

    #[test]
    fn full_profile_enables_all_modules() {
        let mut args = args_with_target();
        args.full = true;

        let mut config = all_disabled_config();
        apply_profile(&mut config, &args).unwrap();

        assert!(config.modules.recon.enabled);
        assert!(config.modules.portscan.enabled);
        assert!(config.modules.web.enabled);
        assert!(config.modules.secrets.enabled);
        assert!(config.modules.tlsaudit.enabled);
        assert!(config.modules.webvulns.enabled);
        assert!(config.modules.cms.enabled);
        assert!(config.modules.nmap.enabled);
        assert!(config.modules.nuclei.enabled);
        assert!(config.modules.testssl.enabled);
    }

    #[test]
    fn quick_profile_enables_only_fast_builtins() {
        let mut args = args_with_target();
        args.quick = true;

        let mut config = all_disabled_config();
        apply_profile(&mut config, &args).unwrap();

        assert!(config.modules.recon.enabled);
        assert!(config.modules.web.enabled);
        assert!(config.modules.tlsaudit.enabled);
        assert!(config.modules.webvulns.enabled);

        assert!(!config.modules.portscan.enabled);
        assert!(!config.modules.secrets.enabled);
        assert!(!config.modules.cms.enabled);
        assert!(!config.modules.cmsenum.enabled);
        assert!(!config.modules.nmap.enabled);
        assert!(!config.modules.nuclei.enabled);
        assert!(!config.modules.testssl.enabled);
    }

    #[test]
    fn selected_modules_profile_respects_list() {
        let mut args = args_with_target();
        args.modules = Some(vec!["recon".to_string(), "nmap".to_string()]);

        let mut config = all_disabled_config();
        apply_profile(&mut config, &args).unwrap();

        assert!(config.modules.recon.enabled);
        assert!(config.modules.nmap.enabled);
        assert!(!config.modules.portscan.enabled);
        assert!(!config.modules.web.enabled);
        assert!(!config.modules.tlsaudit.enabled);
    }

    #[test]
    fn unknown_module_names_are_rejected() {
        let mut args = args_with_target();
        args.modules = Some(vec!["webvuln".to_string(), "tls".to_string()]);
        let err = apply_profile(&mut all_disabled_config(), &args).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("tls") && msg.contains("webvuln"), "{}", msg);
    }

    #[test]
    fn safe_mode_disables_intrusive_checks_even_with_full() {
        let mut args = args_with_target();
        args.full = true;
        let mut config = all_disabled_config();
        apply_profile(&mut config, &args).unwrap();
        apply_safe_mode(&mut config);

        assert!(!config.modules.portscan.enabled);
        assert!(!config.modules.secrets.enabled);
        assert!(!config.modules.nmap.enabled);
        assert!(!config.modules.nuclei.enabled);
        assert!(!config.modules.testssl.enabled);
        assert!(!config.modules.cms.enabled);
        assert!(!config.modules.cmsenum.enabled);
        assert!(!config.modules.webvulns.check_sensitive_files);
        assert!(!config.modules.webvulns.check_trace);
        assert!(!config.modules.webvulns.check_open_redirect);
        assert!(config.modules.web.enabled);
    }

    #[test]
    fn no_profile_uses_config_defaults() {
        let args = args_with_target();
        let mut config = all_disabled_config();
        apply_profile(&mut config, &args).unwrap();

        // Without --full/--quick/--modules the config is left as loaded.
        assert!(!config.modules.recon.enabled);
        assert!(!config.modules.web.enabled);
        assert!(!config.modules.nmap.enabled);
    }
}
