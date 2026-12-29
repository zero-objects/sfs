//! sfs-saas — client-side-encrypted SaaS store server.
//!
//! Configuration is fully via environment variables; see [`sfs_saas::config::ServerConfig`].
//! Secrets (at-rest passphrase) come from env only, never from argv.
//!
//! On SIGINT or SIGTERM: stops accepting connections, checkpoints the account store and the reading client's store, exits 0.

#![forbid(unsafe_code)]

use std::fs;
use std::io::BufReader;

use tracing::{error, info};

fn main() -> std::process::ExitCode {
    // ── Structured logging ────────────────────────────────────────────────────
    // Reads RUST_LOG for the filter (default: info).  Logs to stderr in a
    // human-readable "pretty" format.
    // Secrets / passphrase / tokens are NEVER logged anywhere in this binary.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    // ── Load config ───────────────────────────────────────────────────────────
    let cfg = match sfs_saas::config::ServerConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "configuration error — cannot start");
            return std::process::ExitCode::FAILURE;
        }
    };

    // Before the stores are opened: they size themselves by it.
    let open_files = sfs_saas::files::raise_open_files();

    // Log startup info — no secrets, no passphrase.
    let at_rest_label = match &cfg.at_rest {
        sfs_saas::config::AtRest::None => "none",
        sfs_saas::config::AtRest::Aead { .. } => "aead",
    };
    info!(
        bind_addr = %cfg.bind_addr,
        deploy_mode = ?cfg.deploy_mode,
        at_rest = at_rest_label,
        container_path = %cfg.container_path.display(),
        reader_path = ?cfg.runtime.reader.as_ref().map(|r| &r.path),
        token_ttl_secs = cfg.token_ttl_secs,
        open_files,
        "sfs-saas starting",
    );

    // ── Build a multi-threaded tokio runtime ──────────────────────────────────
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            error!(error = %e, "failed to build tokio runtime");
            return std::process::ExitCode::FAILURE;
        }
    };

    rt.block_on(async_main(cfg))
}

async fn async_main(cfg: sfs_saas::config::ServerConfig) -> std::process::ExitCode {
    use sfs_saas::config::DeployMode;

    // ── Open AccountStore ─────────────────────────────────────────────────────
    // SFS_CONTAINER_PATH holds the account container (credentials, wrapped
    // keys, recovery material, token table).  A container written before the
    // account/data split opens as-is; its data keys are ignored.
    let accounts = match sfs_saas::account::AccountStore::open(&cfg.container_path, &cfg.at_rest) {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, path = %cfg.container_path.display(), "failed to open account store");
            return std::process::ExitCode::FAILURE;
        }
    };

    // ── Dispatch on deploy mode ───────────────────────────────────────────────
    match cfg.deploy_mode {
        DeployMode::BehindProxy => {
            info!(
                addr = %cfg.bind_addr,
                "deploy_mode=behind-proxy (plain HTTP; TLS terminated upstream)"
            );

            let handle = match sfs_saas::server::serve_http_with_config(
                accounts,
                cfg.token_ttl_secs,
                cfg.bind_addr,
                cfg.rate.clone(),
                cfg.runtime.clone(),
            )
            .await
            {
                Ok(h) => h,
                Err(e) => {
                    error!(error = %e, "failed to bind plain-HTTP server");
                    return std::process::ExitCode::FAILURE;
                }
            };

            info!(addr = %handle.addr, "server listening (behind-proxy / plain HTTP)");

            wait_for_shutdown_signal().await;
            info!("shutdown signal received — stopping");

            if let Err(e) = handle.checkpoint() {
                error!(error = %e, "checkpoint failed before shutdown");
            }

            handle.shutdown().await;
            info!("checkpoint complete, exiting");
        }

        DeployMode::InServerTls => {
            info!("deploy_mode=in-server-tls");

            let (chain, key_der) = match load_cert_and_key(&cfg) {
                Ok(pair) => pair,
                Err(e) => {
                    error!(
                        error = %e,
                        "failed to load TLS cert/key (SFS_TLS_CERT_PATH / SFS_TLS_KEY_PATH)"
                    );
                    return std::process::ExitCode::FAILURE;
                }
            };

            let handle = match sfs_saas::server::serve_direct(
                accounts,
                chain,
                key_der,
                cfg.token_ttl_secs,
                cfg.bind_addr,
                cfg.rate.clone(),
                cfg.runtime.clone(),
            )
            .await
            {
                Ok(h) => h,
                Err(e) => {
                    error!(error = %e, "failed to bind TLS server");
                    return std::process::ExitCode::FAILURE;
                }
            };

            info!(addr = %handle.addr, "server listening (in-server-tls; TCP and QUIC)");

            wait_for_shutdown_signal().await;
            info!("shutdown signal received — stopping");

            if let Err(e) = handle.checkpoint() {
                error!(error = %e, "checkpoint failed before shutdown");
            }

            handle.shutdown().await;
            info!("checkpoint complete, exiting");
        }
    }

    std::process::ExitCode::SUCCESS
}

/// Wait for SIGINT (Ctrl-C) or SIGTERM.
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        // Windows: only Ctrl-C is wired here; SIGTERM is not applicable.
        tokio::signal::ctrl_c().await.expect("Ctrl-C handler");
    }
}

/// Load the DER-encoded certificate chain and the key from the PEM paths in
/// `cfg`.
///
/// Returns an error string if either path is missing or unreadable.
fn load_cert_and_key(
    cfg: &sfs_saas::config::ServerConfig,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    let cert_path = cfg
        .tls_cert_path
        .as_ref()
        .ok_or_else(|| "SFS_TLS_CERT_PATH is required".to_owned())?;
    let key_path = cfg
        .tls_key_path
        .as_ref()
        .ok_or_else(|| "SFS_TLS_KEY_PATH is required".to_owned())?;

    let cert_bytes = fs::read(cert_path)
        .map_err(|e| format!("cannot read cert {}: {e}", cert_path.display()))?;
    let key_bytes = fs::read(key_path)
        .map_err(|e| format!("cannot read key {}: {e}", key_path.display()))?;

    // Parse PEM → DER.  Every certificate counts: the file holds the server's
    // own first, then the ones that lead to a root the clients know.
    let chain: Vec<Vec<u8>> = rustls_pemfile::certs(&mut BufReader::new(cert_bytes.as_slice()))
        .map(|cert| cert.map(|c| c.to_vec()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("bad certificate in {}: {e}", cert_path.display()))?;
    if chain.is_empty() {
        return Err(format!("no certificate found in {}", cert_path.display()));
    }
    // PKCS#8, SEC1 or PKCS#1.
    let key = rustls_pemfile::private_key(&mut BufReader::new(key_bytes.as_slice()))
        .map_err(|e| format!("bad private key in {}: {e}", key_path.display()))?
        .ok_or_else(|| format!("no private key found in {}", key_path.display()))?;

    Ok((chain, key.secret_der().to_vec()))
}
