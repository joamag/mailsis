//! The Mailsis web server, a webmail served by Mailsis itself.
//!
//! It serves the built interface and the API it uses, over the same users,
//! mailbox and configuration as the SMTP and IMAP servers. HTTPS is served
//! when `[web.tls]` is set, and plain HTTP otherwise, which is meant for a
//! local machine or for a proxy that adds HTTPS in front.

mod actions;
mod app;
mod data;
mod routes;
mod services;

use std::{
    collections::HashSet,
    error::Error,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

use axum::{extract::ConnectInfo, http::Request};
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use mail_auth::MessageAuthenticator;
use mailsis_utils::{
    build_router, get_crate_root, load_config, load_tls_server_config, resolve_url, Database,
    FileStorageEngine, KindRule, Mailbox, MemoryAuthEngine, Throttle,
};
use tokio::{net::TcpListener, sync::Notify};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{error, info, warn};

use crate::{
    app::AppState,
    data::Data,
    routes::routes,
    services::{
        delivery::{opportunistic_tls, spawn_delivery, Delivery},
        events::{watch, Events},
        send::{spawn_outbox, Sending, Signer},
    },
};

/// The main entry point of the Mailsis web server.
///
/// It loads the configuration, connects to the database, watches the
/// mailbox for new email and serves the application.
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_timer(tracing_subscriber::fmt::time::ChronoLocal::new(
            "%Y-%m-%d %H:%M:%S".to_string(),
        ))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let crate_root = get_crate_root().unwrap_or_else(|_| PathBuf::from("."));

    // Load configuration from file
    let config_path = std::env::var("MAILSIS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| crate_root.join("config.toml"));
    let config = load_config(&config_path).unwrap_or_else(|error| {
        warn!(
            path = %config_path.display(),
            error = %error,
            "Could not load config, using defaults"
        );
        toml::from_str("[smtp]").unwrap()
    });

    let database = Database::connect(&resolve_url(&config.mailbox.database, &crate_root))
        .await
        .map_err(|error| {
            error!(error = %error, "Failed to connect to the database");
            error
        })?;
    database.migrate().await.map_err(|error| {
        error!(error = %error, "Failed to migrate the database");
        error
    })?;

    let auth = MemoryAuthEngine::from_file_if_any(&config.smtp.auth.credentials_file).map_err(
        |error| {
            error!(
                file = %config.smtp.auth.credentials_file,
                error = %error,
                "Failed to load credentials"
            );
            error
        },
    )?;

    let mailbox_path = crate_root.join(&config.mailbox.path);
    let storage = Arc::new(FileStorageEngine::without_metadata(mailbox_path.clone()));
    let rules = config
        .mailbox
        .types
        .iter()
        .map(KindRule::from_config)
        .collect();
    // Send the emails written here through the routing of the SMTP server
    // to its users, and to the servers of their domains for everyone else
    let router = build_router(&config.smtp, &crate_root)
        .await
        .map_err(|error| {
            error!(error = %error, "Failed to build message router");
            error
        })?
        .with_users(auth.users());
    let local_domains = if config.delivery.local_domains.is_empty() {
        let domains: HashSet<String> = auth
            .users()
            .filter_map(|user| {
                user.split_once('@')
                    .map(|(_, domain)| domain.to_lowercase())
            })
            .collect();
        domains.into_iter().collect()
    } else {
        config.delivery.local_domains.clone()
    };
    let signer = match &config.delivery.dkim {
        Some(dkim) => Some(Signer::load(dkim, &crate_root).map_err(|error| {
            error!(key = %dkim.key, error = %error, "Failed to load the DKIM key");
            error
        })?),
        None => None,
    };
    let resolver = MessageAuthenticator::new_system_conf()
        .or_else(|_| {
            warn!("Failed to load system DNS config, falling back to Cloudflare TLS");
            MessageAuthenticator::new_cloudflare_tls()
        })
        .ok();
    let proxies = config
        .web
        .trusted_proxies
        .iter()
        .map(|proxy| proxy.parse().map(|address: IpAddr| address.to_canonical()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            error!(error = %error, "Invalid address in web.trusted_proxies");
            error
        })?;
    let state = Arc::new(AppState {
        data: Data::new(database.clone()),
        mailbox: Mailbox::new(database, storage, rules),
        auth,
        throttle: Throttle::default(),
        events: Events::default(),
        sending: Sending {
            router,
            hostname: config.smtp.hostname.clone(),
            local_domains,
            hold: config.delivery.hold as i64 * 1000,
            signer,
            wake: Notify::new(),
        },
        delivery: Delivery {
            hosts: config
                .delivery
                .hosts
                .iter()
                .map(|(domain, host)| (domain.to_lowercase(), host.clone()))
                .collect(),
            retries: config.delivery.retries.clone(),
            give_up: config.delivery.give_up as i64 * 1000,
            hostname: config.smtp.hostname.clone(),
            resolver,
            tls: opportunistic_tls()?,
        },
        root: mailbox_path.clone(),
        secure: config.web.tls.is_some(),
        proxies,
    });

    // Release the held emails when their time comes, and deliver them after
    spawn_outbox(state.clone());
    spawn_delivery(state.clone());

    // Watch the mailbox for new email, keeping the watcher alive for as
    // long as the server runs
    let _watcher = watch(state.clone(), mailbox_path).map_err(|error| {
        error!(error = %error, "Failed to watch the mailbox");
        error
    })?;

    let host = std::env::var("WEB_HOST").unwrap_or_else(|_| config.web.host.clone());
    let port: u16 = std::env::var("WEB_PORT")
        .ok()
        .and_then(|port| port.parse().ok())
        .unwrap_or(config.web.port);
    let listening = format!("{host}:{port}");
    let listener = TcpListener::bind(&listening).await.map_err(|error| {
        error!(address = %listening, error = %error, "Failed to bind TCP listener");
        error
    })?;

    let ui = crate_root.join(&config.web.ui);
    if !ui.join("index.html").exists() {
        warn!(
            path = %ui.display(),
            "The interface is not built, run npm run build in web/ui"
        );
    }
    let router = routes(state, &ui);

    let Some(tls) = &config.web.tls else {
        let local = listener
            .local_addr()
            .map(|address| address.ip().is_loopback())
            .unwrap_or(false);
        if !local {
            warn!(
                address = %listening,
                "Serving plain HTTP beyond this machine, set [web.tls] or add HTTPS in front"
            );
        }
        info!(address = %listening, "Mailsis-Web started");
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        return Ok(());
    };

    let cert_path = crate_root.join(&tls.cert);
    let key_path = crate_root.join(&tls.key);
    let mut tls_config = load_tls_server_config(
        cert_path.to_str().unwrap_or_default(),
        key_path.to_str().unwrap_or_default(),
    )
    .map_err(|error| {
        error!(
            cert = %cert_path.display(),
            key = %key_path.display(),
            error = %error,
            "Failed to load TLS configuration"
        );
        error
    })?;
    tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    info!(address = %listening, "Mailsis-Web started with HTTPS");

    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                warn!(error = %error, "Failed to accept connection");
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let stream = match acceptor.accept(stream).await {
                Ok(stream) => stream,
                Err(error) => {
                    warn!(peer = %address, error = %error, "TLS handshake failed");
                    return;
                }
            };
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(ConnectInfo(address));
                router.clone().oneshot(request)
            });
            if let Err(error) = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await
            {
                warn!(peer = %address, error = %error, "Connection failed");
            }
        });
    }
}
