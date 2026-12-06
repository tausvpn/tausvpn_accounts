//! TausVPN account service. See README.md.
//!
//! Plain HTTP on a local address, meant to sit behind a TLS-terminating reverse
//! proxy (the website calls this API from the browser, which needs a CA-signed
//! certificate and renewal that a proxy already does well). All configuration
//! comes from the environment, read once. Secrets come from files, never from
//! the environment, which child processes and `/proc` can leak.

mod api;
mod btcpay;
mod card;
mod cli;
mod codes;
mod exits;
mod limit;
mod metrics;
mod secrets;
mod store;

use std::{net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc};

use axum::http::HeaderName;
use cli::Command;
use limit::Net;
use store::Postgres;

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

/// Card payments are on if both secret files are set, off if neither is, and an error if
/// only one is: that is a mistake, not a choice.
fn card() -> Result<Option<card::Card>, String> {
    let read =
        |var: &str, parse: fn(&str) -> Result<String, String>| -> Result<Option<String>, String> {
            let Ok(path) = std::env::var(var) else {
                return Ok(None);
            };
            let text = secrets::read_private(&PathBuf::from(path))?;
            parse(&text).map(Some).map_err(|e| format!("{var}: {e}"))
        };
    let key = read("STRIPE_SECRET_KEY_FILE", secrets::parse_stripe_key)?;
    let hook = read("STRIPE_WEBHOOK_SECRET_FILE", secrets::parse_webhook_secret)?;
    let (key, hook) = match (key, hook) {
        (Some(k), Some(h)) => (k, h),
        (None, None) => return Ok(None),
        _ => {
            return Err(
                "set both STRIPE_SECRET_KEY_FILE and STRIPE_WEBHOOK_SECRET_FILE, or neither".into(),
            );
        }
    };
    let site = std::env::var("SITE_URL").unwrap_or_else(|_| "https://tausvpn.net".into());
    Ok(Some(card::Card {
        stripe: Box::new(card::StripeHttp::new(key)),
        webhook_secret: hook.into_bytes(),
        site_url: card::parse_site_url(&site)?,
    }))
}

/// BTCPay: see `btcpay::all_or_none`. The URL and store id are plain settings, the API key
/// and webhook secret come from files.
fn crypto() -> Result<Option<btcpay::Crypto>, String> {
    let file = |var: &str| -> Result<Option<String>, String> {
        let Ok(path) = std::env::var(var) else {
            return Ok(None);
        };
        secrets::read_private(&PathBuf::from(path)).map(Some)
    };
    let parts = btcpay::all_or_none(
        std::env::var("BTCPAY_URL").ok(),
        std::env::var("BTCPAY_STORE_ID").ok(),
        file("BTCPAY_API_KEY_FILE")?,
        file("BTCPAY_WEBHOOK_SECRET_FILE")?,
    )?;
    let Some([url, store, key, hook]) = parts else {
        return Ok(None);
    };
    let site = std::env::var("SITE_URL").unwrap_or_else(|_| "https://tausvpn.net".into());
    Ok(Some(btcpay::Crypto {
        btcpay: Box::new(btcpay::BtcpayHttp::new(&url, &store, &key)),
        webhook_secret: hook.into_bytes(),
        site_url: card::parse_site_url(&site)?,
    }))
}

/// The signed exit list is on if both `EXITS_FILE` (public data) and `EXIT_LIST_KEY_FILE`
/// (a secret, separate from the ticket key) are set, off if neither is. `EXIT_LIST_PQ_KEY_FILE`
/// (ML-DSA-65, `keys generate-pq`) is optional during the rollout: without it the list has no
/// `sig_pq` and clients that embed post-quantum keys refuse it, which is logged once here.
fn exit_feed() -> Result<Option<exits::ExitFeed>, String> {
    match (
        std::env::var("EXITS_FILE"),
        std::env::var("EXIT_LIST_KEY_FILE"),
    ) {
        (Ok(file), Ok(key)) => {
            let key = cli::load_key(&PathBuf::from(key))
                .map_err(|e| format!("EXIT_LIST_KEY_FILE: {e}"))?;
            let pq = match std::env::var("EXIT_LIST_PQ_KEY_FILE") {
                Ok(p) => Some(
                    cli::load_pq_key(&PathBuf::from(p))
                        .map_err(|e| format!("EXIT_LIST_PQ_KEY_FILE: {e}"))?,
                ),
                Err(_) => {
                    eprintln!("exit list: no EXIT_LIST_PQ_KEY_FILE, serving Ed25519 signatures only");
                    None
                }
            };
            Ok(Some(exits::ExitFeed::new(file.into(), key, pq)))
        }
        (Err(_), Err(_)) => Ok(None),
        _ => Err("set both EXITS_FILE and EXIT_LIST_KEY_FILE, or neither".into()),
    }
}

fn pepper() -> Result<Vec<u8>, String> {
    let path = PathBuf::from(env("PEPPER_FILE")?);
    secrets::parse_pepper(&secrets::read_private(&path)?).map_err(|e| format!("PEPPER_FILE: {e}"))
}

/// `EXIT_IPS`: comma-separated addresses and CIDR ranges.
fn parse_exit_ips(s: &str) -> Result<Vec<Net>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().map_err(|e| format!("EXIT_IPS: {e}")))
        .collect()
}

/// A client-address header is only trustworthy if nobody but the proxy can reach us.
fn check_listen(listen: SocketAddr, header: Option<&HeaderName>) -> Result<(), String> {
    if header.is_some() && !listen.ip().is_loopback() {
        return Err(
            "CLIENT_IP_HEADER is set but LISTEN is not a loopback address: anyone who can reach \
             the service could forge the header. Bind to 127.0.0.1 or [::1]."
                .into(),
        );
    }
    Ok(())
}

/// `METRICS_LISTEN`: where `GET /metrics` is served. Default 127.0.0.1:9310, empty turns it off.
/// Loopback only: the metrics are for the Prometheus on this host.
fn metrics_listen() -> Result<Option<SocketAddr>, String> {
    let v = std::env::var("METRICS_LISTEN").unwrap_or_else(|_| "127.0.0.1:9310".into());
    parse_metrics_listen(&v)
}

fn parse_metrics_listen(v: &str) -> Result<Option<SocketAddr>, String> {
    if v.trim().is_empty() {
        return Ok(None);
    }
    match v.trim().parse::<SocketAddr>() {
        Ok(a) if a.ip().is_loopback() => Ok(Some(a)),
        _ => Err("METRICS_LISTEN must be a loopback host:port, or empty".into()),
    }
}

async fn run(cmd: Command) -> Result<(), String> {
    let db = async || {
        Postgres::connect(&env("DATABASE_URL")?)
            .await
            .map_err(|e| e.to_string())
    };
    match cmd {
        Command::GenerateKey { out } => {
            let path = out.ok_or(()).or_else(|()| env("SIGNING_KEY_FILE"))?;
            let public = cli::generate_key(&PathBuf::from(&path)).map_err(|e| e.to_string())?;
            println!("wrote {path}\npublic key (base64): {public}");
        }
        Command::GeneratePqKey { out } => {
            let path = out.ok_or(()).or_else(|()| env("EXIT_LIST_PQ_KEY_FILE"))?;
            let public = cli::generate_pq_key(&PathBuf::from(&path)).map_err(|e| e.to_string())?;
            println!("wrote {path}
public key (base64): {public}");
        }
        Command::ExitsCheck { file } => {
            let n = exits::check_file(&PathBuf::from(&file))?;
            println!("ok: {n} exits");
        }
        Command::Credit { days, method } => {
            let number = cli::read_number()?;
            let until = cli::credit(
                &db().await?,
                &pepper()?,
                &number,
                days,
                method,
                api::unix_now(),
            )
            .await?;
            println!("paid_until {until}");
        }
        Command::Debit { days } => {
            let number = cli::read_number()?;
            let until = cli::debit(&db().await?, &pepper()?, &number, days).await?;
            println!("paid_until {until}");
        }
        Command::DebitReference { reference } => {
            let until = cli::debit_reference(&db().await?, &reference).await?;
            println!("paid_until {until}");
        }
        Command::Prune => {
            let db = db().await?;
            let now = api::unix_now();
            let n = cli::prune(&db, now).await?;
            let c = cli::prune_checkouts(&db, now).await?;
            let r = cli::prune_references(&db, now).await?;
            println!("deleted {n} accounts and {c} pending checkouts, forgot {r} references");
        }
        Command::GenerateVouchers { days, count } => {
            let codes = cli::generate_vouchers(&db().await?, &pepper()?, days, count).await?;
            // The only time the codes exist in the clear.
            for c in codes {
                println!("{c}");
            }
        }
        Command::Serve => {
            if cfg!(not(unix)) {
                return Err(
                    "the account service runs on Linux only: it relies on Unix file \
                            ownership and permissions to protect its keys"
                        .into(),
                );
            }
            // reqwest (Stripe) needs a crypto provider; sqlx brings its own.
            let _ = rustls::crypto::ring::default_provider().install_default();
            let key = cli::load_key(&PathBuf::from(env("SIGNING_KEY_FILE")?))?;
            let listen: SocketAddr = std::env::var("LISTEN")
                .unwrap_or_else(|_| "127.0.0.1:8080".into())
                .parse()
                .map_err(|_| "LISTEN must be host:port")?;
            let ip_header = match std::env::var("CLIENT_IP_HEADER") {
                Ok(h) => Some(HeaderName::try_from(h).map_err(|_| "bad CLIENT_IP_HEADER")?),
                Err(_) => None,
            };
            check_listen(listen, ip_header.as_ref())?;
            let exits = match std::env::var("EXIT_IPS") {
                Ok(s) => parse_exit_ips(&s)?,
                Err(_) => Vec::new(),
            };
            let mut app = api::App::new(db().await?, pepper()?, key, ip_header);
            app.exits = exits;
            app.card = card()?;
            if app.card.is_none() {
                eprintln!("card payments not configured");
            }
            app.crypto = crypto()?;
            if app.crypto.is_none() {
                eprintln!("crypto payments not configured");
            }
            app.exit_list = exit_feed()?;
            if app.exit_list.is_none() {
                eprintln!("exit list not configured");
            }
            let metrics_listen = metrics_listen()?;
            let metrics = app.metrics.clone();
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|e| e.to_string())?;
            eprintln!("listening on {listen}");
            if metrics_listen.is_none() {
                metrics.disable_tags();
            }
            if let Some(addr) = metrics_listen {
                let l = tokio::net::TcpListener::bind(addr)
                    .await
                    .map_err(|e| format!("METRICS_LISTEN: {e}"))?;
                eprintln!("metrics on {addr}");
                let tick = metrics.clone();
                tokio::spawn(async move {
                    let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
                    loop {
                        every.tick().await;
                        tick.maintain(api::unix_now());
                    }
                });
                tokio::spawn(async move {
                    if let Err(e) = axum::serve(l, metrics::router(metrics)).await {
                        eprintln!("metrics listener stopped: {e}");
                    }
                });
            }
            axum::serve(
                listener,
                api::router(Arc::new(app)).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match cli::parse(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}\n{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };
    match run(cmd).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn header_needs_loopback() {
        let h = HeaderName::from_static("x-real-ip");
        assert!(check_listen(addr("127.0.0.1:8080"), Some(&h)).is_ok());
        assert!(check_listen(addr("[::1]:8080"), Some(&h)).is_ok());
        assert!(check_listen(addr("0.0.0.0:8080"), Some(&h)).is_err());
        assert!(check_listen(addr("10.0.0.5:8080"), Some(&h)).is_err());
        assert!(check_listen(addr("[::]:8080"), Some(&h)).is_err());
        // Without the header any address is fine.
        assert!(check_listen(addr("0.0.0.0:8080"), None).is_ok());
    }

    #[test]
    fn metrics_listener_is_loopback_or_off() {
        assert_eq!(parse_metrics_listen("").unwrap(), None);
        assert_eq!(
            parse_metrics_listen("127.0.0.1:9310").unwrap(),
            Some(addr("127.0.0.1:9310"))
        );
        assert!(parse_metrics_listen("[::1]:9310").is_ok());
        assert!(parse_metrics_listen("0.0.0.0:9310").is_err());
        assert!(parse_metrics_listen("nope").is_err());
    }

    #[test]
    fn exit_ips() {
        let nets = parse_exit_ips("203.0.113.7, 198.51.100.0/24 ,2001:db8::/48,").unwrap();
        assert_eq!(nets.len(), 3);
        assert!(nets[1].contains("198.51.100.9".parse().unwrap()));
        assert_eq!(parse_exit_ips("").unwrap(), vec![]);
        assert!(parse_exit_ips("203.0.113.7, nope").is_err());
        assert!(parse_exit_ips("1.2.3.4/40").is_err());
    }
}
