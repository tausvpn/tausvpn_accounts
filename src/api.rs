//! The HTTP API. Wire types live in `taus_library::api`.
//!
//! Nothing here logs account numbers, voucher codes, tickets or addresses.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, MatchedPath, Request, State},
    http::{
        HeaderMap, HeaderName, StatusCode,
        header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE},
        request::Parts,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use taus_library::{
    api::{
        AccountCreated, AccountStatus, ApiError, CheckoutRequest, CheckoutUrl, PlanInfo,
        RedeemVoucher, TicketIssued, TicketRequest,
    },
    ticket::{self, Ticket},
};

use crate::{
    btcpay::{self, Crypto},
    card::{self, Card},
    codes,
    exits::ExitFeed,
    limit::{Bucket, IpLimiter, Limiter, Net},
    metrics::{Kind, Limit, Metrics},
    store::{Account, Checkout, Method, Store},
};

use ed25519_dalek::SigningKey;

const HOUR: Duration = Duration::from_secs(3600);
const HOUR_SECS: u64 = 3600;

/// How long a ticket lives, at most. Exits accept this plus a little clock skew.
pub const TICKET_LIFETIME: u64 = 12 * HOUR_SECS;
/// A ticket to renew may have expired up to this long ago (a laptop that slept).
const RENEW_GRACE: u64 = HOUR_SECS;
/// At most one renewal per ticket id in this time.
const RENEW_EVERY: Duration = Duration::from_secs(30 * 60);
/// New tickets per account: a burst of this many, refilled one per `TICKET_REFILL`. A client
/// reuses its ticket for its 12 hours, so an honest user mints a few a day at most; this only
/// stops a script minting tickets in bulk (48 a day sustained) to share one account widely.
///
/// Sized for 0.3.0 clients, which mint on every connect. Lower it (say 10 per hour) once they are gone.
const TICKET_BURST: u32 = 20;
const TICKET_REFILL: Duration = Duration::from_secs(30 * 60);
/// Renewals per account: a burst of this many, refilled one per `RENEW_REFILL` (10 per 12 hours).
/// Bounds how many tickets one account can keep alive by renewing.
const RENEW_BURST: u32 = 10;
const RENEW_REFILL: Duration = Duration::from_secs(72 * 60);
/// Failed attempts per hour and client (IPv6 layers get more, see `IpLimiter`).
const FAILURES_PER_HOUR: u32 = 10;
/// Failed attempts per hour for one exit address, which every user connected through it shares.
const EXIT_FAILURES_PER_HOUR: u32 = 500;
const CREATIONS_PER_HOUR: u32 = 10;
/// New checkouts (card or crypto) per account: a burst of this many, refilled one per `CHECKOUT_REFILL`.
const CHECKOUT_BURST: u32 = 10;
const CHECKOUT_REFILL: Duration = Duration::from_secs(10 * 60);
/// Stripe events are a few KiB; everything else here is tiny.
const WEBHOOK_BODY_LIMIT: usize = 64 * 1024;

pub struct App<S> {
    pub store: S,
    pub pepper: Vec<u8>,
    pub key: SigningKey,
    /// Header that carries the client address. The reverse proxy must overwrite it.
    /// If set, requests without a valid one are refused.
    pub ip_header: Option<HeaderName>,
    /// Our own exits. Their users share one address, so they get a bigger failure budget.
    pub exits: Vec<Net>,
    pub now: fn() -> u64,
    /// `None` if the Stripe secrets are not configured: the card endpoints answer 503.
    pub card: Option<Card>,
    /// `None` if BTCPay is not configured: the crypto endpoints answer 503.
    pub crypto: Option<Crypto>,
    /// `None` if the exit list is not configured: `GET /v1/exits` answers 503.
    pub exit_list: Option<ExitFeed>,
    /// Totals for `GET /metrics` on its own listener; see `metrics`.
    pub metrics: Arc<Metrics>,
    /// Every attempt to present an account number or voucher is counted up front and
    /// given back on success, so concurrent guesses can't slip past a check.
    failures: IpLimiter,
    exit_failures: Limiter<IpAddr>,
    creations: IpLimiter,
    tickets: Bucket<i64>,
    checkouts: Bucket<i64>,
    renewals: Limiter<[u8; 16]>,
    renewal_budget: Bucket<i64>,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<S: Store> App<S> {
    pub fn new(store: S, pepper: Vec<u8>, key: SigningKey, ip_header: Option<HeaderName>) -> Self {
        Self {
            store,
            pepper,
            key,
            ip_header,
            exits: Vec::new(),
            now: unix_now,
            card: None,
            crypto: None,
            exit_list: None,
            metrics: Arc::default(),
            failures: IpLimiter::new(FAILURES_PER_HOUR, HOUR),
            exit_failures: Limiter::new(EXIT_FAILURES_PER_HOUR, HOUR),
            creations: IpLimiter::new(CREATIONS_PER_HOUR, HOUR),
            tickets: Bucket::new(TICKET_BURST, TICKET_REFILL),
            checkouts: Bucket::new(CHECKOUT_BURST, CHECKOUT_REFILL),
            renewals: Limiter::new(1, RENEW_EVERY),
            renewal_budget: Bucket::new(RENEW_BURST, RENEW_REFILL),
        }
    }

    /// Counts an attempt that may be a guess. False if `ip` is over its budget.
    fn attempt(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if self.exits.iter().any(|n| n.contains(ip)) {
            self.exit_failures.try_acquire(ip, now)
        } else {
            self.failures.try_acquire(ip, now)
        }
    }

    /// Counts a refusal by `limit` and passes `err` on.
    fn limited(&self, limit: Limit, err: ApiErr) -> ApiErr {
        self.metrics.rate_limited(limit);
        err
    }

    /// Counts a failed request and remembers its source (see `metrics::Sources`).
    fn failed(&self, kind: Kind, ip: Option<IpAddr>) {
        self.metrics.auth_failure(kind, ip, (self.now)());
    }

    /// Gives back an attempt that turned out fine.
    fn refund(&self, ip: IpAddr) {
        let now = Instant::now();
        if self.exits.iter().any(|n| n.contains(ip)) {
            self.exit_failures.refund(&ip, now);
        } else {
            self.failures.refund(ip, now);
        }
    }
}

pub fn router<S: Store>(app: Arc<App<S>>) -> Router {
    Router::new()
        .route("/v1/accounts", post(create_account))
        .route("/v1/accounts/me", get(status))
        .route("/v1/tickets", post(issue_ticket))
        .route("/v1/vouchers/redeem", post(redeem))
        .route("/v1/plans", get(plans))
        .route("/v1/version", get(version))
        .route("/v1/exits", get(exits))
        .route("/v1/checkout/card", post(checkout_card))
        // The signature covers the raw body, so this handler takes the bytes unparsed. The
        // route's own limit overrides the global one below.
        .route(
            "/v1/webhooks/stripe",
            post(stripe_webhook).layer(DefaultBodyLimit::max(WEBHOOK_BODY_LIMIT)),
        )
        .route("/v1/checkout/crypto", post(checkout_crypto))
        .route(
            "/v1/webhooks/btcpay",
            post(btcpay_webhook).layer(DefaultBodyLimit::max(WEBHOOK_BODY_LIMIT)),
        )
        .layer(DefaultBodyLimit::max(1024))
        .layer(middleware::from_fn_with_state(app.metrics.clone(), measure))
        .with_state(app)
}

/// Counts every response by route template (never the raw path, which could carry anything)
/// and times it. Requests no route matched all count as "unmatched".
async fn measure(State(m): State<Arc<Metrics>>, req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    let start = Instant::now();
    let res = next.run(req).await;
    m.request(
        route.as_deref().unwrap_or("unmatched"),
        res.status().as_u16(),
        start.elapsed(),
    );
    res
}

pub struct ApiErr(StatusCode, &'static str);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(ApiError {
                error: self.1.into(),
            }),
        )
            .into_response()
    }
}

const UNAUTHORISED: ApiErr = ApiErr(StatusCode::UNAUTHORIZED, "unauthorised");
const TOO_MANY: ApiErr = ApiErr(
    StatusCode::TOO_MANY_REQUESTS,
    "too many attempts, try later",
);
/// The new-ticket budget only, so the client can say so. Reached only with a valid account
/// number, so it tells a guesser nothing.
const TOO_MANY_TICKETS: ApiErr = ApiErr(StatusCode::TOO_MANY_REQUESTS, "tickets");
const BAD_CLIENT: ApiErr = ApiErr(StatusCode::BAD_REQUEST, "bad client address");
const BAD_BODY: ApiErr = ApiErr(StatusCode::BAD_REQUEST, "bad request body");
const BAD_TICKET: ApiErr = ApiErr(StatusCode::UNAUTHORIZED, "invalid ticket");
const NO_CARD: ApiErr = ApiErr(
    StatusCode::SERVICE_UNAVAILABLE,
    "card payments not configured",
);
const NO_CRYPTO: ApiErr = ApiErr(
    StatusCode::SERVICE_UNAVAILABLE,
    "crypto payments not configured",
);
const NO_EXITS: ApiErr = ApiErr(StatusCode::SERVICE_UNAVAILABLE, "exit list not available");
const BAD_SIGNATURE: ApiErr = ApiErr(StatusCode::BAD_REQUEST, "bad signature");
const UNPAID: ApiErr = ApiErr(StatusCode::PAYMENT_REQUIRED, "no time left on this account");

/// Responses that carry a number or a ticket must not be kept by any cache.
const NO_STORE: [(HeaderName, &str); 1] = [(CACHE_CONTROL, "no-store")];

/// Only the error text is logged: store errors carry no request data.
fn internal(e: impl std::fmt::Display) -> ApiErr {
    eprintln!("store error: {e}");
    ApiErr(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// A store error while handling a payment: the provider's id (not ours, no account data) lets
/// the operator find the payment.
fn internal_for(id: &str, e: impl std::fmt::Display) -> ApiErr {
    eprintln!("store error on {id}: {e}");
    ApiErr(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// What to log when a payment completes nothing: it was credited before (a repeated delivery)
/// or it matches no pending checkout and the operator has to deal with it.
fn unclaimed_message(id: &str, credited: bool) -> String {
    if credited {
        format!("already credited {id}")
    } else {
        format!("UNMATCHED payment {id}: credit or refund manually")
    }
}

async fn log_unclaimed<S: Store>(store: &S, id: &str) -> Result<(), ApiErr> {
    let credited = store
        .credit_exists(id)
        .await
        .map_err(|e| internal_for(id, e))?;
    eprintln!("{}", unclaimed_message(id, credited));
    Ok(())
}

/// A provider id from a signed event: the right prefix and nothing but word characters, so it
/// is safe to log.
fn stripe_id<'a>(v: &'a serde_json::Value, prefix: &str) -> Option<&'a str> {
    v.as_str().filter(|id| {
        id.starts_with(prefix)
            && id.len() <= 255
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// The caller's address, for rate limiting only.
struct Client(IpAddr);

impl<S: Store> FromRequestParts<Arc<App<S>>> for Client {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App<S>>) -> Result<Self, ApiErr> {
        let ip = match &app.ip_header {
            // The proxy overwrites this header with the address it saw, so the whole value is
            // one address. Anything else means the proxy is misconfigured or bypassed: refuse,
            // rather than fall back to the proxy's own address and merge all clients into one.
            Some(h) => {
                let mut values = parts.headers.get_all(h).iter();
                match (values.next(), values.next()) {
                    (Some(v), None) => v.to_str().ok().and_then(|v| v.parse::<IpAddr>().ok()),
                    _ => None,
                }
                .ok_or(BAD_CLIENT)?
            }
            // No address at all lands in one shared bucket, which fails closed.
            None => parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map_or(IpAddr::from([0; 4]), |c| c.0.ip()),
        };
        Ok(Self(ip.to_canonical()))
    }
}

/// `Authorization: Account <number>`, checked against the store.
struct Authed(Account);

impl<S: Store> FromRequestParts<Arc<App<S>>> for Authed {
    type Rejection = ApiErr;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App<S>>) -> Result<Self, ApiErr> {
        let Client(ip) = Client::from_request_parts(parts, app).await?;
        // Counted before the lookup, refunded if it succeeds.
        if !app.attempt(ip) {
            return Err(app.limited(Limit::Failures, TOO_MANY));
        }
        let number = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Account "))
            .and_then(codes::normalize_number);
        let account = match number {
            Some(n) => app
                .store
                .find_account(&codes::hash_number(&app.pepper, &n))
                .await
                .map_err(|e| {
                    app.refund(ip);
                    internal(e)
                })?,
            None => None,
        };
        let Some(account) = account else {
            app.failed(Kind::Account, Some(ip));
            return Err(UNAUTHORISED);
        };
        app.refund(ip);
        Ok(Self(account))
    }
}

async fn create_account<S: Store>(
    State(app): State<Arc<App<S>>>,
    Client(ip): Client,
) -> Result<
    (
        StatusCode,
        [(HeaderName, &'static str); 1],
        Json<AccountCreated>,
    ),
    ApiErr,
> {
    // Every creation counts, successful or not: that is what is being limited.
    if !app.creations.try_acquire(ip, Instant::now()) {
        return Err(app.limited(Limit::Creations, TOO_MANY));
    }
    // A collision has probability ~accounts/10^20; retrying is for form's sake.
    for _ in 0..3 {
        let number = codes::new_number();
        let hash = codes::hash_number(&app.pepper, &number);
        match app.store.create_account(hash, (app.now)()).await {
            Ok(true) => {
                app.metrics.account_created();
                return Ok((
                    StatusCode::CREATED,
                    NO_STORE,
                    Json(AccountCreated { number }),
                ));
            }
            Ok(false) => {}
            Err(e) => {
                app.creations.refund(ip, Instant::now());
                return Err(internal(e));
            }
        }
    }
    app.creations.refund(ip, Instant::now());
    Err(internal("account number collision"))
}

async fn status(Authed(account): Authed) -> Json<AccountStatus> {
    Json(AccountStatus {
        paid_until: account.paid_until,
    })
}

/// When a ticket issued at `now` expires: `TICKET_LIFETIME` ahead rounded down to the
/// hour (so expiries don't tell when in the hour a client connected), but never past `paid_until`.
fn ticket_expiry(now: u64, paid_until: u64) -> u64 {
    ((now + TICKET_LIFETIME) / HOUR_SECS * HOUR_SECS).min(paid_until)
}

async fn issue_ticket<S: Store>(
    State(app): State<Arc<App<S>>>,
    Client(ip): Client,
    Authed(account): Authed,
    body: Bytes,
) -> Result<([(HeaderName, &'static str); 1], Json<TicketIssued>), ApiErr> {
    let req: TicketRequest = if body.is_empty() {
        TicketRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| BAD_BODY)?
    };
    let now = (app.now)();
    let renewing = req.renew.is_some();
    let id = match req.renew {
        Some(old) => {
            // Only tickets this service signed, expired by at most `RENEW_GRACE`, and not
            // longer-lived than it ever issues.
            let keys = [app.key.verifying_key()];
            let old = ticket::verify(
                &old,
                &keys,
                now.saturating_sub(RENEW_GRACE),
                TICKET_LIFETIME + RENEW_GRACE,
            )
            .map_err(|_| {
                app.failed(Kind::Renew, Some(ip));
                BAD_TICKET
            })?;
            if account.paid_until <= now {
                return Err(UNPAID);
            }
            if !app.renewals.try_acquire(old.id, Instant::now()) {
                return Err(app.limited(Limit::Renewals, TOO_MANY));
            }
            if !app.renewal_budget.take(account.id, Instant::now()) {
                return Err(app.limited(Limit::RenewalBudget, TOO_MANY_TICKETS));
            }
            old.id
        }
        None => {
            if account.paid_until <= now {
                return Err(UNPAID);
            }
            if !app.tickets.take(account.id, Instant::now()) {
                return Err(app.limited(Limit::Tickets, TOO_MANY_TICKETS));
            }
            codes::new_id()
        }
    };
    let expires = ticket_expiry(now, account.paid_until);
    let ticket = ticket::sign(&app.key, &Ticket { id, expires });
    app.metrics.ticket(renewing);
    Ok((NO_STORE, Json(TicketIssued { ticket, expires })))
}

async fn redeem<S: Store>(
    State(app): State<Arc<App<S>>>,
    Client(ip): Client,
    Authed(account): Authed,
    Json(req): Json<RedeemVoucher>,
) -> Result<Json<AccountStatus>, ApiErr> {
    // Counted before the lookup, refunded if the voucher exists.
    if !app.attempt(ip) {
        return Err(app.limited(Limit::Failures, TOO_MANY));
    }
    let hash = codes::normalize_voucher(&req.code).map(|c| codes::hash_voucher(&app.pepper, &c));
    let paid_until = match hash {
        Some(h) => app
            .store
            .redeem(&h, account.id, (app.now)())
            .await
            .map_err(|e| {
                app.refund(ip);
                internal(e)
            })?,
        None => None,
    };
    match paid_until {
        Some((paid_until, days)) => {
            app.refund(ip);
            app.metrics.credited(Method::Voucher, days);
            Ok(Json(AccountStatus { paid_until }))
        }
        None => {
            app.failed(Kind::Voucher, Some(ip));
            Err(ApiErr(StatusCode::NOT_FOUND, "unknown or used voucher"))
        }
    }
}

/// The plan table. Public: the site and the client show it.
async fn plans() -> ([(HeaderName, &'static str); 1], Json<Vec<PlanInfo>>) {
    (
        [(CACHE_CONTROL, "public, max-age=3600")],
        Json(card::PLANS.iter().map(card::Plan::info).collect()),
    )
}

/// What this build is, so a deploy can be checked from outside. The commit comes from
/// `TAUS_COMMIT` at build time (set by the build).
const COMMIT: &str = match option_env!("TAUS_COMMIT") {
    Some(c) => c,
    None => "unknown",
};

async fn version() -> ([(HeaderName, &'static str); 1], Json<serde_json::Value>) {
    (
        [(CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "version": env!("CARGO_PKG_VERSION"), "commit": COMMIT })),
    )
}

/// The signed exit list. Public: the client finds exits with it, the site could show them.
async fn exits<S: Store>(State(app): State<Arc<App<S>>>) -> Result<Response, ApiErr> {
    let feed = app.exit_list.as_ref().ok_or(NO_EXITS)?;
    // The feed logs a broken file itself, at most once a minute.
    let envelope = feed.envelope((app.now)()).map_err(|_| NO_EXITS)?;
    Ok((
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "public, max-age=300"),
        ],
        envelope,
    )
        .into_response())
}

/// The start of every checkout: the plan, the per-account limit, and the one-time reference
/// the provider gets instead of an account number.
fn begin_checkout<S: Store>(
    app: &App<S>,
    account: &Account,
    plan: &str,
) -> Result<(&'static card::Plan, String), ApiErr> {
    let plan = card::plan(plan).ok_or(ApiErr(StatusCode::BAD_REQUEST, "unknown plan"))?;
    if !app.checkouts.take(account.id, Instant::now()) {
        return Err(app.limited(Limit::Checkouts, TOO_MANY));
    }
    Ok((plan, card::hex(&codes::new_id())))
}

/// The end of every checkout: stores what the provider made, bound to its id, and answers with
/// its URL. The buyer can't pay before getting the URL, so no webhook can arrive before the row.
async fn finish_checkout<S: Store>(
    app: &App<S>,
    account: &Account,
    method: Method,
    plan: &card::Plan,
    reference: &str,
    created: card::Created,
) -> Result<([(HeaderName, &'static str); 1], Json<CheckoutUrl>), ApiErr> {
    let c = Checkout {
        reference,
        provider_id: &created.id,
        method,
        account: account.id,
        plan: plan.id,
        days: plan.days(),
        usd_cents: plan.usd_cents(),
    };
    app.store
        .add_checkout(&c, (app.now)())
        .await
        .map_err(|e| internal_for(&created.id, e))?;
    Ok((NO_STORE, Json(CheckoutUrl { url: created.url })))
}

async fn checkout_card<S: Store>(
    State(app): State<Arc<App<S>>>,
    Authed(account): Authed,
    Json(req): Json<CheckoutRequest>,
) -> Result<([(HeaderName, &'static str); 1], Json<CheckoutUrl>), ApiErr> {
    let card = app.card.as_ref().ok_or(NO_CARD)?;
    let (plan, reference) = begin_checkout(&app, &account, &req.plan)?;
    let form = card::session_form(plan, &reference, &card.site_url, (app.now)());
    let created = card
        .stripe
        .create_session(&form, &reference)
        .await
        .map_err(|e| {
            eprintln!("stripe: {e}");
            ApiErr(StatusCode::BAD_GATEWAY, "payment provider unavailable")
        })?;
    finish_checkout(&app, &account, Method::Card, plan, &reference, created).await
}

/// Stripe calls this. Only a body with a valid signature is looked at. Anything that is not
/// a failure on our side answers 200, so Stripe doesn't retry what it can't fix.
async fn stripe_webhook<S: Store>(
    State(app): State<Arc<App<S>>>,
    client: Result<Client, ApiErr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiErr> {
    let card = app.card.as_ref().ok_or(NO_CARD)?;
    let signed = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| card::verify_signature(&card.webhook_secret, h, &body, (app.now)()));
    if !signed {
        app.failed(Kind::WebhookStripe, client.ok().map(|c| c.0));
        return Err(BAD_SIGNATURE);
    }
    let event: serde_json::Value = serde_json::from_slice(&body).map_err(|_| BAD_BODY)?;
    let object = &event["data"]["object"];
    match event["type"].as_str() {
        Some("checkout.session.completed") => {
            if object["payment_status"].as_str() != Some("paid") {
                return Ok(StatusCode::OK);
            }
            // The session id binds the event to the checkout we created; the payment intent
            // is what a refund or chargeback will name, so that is the credit reference.
            let (Some(reference), Some(id), Some(intent)) = (
                object["client_reference_id"].as_str(),
                stripe_id(&object["id"], "cs_"),
                stripe_id(&object["payment_intent"], "pi_"),
            ) else {
                eprintln!("paid checkout without a reference, session id or payment intent");
                return Ok(StatusCode::OK);
            };
            let cents = (object["currency"].as_str() == Some("usd"))
                .then(|| object["amount_total"].as_u64())
                .flatten()
                .and_then(|a| u32::try_from(a).ok());
            let Some(cents) = cents else {
                eprintln!(
                    "{} (not USD, or no amount)",
                    unclaimed_message(intent, false)
                );
                return Ok(StatusCode::OK);
            };
            let done = app
                .store
                .complete_checkout(reference, Method::Card, id, cents, intent, (app.now)())
                .await
                .map_err(|e| internal_for(id, e))?;
            match done {
                Some((_, days)) => app.metrics.credited(Method::Card, days),
                None => log_unclaimed(&app.store, intent).await?,
            }
        }
        // Not automatic: the admin runs `debit --reference`.
        Some(kind @ ("charge.refunded" | "charge.dispute.created")) => {
            match stripe_id(&object["payment_intent"], "pi_") {
                Some(pi) => {
                    eprintln!("{kind} for {pi}: debit manually with `debit --reference {pi}`")
                }
                None => eprintln!("{kind} without a payment intent"),
            }
        }
        _ => {}
    }
    Ok(StatusCode::OK)
}

async fn checkout_crypto<S: Store>(
    State(app): State<Arc<App<S>>>,
    Authed(account): Authed,
    Json(req): Json<CheckoutRequest>,
) -> Result<([(HeaderName, &'static str); 1], Json<CheckoutUrl>), ApiErr> {
    let crypto = app.crypto.as_ref().ok_or(NO_CRYPTO)?;
    let (plan, reference) = begin_checkout(&app, &account, &req.plan)?;
    let body = btcpay::invoice_request(plan, &reference, &crypto.site_url);
    let created = crypto.btcpay.create_invoice(&body).await.map_err(|e| {
        eprintln!("btcpay: {e}");
        ApiErr(StatusCode::BAD_GATEWAY, "payment provider unavailable")
    })?;
    finish_checkout(&app, &account, Method::Crypto, plan, &reference, created).await
}

/// BTCPay calls this. Only a body with a valid signature is looked at. The event only names
/// the invoice: before crediting, the invoice is fetched with the API key and must be `Settled`,
/// in USD, for the stored amount and carry the stored order id. Events that are not
/// `InvoiceSettled` credit nothing: some are logged for the operator.
async fn btcpay_webhook<S: Store>(
    State(app): State<Arc<App<S>>>,
    client: Result<Client, ApiErr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiErr> {
    let crypto = app.crypto.as_ref().ok_or(NO_CRYPTO)?;
    let signed = headers
        .get("btcpay-sig")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| btcpay::verify_signature(&crypto.webhook_secret, h, &body));
    if !signed {
        app.failed(Kind::WebhookBtcpay, client.ok().map(|c| c.0));
        return Err(BAD_SIGNATURE);
    }
    let event: serde_json::Value = serde_json::from_slice(&body).map_err(|_| BAD_BODY)?;
    let kind = event["type"].as_str().unwrap_or_default();
    if !["InvoiceSettled", "InvoiceExpired", "InvoiceReceivedPayment"].contains(&kind) {
        return Ok(StatusCode::OK);
    }
    let Some(invoice) = event["invoiceId"].as_str().filter(|id| btcpay::is_id(id)) else {
        eprintln!("{kind} without a usable invoice id");
        return Ok(StatusCode::OK);
    };
    match kind {
        "InvoiceExpired" => {
            let flag = |k: &str| event[k].as_bool() == Some(true);
            if flag("partiallyPaid") || flag("afterExpiration") {
                eprintln!(
                    "invoice {invoice} expired with a partial or late payment: handle manually"
                );
            }
        }
        "InvoiceReceivedPayment" => {
            if !app
                .store
                .has_pending(invoice)
                .await
                .map_err(|e| internal_for(invoice, e))?
            {
                eprintln!("payment on invoice {invoice} with nothing pending: handle manually");
            }
        }
        _ => settle(&app, crypto, invoice).await?,
    }
    Ok(StatusCode::OK)
}

async fn settle<S: Store>(app: &App<S>, crypto: &Crypto, invoice: &str) -> Result<(), ApiErr> {
    let inv = crypto.btcpay.invoice(invoice).await.map_err(|e| {
        // 502, so BTCPay can deliver again later.
        eprintln!("btcpay: {e} (invoice {invoice})");
        ApiErr(StatusCode::BAD_GATEWAY, "payment provider unavailable")
    })?;
    let (Some(cents), Some(reference)) = (inv.settled_usd_cents(), inv.order_id.as_deref()) else {
        eprintln!(
            "invoice {invoice} is not a settled USD invoice with an order id (status {:?}): not credited",
            inv.status
        );
        return Ok(());
    };
    let done = app
        .store
        .complete_checkout(
            reference,
            Method::Crypto,
            invoice,
            cents,
            invoice,
            (app.now)(),
        )
        .await
        .map_err(|e| internal_for(invoice, e))?;
    match done {
        Some((_, days)) => app.metrics.credited(Method::Crypto, days),
        None => log_unclaimed(&app.store, invoice).await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{DAY, Memory, Method};
    use axum::{
        body::Body,
        http::{HeaderMap, Request},
    };
    use tower::ServiceExt;

    /// 20:00:34 UTC on day 10, so that rounding to midnight and to the hour both show.
    const NOW: u64 = 10 * DAY + 20 * HOUR_SECS + 1234;
    /// What a full ticket issued at `NOW` expires: `NOW + 12 h` rounded down to the hour.
    const FULL_EXPIRY: u64 = 11 * DAY + 8 * HOUR_SECS;
    const PEPPER: &[u8] = b"test pepper";
    const PROXY: [u8; 4] = [127, 0, 0, 1];

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[3; 32])
    }

    fn app_with(f: impl FnOnce(&mut App<Memory>)) -> Arc<App<Memory>> {
        let mut app = App::new(Memory::default(), PEPPER.to_vec(), key(), None);
        app.now = || NOW;
        f(&mut app);
        Arc::new(app)
    }

    fn app() -> Arc<App<Memory>> {
        app_with(|_| {})
    }

    /// An app that takes the client address from `X-Real-IP`.
    fn proxied() -> Arc<App<Memory>> {
        app_with(|a| a.ip_header = Some(HeaderName::from_static("x-real-ip")))
    }

    async fn request(
        app: &Arc<App<Memory>>,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &str,
        peer: [u8; 4],
        real_ip: &[&str],
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(a) = auth {
            req = req.header(AUTHORIZATION, a);
        }
        for v in real_ip {
            req = req.header("x-real-ip", *v);
        }
        let mut req = req
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((peer, 1234))));
        let res = router(app.clone()).oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or_default(),
        )
    }

    /// A request from `ip` (the peer address, for an app without `ip_header`).
    async fn call(
        app: &Arc<App<Memory>>,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &str,
        ip: [u8; 4],
    ) -> (StatusCode, serde_json::Value) {
        let (s, _, j) = request(app, method, path, auth, body, ip, &[]).await;
        (s, j)
    }

    /// A request through the proxy, which says the client is `real_ip`.
    async fn via_proxy(app: &Arc<App<Memory>>, auth: Option<&str>, real_ip: &str) -> StatusCode {
        request(app, "GET", "/v1/accounts/me", auth, "", PROXY, &[real_ip])
            .await
            .0
    }

    /// Creates an account through the API and returns its `Authorization` value.
    async fn account(app: &Arc<App<Memory>>) -> String {
        // The header is ignored by an app that doesn't use one.
        let (s, _, j) = request(
            app,
            "POST",
            "/v1/accounts",
            None,
            "",
            [1, 1, 1, 1],
            &["1.1.1.1"],
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        format!("Account {}", j["number"].as_str().unwrap())
    }

    async fn credit(app: &Arc<App<Memory>>, auth: &str, days: u32, at: u64) {
        let n = codes::normalize_number(auth.strip_prefix("Account ").unwrap()).unwrap();
        let id = app
            .store
            .find_account(&codes::hash_number(PEPPER, &n))
            .await
            .unwrap()
            .unwrap()
            .id;
        app.store.credit(id, days, Method::Cash, at).await.unwrap();
    }

    /// A paid account's `Authorization` value.
    async fn paid(app: &Arc<App<Memory>>) -> String {
        let auth = account(app).await;
        credit(app, &auth, 30, NOW).await;
        auth
    }

    fn verified(app: &App<Memory>, j: &serde_json::Value) -> Ticket {
        let keys = [app.key.verifying_key()];
        ticket::verify(j["ticket"].as_str().unwrap(), &keys, NOW, TICKET_LIFETIME).unwrap()
    }

    async fn new_ticket(app: &Arc<App<Memory>>, auth: &str) -> (StatusCode, serde_json::Value) {
        call(app, "POST", "/v1/tickets", Some(auth), "", [1, 1, 1, 1]).await
    }

    async fn renew(
        app: &Arc<App<Memory>>,
        auth: &str,
        old: &str,
    ) -> (StatusCode, serde_json::Value) {
        let body = format!(r#"{{"renew":"{old}"}}"#);
        call(app, "POST", "/v1/tickets", Some(auth), &body, [1, 1, 1, 1]).await
    }

    /// A ticket signed by the service key with an id and expiry of our choosing.
    fn signed(key: &SigningKey, id: u8, expires: u64) -> String {
        ticket::sign(
            key,
            &Ticket {
                id: [id; 16],
                expires,
            },
        )
    }

    #[tokio::test]
    async fn create_and_status() {
        let app = app();
        let (s, h, j) = request(&app, "POST", "/v1/accounts", None, "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::CREATED);
        assert_eq!(h[CACHE_CONTROL], "no-store");
        let number = j["number"].as_str().unwrap();
        assert_eq!(number.len(), 20);
        assert!(codes::normalize_number(number).is_some());
        let auth = format!("Account {number}");
        let (s, j) = call(&app, "GET", "/v1/accounts/me", Some(&auth), "", PROXY).await;
        assert_eq!((s, j["paid_until"].as_u64()), (StatusCode::OK, Some(0)));
    }

    #[tokio::test]
    async fn bad_auth() {
        let app = app();
        account(&app).await;
        for auth in [
            None,
            Some("Account 00000000000000000000"),
            Some("Account 0000000000000000"),
            Some("Account nope"),
            Some("Bearer x"),
        ] {
            let (s, _) = call(&app, "GET", "/v1/accounts/me", auth, "", [2, 2, 2, 2]).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{auth:?}");
        }
    }

    #[tokio::test]
    async fn ticket_needs_time() {
        let app = app();
        let auth = account(&app).await;
        let (s, _) = new_ticket(&app, &auth).await;
        assert_eq!(s, StatusCode::PAYMENT_REQUIRED);
        credit(&app, &auth, 30, NOW).await;
        let (s, h, j) = request(&app, "POST", "/v1/tickets", Some(&auth), "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h[CACHE_CONTROL], "no-store");
        let t = verified(&app, &j);
        assert_eq!(t.expires, FULL_EXPIRY);
        assert_eq!(t.expires % HOUR_SECS, 0);
        assert!(t.expires > NOW + 11 * HOUR_SECS && t.expires <= NOW + TICKET_LIFETIME);
        assert_eq!(j["expires"].as_u64(), Some(t.expires));
    }

    #[test]
    fn expiry_rounds_down_and_caps() {
        assert_eq!(ticket_expiry(NOW, u64::MAX), FULL_EXPIRY);
        assert_eq!(ticket_expiry(12 * HOUR_SECS, u64::MAX), 24 * HOUR_SECS);
        assert_eq!(ticket_expiry(NOW, 11 * DAY), 11 * DAY);
    }

    #[tokio::test]
    async fn ticket_is_capped_at_paid_until() {
        let app = app();
        let auth = account(&app).await;
        // Credited a day ago: one day's credit runs to the midnight 3 h 59 min from now.
        credit(&app, &auth, 1, NOW - DAY).await;
        let (s, j) = new_ticket(&app, &auth).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(verified(&app, &j).expires, 11 * DAY);
    }

    #[tokio::test]
    async fn new_tickets_use_a_token_bucket() {
        let app = app();
        let auth = paid(&app).await;
        let mut ids = Vec::new();
        for _ in 0..TICKET_BURST {
            let (s, j) = new_ticket(&app, &auth).await;
            assert_eq!(s, StatusCode::OK);
            ids.push(verified(&app, &j).id);
        }
        ids.sort();
        ids.dedup();
        assert_eq!(
            ids.len(),
            TICKET_BURST as usize,
            "every ticket has its own id"
        );
        let (s, j) = new_ticket(&app, &auth).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            j["error"], "tickets",
            "the budget is told apart from failed guesses"
        );
        // Another account has its own bucket.
        let other = paid(&app).await;
        assert_eq!(new_ticket(&app, &other).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn empty_and_empty_object_bodies_both_issue() {
        let app = app();
        let auth = paid(&app).await;
        for body in ["", "{}", r#"{"renew":null}"#] {
            let (s, _) = call(&app, "POST", "/v1/tickets", Some(&auth), body, PROXY).await;
            assert_eq!(s, StatusCode::OK, "{body:?}");
        }
        for body in ["nope", r#"{"renew":5}"#] {
            let (s, _) = call(&app, "POST", "/v1/tickets", Some(&auth), body, PROXY).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{body:?}");
        }
    }

    #[tokio::test]
    async fn renewal_keeps_the_id_and_extends() {
        let app = app();
        let auth = paid(&app).await;
        let old = signed(&key(), 7, NOW + 600);
        let (s, j) = renew(&app, &auth, &old).await;
        assert_eq!(s, StatusCode::OK);
        let t = verified(&app, &j);
        assert_eq!(t.id, [7; 16]);
        assert_eq!(t.expires, FULL_EXPIRY);
        assert_eq!(j["expires"].as_u64(), Some(FULL_EXPIRY));
    }

    #[tokio::test]
    async fn renewal_is_capped_at_paid_until() {
        let app = app();
        let auth = account(&app).await;
        credit(&app, &auth, 1, NOW - DAY).await;
        let (s, j) = renew(&app, &auth, &signed(&key(), 7, NOW + 600)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(verified(&app, &j).expires, 11 * DAY);
    }

    #[tokio::test]
    async fn renewal_allows_an_hour_of_grace_and_no_more() {
        let app = app();
        let auth = paid(&app).await;
        let k = key();
        let (s, _) = renew(&app, &auth, &signed(&k, 1, NOW - 3599)).await;
        assert_eq!(s, StatusCode::OK, "just inside the grace");
        let (s, _) = renew(&app, &auth, &signed(&k, 2, NOW - 3600)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "expired for a full hour");
        let (s, _) = renew(&app, &auth, &signed(&k, 3, NOW - 2 * DAY)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn renewal_refuses_tickets_that_are_too_long_lived() {
        let app = app();
        let auth = paid(&app).await;
        let k = key();
        let (s, _) = renew(&app, &auth, &signed(&k, 1, NOW + TICKET_LIFETIME)).await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = renew(&app, &auth, &signed(&k, 2, NOW + 2 * TICKET_LIFETIME)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn renewal_refuses_foreign_and_garbage_tickets() {
        let app = app();
        let auth = paid(&app).await;
        let other = SigningKey::from_bytes(&[4; 32]);
        let (s, _) = renew(&app, &auth, &signed(&other, 1, NOW + 600)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "wrong key");
        let (s, _) = renew(&app, &auth, "garbage").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn renewal_needs_a_paid_account() {
        let app = app();
        let auth = account(&app).await;
        let (s, _) = renew(&app, &auth, &signed(&key(), 1, NOW + 600)).await;
        assert_eq!(s, StatusCode::PAYMENT_REQUIRED);
        // And without an account number there is nothing to renew for.
        let old = signed(&key(), 1, NOW + 600);
        let body = format!(r#"{{"renew":"{old}"}}"#);
        let (s, _) = call(&app, "POST", "/v1/tickets", None, &body, PROXY).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn renewals_are_limited_per_ticket_id_and_skip_the_ticket_bucket() {
        let app = app();
        let auth = paid(&app).await;
        let k = key();
        assert_eq!(
            renew(&app, &auth, &signed(&k, 1, NOW + 600)).await.0,
            StatusCode::OK
        );
        // The same id again, even with a different ticket for it, is too soon.
        let (s, _) = renew(&app, &auth, &signed(&k, 1, NOW + 900)).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        // Other ids are independent.
        assert_eq!(
            renew(&app, &auth, &signed(&k, 2, NOW + 600)).await.0,
            StatusCode::OK
        );
        // Renewals took nothing from the new-ticket bucket: all of them are still there.
        for _ in 0..TICKET_BURST {
            assert_eq!(new_ticket(&app, &auth).await.0, StatusCode::OK);
        }
        assert_eq!(
            new_ticket(&app, &auth).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn renewals_have_a_budget_per_account() {
        let app = app();
        let auth = paid(&app).await;
        let k = key();
        for id in 0..RENEW_BURST as u8 {
            assert_eq!(
                renew(&app, &auth, &signed(&k, id, NOW + 600)).await.0,
                StatusCode::OK
            );
        }
        let (s, j) = renew(&app, &auth, &signed(&k, 99, NOW + 600)).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(j["error"], "tickets");
    }

    #[tokio::test]
    async fn voucher_redeems_once() {
        let app = app();
        let auth = account(&app).await;
        let code = codes::new_voucher();
        app.store
            .add_vouchers(
                30,
                &[codes::hash_voucher(
                    PEPPER,
                    &codes::normalize_voucher(&code).unwrap(),
                )],
            )
            .await
            .unwrap();
        let body = format!(r#"{{"code":"{}"}}"#, code.to_lowercase());
        let url = "/v1/vouchers/redeem";
        let (s, j) = call(&app, "POST", url, Some(&auth), &body, PROXY).await;
        // Time starts at the next midnight (day 11) and runs 30 whole days.
        assert_eq!(
            (s, j["paid_until"].as_u64()),
            (StatusCode::OK, Some(41 * DAY))
        );
        let (s, _) = call(&app, "POST", url, Some(&auth), &body, PROXY).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = call(&app, "POST", url, Some(&auth), r#"{"code":"x"}"#, PROXY).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn guessing_is_limited_per_client() {
        let app = app();
        let auth = account(&app).await;
        let guesser = [9, 9, 9, 9];
        for _ in 0..10 {
            let bad = Some("Account 11111111111111111111");
            let (s, _) = call(&app, "GET", "/v1/accounts/me", bad, "", guesser).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED);
        }
        // Blocked even with a valid number ...
        let (s, _) = call(&app, "GET", "/v1/accounts/me", Some(&auth), "", guesser).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        // ... while other clients are unaffected.
        let (s, _) = call(
            &app,
            "GET",
            "/v1/accounts/me",
            Some(&auth),
            "",
            [8, 8, 8, 8],
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn successful_logins_do_not_use_up_the_budget() {
        let app = app();
        let auth = account(&app).await;
        for _ in 0..50 {
            let (s, _) = call(
                &app,
                "GET",
                "/v1/accounts/me",
                Some(&auth),
                "",
                [9, 9, 9, 9],
            )
            .await;
            assert_eq!(s, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn voucher_guessing_is_limited() {
        let app = app();
        let auth = account(&app).await;
        let ip = [7, 7, 7, 7];
        // Each guess is counted up front, and the successful login in front of it is refunded.
        for _ in 0..10 {
            let body = format!(r#"{{"code":"{}"}}"#, codes::new_voucher());
            let (s, _) = call(&app, "POST", "/v1/vouchers/redeem", Some(&auth), &body, ip).await;
            assert_eq!(s, StatusCode::NOT_FOUND);
        }
        let (s, _) = call(&app, "POST", "/v1/vouchers/redeem", Some(&auth), "{}", ip).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn a_good_voucher_costs_no_budget() {
        let app = app();
        let auth = account(&app).await;
        let ip = [7, 7, 7, 7];
        for _ in 0..9 {
            let body = format!(r#"{{"code":"{}"}}"#, codes::new_voucher());
            call(&app, "POST", "/v1/vouchers/redeem", Some(&auth), &body, ip).await;
        }
        for _ in 0..5 {
            let code = codes::new_voucher();
            let hash = codes::hash_voucher(PEPPER, &codes::normalize_voucher(&code).unwrap());
            app.store.add_vouchers(1, &[hash]).await.unwrap();
            let body = format!(r#"{{"code":"{code}"}}"#);
            let (s, _) = call(&app, "POST", "/v1/vouchers/redeem", Some(&auth), &body, ip).await;
            assert_eq!(s, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn creation_is_limited_per_client() {
        let app = app();
        for _ in 0..CREATIONS_PER_HOUR {
            let (s, _) = call(&app, "POST", "/v1/accounts", None, "", [5, 5, 5, 5]).await;
            assert_eq!(s, StatusCode::CREATED);
        }
        let (s, _) = call(&app, "POST", "/v1/accounts", None, "", [5, 5, 5, 5]).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        let (s, _) = call(&app, "POST", "/v1/accounts", None, "", [5, 5, 5, 6]).await;
        assert_eq!(s, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn the_client_address_header_must_be_present_and_one_address() {
        let app = proxied();
        let auth = account(&app).await;
        let go = async |h: &[&str]| me(&app, &auth, h).await;
        assert_eq!(go(&[]).await, StatusCode::BAD_REQUEST, "missing");
        for bad in [
            "",
            "garbage",
            "1.2.3.4, 5.5.5.5",
            "1.2.3.4:80",
            "[::1]",
            "1.2.3",
        ] {
            assert_eq!(go(&[bad]).await, StatusCode::BAD_REQUEST, "{bad:?}");
        }
        assert_eq!(
            go(&["1.2.3.4", "5.6.7.8"]).await,
            StatusCode::BAD_REQUEST,
            "two header lines"
        );
        assert_eq!(go(&["1.2.3.4"]).await, StatusCode::OK);
        assert_eq!(go(&["2001:db8::1"]).await, StatusCode::OK);
        // Account creation needs it too.
        let (s, _, _) = request(&app, "POST", "/v1/accounts", None, "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_header_decides_who_the_client_is() {
        let app = proxied();
        let auth = account(&app).await;
        for _ in 0..10 {
            let bad = Some("Account 11111111111111111111");
            assert_eq!(
                via_proxy(&app, bad, "5.5.5.5").await,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            via_proxy(&app, Some(&auth), "5.5.5.5").await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Same peer (the proxy), other client.
        assert_eq!(
            via_proxy(&app, Some(&auth), "5.5.5.4").await,
            StatusCode::OK
        );
        // An IPv4-mapped address is the same client as the plain one.
        assert_eq!(
            via_proxy(&app, Some(&auth), "::ffff:5.5.5.5").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    async fn me(app: &Arc<App<Memory>>, auth: &str, hdrs: &[&str]) -> StatusCode {
        let r = request(app, "GET", "/v1/accounts/me", Some(auth), "", PROXY, hdrs).await;
        r.0
    }

    async fn fail(app: &Arc<App<Memory>>, ip: &str) -> StatusCode {
        via_proxy(app, Some("Account 11111111111111111111"), ip).await
    }

    #[tokio::test]
    async fn ipv6_failures_are_limited_per_64_56_and_48() {
        let app = proxied();
        // One /64: 10 failures, whatever the low bits.
        for i in 0..10 {
            assert_eq!(
                fail(&app, &format!("2001:db8:1:2::{i:x}")).await,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            fail(&app, "2001:db8:1:2:ffff::1").await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Other /64s in the same /56 have their own 10, up to 40 for the /56 (10 are spent).
        for n in 0..3u16 {
            for i in 0..10 {
                let ip = format!("2001:db8:1:{:x}::{i:x}", 0x10 + n);
                assert_eq!(fail(&app, &ip).await, StatusCode::UNAUTHORIZED, "{ip}");
            }
        }
        // 40 in all: the /56 is full, a fresh /64 inside it is refused.
        assert_eq!(
            fail(&app, "2001:db8:1:50::1").await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // The next /56 of the same /48 still has room, up to 160 for the /48 (40 are spent).
        assert_eq!(
            fail(&app, "2001:db8:1:100::1").await,
            StatusCode::UNAUTHORIZED
        );
        // A different /48 is a different customer.
        assert_eq!(fail(&app, "2001:db8:2::1").await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn exits_get_a_big_separate_failure_bucket() {
        let app = app_with(|a| {
            a.ip_header = Some(HeaderName::from_static("x-real-ip"));
            a.exits = vec![
                "198.51.100.0/24".parse().unwrap(),
                "2001:db8:e::1".parse().unwrap(),
            ];
        });
        let auth = account_from(&app, "9.9.9.9").await;
        for _ in 0..100 {
            assert_eq!(fail(&app, "198.51.100.7").await, StatusCode::UNAUTHORIZED);
        }
        // A user behind the exit can still log in (the successful login is refunded).
        assert_eq!(
            via_proxy(&app, Some(&auth), "198.51.100.7").await,
            StatusCode::OK
        );
        // The bucket is per exit address, not shared by all exits.
        assert_eq!(fail(&app, "198.51.100.8").await, StatusCode::UNAUTHORIZED);
        // 500 per hour, then even the exit is cut off.
        for _ in 100..EXIT_FAILURES_PER_HOUR {
            fail(&app, "198.51.100.7").await;
        }
        assert_eq!(
            fail(&app, "198.51.100.7").await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // The exit's failures don't touch the ordinary budget, and the ordinary budget stays small.
        for _ in 0..10 {
            assert_eq!(fail(&app, "203.0.113.5").await, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            fail(&app, "203.0.113.5").await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // An IPv6 exit address works the same way.
        for _ in 0..30 {
            assert_eq!(fail(&app, "2001:db8:e::1").await, StatusCode::UNAUTHORIZED);
        }
    }

    /// Creates an account while connecting from `ip` through the proxy.
    async fn account_from(app: &Arc<App<Memory>>, ip: &str) -> String {
        let (s, _, j) = request(app, "POST", "/v1/accounts", None, "", PROXY, &[ip]).await;
        assert_eq!(s, StatusCode::CREATED);
        format!("Account {}", j["number"].as_str().unwrap())
    }

    // Card payments.

    const WHSEC: &[u8] = b"whsec_test";

    type Forms = Arc<std::sync::Mutex<Vec<Vec<(&'static str, String)>>>>;

    /// Records the forms it is given and answers with a fixed URL.
    struct Fake(Forms);

    impl card::Stripe for Fake {
        fn create_session<'a>(
            &'a self,
            form: &'a [(&'static str, String)],
            idempotency_key: &'a str,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<card::Created, &'static str>> + Send + 'a>>
        {
            // The key is recorded as a pseudo field of the form, after the real ones.
            let mut sent = form.to_vec();
            sent.push(("Idempotency-Key", idempotency_key.to_owned()));
            self.0.lock().unwrap().push(sent);
            Box::pin(async {
                Ok(card::Created {
                    id: "cs_test_1".into(),
                    url: "https://checkout.stripe.test/pay".into(),
                })
            })
        }
    }

    fn with_card() -> (Arc<App<Memory>>, Forms) {
        let forms = Forms::default();
        let f = forms.clone();
        let app = app_with(move |a| {
            a.card = Some(Card {
                stripe: Box::new(Fake(f)),
                webhook_secret: WHSEC.to_vec(),
                site_url: "https://tausvpn.net".into(),
            });
        });
        (app, forms)
    }

    async fn checkout(
        app: &Arc<App<Memory>>,
        auth: &str,
        plan: &str,
    ) -> (StatusCode, serde_json::Value) {
        let body = format!(r#"{{"plan":"{plan}"}}"#);
        call(
            app,
            "POST",
            "/v1/checkout/card",
            Some(auth),
            &body,
            [1, 1, 1, 1],
        )
        .await
    }

    async fn webhook(app: &Arc<App<Memory>>, sig: Option<&str>, body: &str) -> StatusCode {
        let mut req = Request::builder().method("POST").uri("/v1/webhooks/stripe");
        if let Some(sig) = sig {
            req = req.header("stripe-signature", sig);
        }
        let req = req.body(Body::from(body.to_owned())).unwrap();
        router(app.clone()).oneshot(req).await.unwrap().status()
    }

    /// Delivers `body` with a valid signature made at `NOW`.
    async fn delivered(app: &Arc<App<Memory>>, body: &str) -> StatusCode {
        webhook(app, Some(&card::sign(WHSEC, NOW, body.as_bytes())), body).await
    }

    /// A session event for the 1 month plan, as Stripe sends it.
    fn event(kind: &str, reference: &str, status: &str) -> String {
        event_with(kind, reference, status, "cs_test_1", 500, "usd")
    }

    fn event_with(
        kind: &str,
        reference: &str,
        status: &str,
        id: &str,
        cents: u32,
        currency: &str,
    ) -> String {
        format!(
            r#"{{"type":"{kind}","data":{{"object":{{"id":"{id}","client_reference_id":"{reference}","payment_status":"{status}","payment_intent":"pi_test_1","amount_total":{cents},"currency":"{currency}"}}}}}}"#
        )
    }

    async fn paid_until(app: &Arc<App<Memory>>, auth: &str) -> u64 {
        let (_, j) = call(app, "GET", "/v1/accounts/me", Some(auth), "", [1, 1, 1, 1]).await;
        j["paid_until"].as_u64().unwrap()
    }

    /// Starts a checkout for `plan` and returns the reference Stripe was given.
    async fn started(app: &Arc<App<Memory>>, forms: &Forms, auth: &str, plan: &str) -> String {
        let (s, j) = checkout(app, auth, plan).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(j["url"], "https://checkout.stripe.test/pay");
        let f = forms.lock().unwrap();
        let form = f.last().unwrap();
        form.iter()
            .find(|(k, _)| *k == "client_reference_id")
            .unwrap()
            .1
            .clone()
    }

    #[tokio::test]
    async fn version_is_public_and_uncached() {
        let app = app();
        let (s, h, j) = request(&app, "GET", "/v1/version", None, "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h[CACHE_CONTROL], "no-store");
        assert_eq!(j["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(j["commit"], option_env!("TAUS_COMMIT").unwrap_or("unknown"));
    }

    #[tokio::test]
    async fn plans_are_public() {
        let app = app();
        let (s, h, j) = request(&app, "GET", "/v1/plans", None, "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::OK);
        assert!(h[CACHE_CONTROL].to_str().unwrap().starts_with("public"));
        let ids: Vec<_> = j
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["1m", "3m", "6m", "12m"]);
        assert_eq!(j[1]["days"], 90);
        assert_eq!(j[1]["usd_cents"], 1500);
    }

    #[tokio::test]
    async fn exits_are_503_until_configured_and_present() {
        let app = app();
        let (s, _, j) = request(&app, "GET", "/v1/exits", None, "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(j["error"], "exit list not available");
        let path = std::env::temp_dir().join(format!("taus-api-exits-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let app =
            app_with(|a| a.exit_list = Some(ExitFeed::new(path, SigningKey::from_bytes(&[4; 32]), None)));
        let (s, _, _) = request(&app, "GET", "/v1/exits", None, "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "file missing");
    }

    #[tokio::test]
    async fn exits_are_public_cacheable_and_verify() {
        use taus_library::exits::{MAX_AGE, verify_exit_list};
        let path = std::env::temp_dir().join(format!("taus-api-exits-ok-{}", std::process::id()));
        std::fs::write(
            &path,
            r#"[{"id":"no-osl-1","country":"NO","city":"Oslo","api_url":"https://203.0.113.5:8443","api_cert":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n","wg_endpoint":"203.0.113.5:51820"}]"#,
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[4; 32]);
        let pq_key = || taus_library::pq::signing_key(&[6; 32]);
        let app = app_with(|a| a.exit_list = Some(ExitFeed::new(path.clone(), key.clone(), Some(pq_key()))));
        // No Authorization header: nobody has to be signed in to find an exit.
        let (s, h, j) = request(&app, "GET", "/v1/exits", None, "", PROXY, &[]).await;
        std::fs::remove_file(path).unwrap();
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h[CACHE_CONTROL], "public, max-age=300");
        assert_eq!(h[CONTENT_TYPE], "application/json");
        let pq = [taus_library::pq::public_key(&pq_key())];
        let list =
            verify_exit_list(&j.to_string(), &[key.verifying_key()], &pq, (app.now)(), MAX_AGE).unwrap();
        assert_eq!(list.exits[0].id, "no-osl-1");
        // The ticket key is not the exit-list key.
        let other = [app.key.verifying_key()];
        assert!(verify_exit_list(&j.to_string(), &other, &pq, (app.now)(), MAX_AGE).is_err());
    }

    #[tokio::test]
    async fn card_endpoints_are_503_when_unconfigured() {
        let app = app();
        let auth = account(&app).await;
        let (s, j) = checkout(&app, &auth, "1m").await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(j["error"], "card payments not configured");
        assert_eq!(
            webhook(&app, Some("t=1,v1=00"), "{}").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn checkout_needs_an_account_and_a_known_plan() {
        let (app, forms) = with_card();
        let (s, _) = call(
            &app,
            "POST",
            "/v1/checkout/card",
            None,
            r#"{"plan":"1m"}"#,
            [2, 2, 2, 2],
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let auth = account(&app).await;
        for plan in ["2m", "", "1M"] {
            assert_eq!(
                checkout(&app, &auth, plan).await.0,
                StatusCode::BAD_REQUEST,
                "{plan:?}"
            );
        }
        assert!(forms.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stripe_never_gets_the_account_number() {
        let (app, forms) = with_card();
        let auth = account(&app).await;
        let number = auth.strip_prefix("Account ").unwrap().to_owned();
        started(&app, &forms, &auth, "6m").await;
        let f = forms.lock().unwrap();
        let sent: String = f[0].iter().map(|(k, v)| format!("{k}={v}&")).collect();
        assert!(!sent.contains(&number));
        assert!(sent.contains("unit_amount]=3000"));
    }

    #[tokio::test]
    async fn checkout_is_limited_per_account() {
        let (app, _) = with_card();
        let auth = account(&app).await;
        for _ in 0..CHECKOUT_BURST {
            assert_eq!(checkout(&app, &auth, "1m").await.0, StatusCode::OK);
        }
        assert_eq!(
            checkout(&app, &auth, "1m").await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn a_completed_session_credits_once() {
        let (app, forms) = with_card();
        let auth = account(&app).await;
        let reference = started(&app, &forms, &auth, "3m").await;
        let body = event_with(
            "checkout.session.completed",
            &reference,
            "paid",
            "cs_test_1",
            1500,
            "usd",
        );
        assert_eq!(delivered(&app, &body).await, StatusCode::OK);
        // Next UTC midnight after NOW, plus 90 days.
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 90 * DAY);
        // Stripe delivers again: still 200, nothing more credited.
        assert_eq!(delivered(&app, &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 90 * DAY);
    }

    #[tokio::test]
    async fn webhook_needs_a_valid_signature() {
        let (app, forms) = with_card();
        let auth = account(&app).await;
        let reference = started(&app, &forms, &auth, "1m").await;
        let body = event("checkout.session.completed", &reference, "paid");
        let good = card::sign(WHSEC, NOW, body.as_bytes());
        assert_eq!(webhook(&app, None, &body).await, StatusCode::BAD_REQUEST);
        assert_eq!(
            webhook(&app, Some(&good), &format!("{body} ")).await,
            StatusCode::BAD_REQUEST
        );
        let stale = card::sign(WHSEC, NOW - 301, body.as_bytes());
        assert_eq!(
            webhook(&app, Some(&stale), &body).await,
            StatusCode::BAD_REQUEST
        );
        let other = card::sign(b"whsec_other", NOW, body.as_bytes());
        assert_eq!(
            webhook(&app, Some(&other), &body).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(paid_until(&app, &auth).await, 0);
        assert_eq!(webhook(&app, Some(&good), &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 30 * DAY);
    }

    #[tokio::test]
    async fn webhook_accepts_bodies_over_the_global_limit() {
        let (app, _) = with_card();
        let pad = "x".repeat(4000);
        let body = format!(r#"{{"type":"other","pad":"{pad}"}}"#);
        assert_eq!(delivered(&app, &body).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn unknown_reference_unpaid_and_other_events_credit_nothing() {
        let (app, forms) = with_card();
        let auth = account(&app).await;
        let reference = started(&app, &forms, &auth, "1m").await;
        let unknown = event("checkout.session.completed", &"0".repeat(32), "paid");
        assert_eq!(delivered(&app, &unknown).await, StatusCode::OK);
        let unpaid = event("checkout.session.completed", &reference, "unpaid");
        assert_eq!(delivered(&app, &unpaid).await, StatusCode::OK);
        let other = event("payment_intent.created", &reference, "paid");
        assert_eq!(delivered(&app, &other).await, StatusCode::OK);
        let refund = event("charge.refunded", &reference, "paid");
        assert_eq!(delivered(&app, &refund).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 0);
        // The pending checkout survived all of that and still completes.
        let paid = event("checkout.session.completed", &reference, "paid");
        assert_eq!(delivered(&app, &paid).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 30 * DAY);
        assert_eq!(delivered(&app, "not json").await, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn card_session_has_expiry_and_idempotency_key() {
        let (app, forms) = with_card();
        let auth = account(&app).await;
        let reference = started(&app, &forms, &auth, "1m").await;
        let f = forms.lock().unwrap();
        let get = |k: &str| f[0].iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
        assert_eq!(get("Idempotency-Key"), Some(reference));
        assert_eq!(get("expires_at"), Some((NOW + 3600).to_string()));
    }

    #[tokio::test]
    async fn card_mismatches_credit_nothing() {
        let (app, forms) = with_card();
        let auth = account(&app).await;
        let r = started(&app, &forms, &auth, "3m").await;
        let kind = "checkout.session.completed";
        for body in [
            // Another session's id.
            event_with(kind, &r, "paid", "cs_test_other", 1500, "usd"),
            // Wrong amount, wrong currency.
            event_with(kind, &r, "paid", "cs_test_1", 500, "usd"),
            event_with(kind, &r, "paid", "cs_test_1", 1500, "eur"),
            // Not a session id.
            event_with(kind, &r, "paid", "pi_test_1", 1500, "usd"),
        ] {
            assert_eq!(delivered(&app, &body).await, StatusCode::OK);
            assert_eq!(paid_until(&app, &auth).await, 0, "{body}");
        }
        // The row survived, and the right event still completes it.
        let ok = event_with(kind, &r, "paid", "cs_test_1", 1500, "usd");
        assert_eq!(delivered(&app, &ok).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 90 * DAY);
    }

    #[tokio::test]
    async fn the_payment_intent_is_the_credit_reference() {
        let (app, forms) = with_card();
        let auth = account(&app).await;
        let r = started(&app, &forms, &auth, "1m").await;
        let body = event("checkout.session.completed", &r, "paid");
        assert_eq!(delivered(&app, &body).await, StatusCode::OK);
        assert!(app.store.credit_exists("pi_test_1").await.unwrap());
        assert!(!app.store.credit_exists("cs_test_1").await.unwrap());
        // Refund and dispute events log and debit nothing.
        for kind in ["charge.refunded", "charge.dispute.created"] {
            let e = format!(
                r#"{{"type":"{kind}","data":{{"object":{{"payment_intent":"pi_test_1"}}}}}}"#
            );
            assert_eq!(delivered(&app, &e).await, StatusCode::OK);
        }
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 30 * DAY);
        assert_eq!(
            app.store.debit_reference("pi_test_1").await.unwrap(),
            Some(11 * DAY)
        );
    }

    #[test]
    fn unclaimed_payments_are_told_apart() {
        assert_eq!(unclaimed_message("pi_1", true), "already credited pi_1");
        assert_eq!(
            unclaimed_message("pi_1", false),
            "UNMATCHED payment pi_1: credit or refund manually"
        );
    }

    #[test]
    fn stripe_ids_are_safe_to_log() {
        let v = |s: &str| serde_json::Value::from(s);
        assert_eq!(stripe_id(&v("pi_3Abc"), "pi_"), Some("pi_3Abc"));
        for bad in ["cs_1", "pi_a\nb", "pi_a b", "pi_\u{e9}"] {
            assert_eq!(stripe_id(&v(bad), "pi_"), None, "{bad:?}");
        }
        assert_eq!(stripe_id(&serde_json::Value::Null, "pi_"), None);
    }

    // Crypto payments.

    const HOOK: &[u8] = b"btcpay-hook";

    #[derive(Default)]
    struct Btc {
        bodies: Vec<serde_json::Value>,
        /// What the invoice fetch answers, by invoice id.
        invoices: std::collections::HashMap<String, btcpay::Invoice>,
        fetches: u32,
        fetch_fails: bool,
    }

    #[derive(Clone, Default)]
    struct FakeBtc(Arc<std::sync::Mutex<Btc>>);

    impl FakeBtc {
        fn set(&self, id: &str, status: &str, currency: &str, amount: &str, order: Option<&str>) {
            self.0.lock().unwrap().invoices.insert(
                id.into(),
                btcpay::Invoice {
                    status: status.into(),
                    currency: currency.into(),
                    amount: amount.into(),
                    order_id: order.map(String::from),
                },
            );
        }

        /// `inv1` as BTCPay has it once it is paid in full.
        fn settled(&self, reference: &str, amount: &str) {
            self.set("inv1", "Settled", "USD", amount, Some(reference));
        }
    }

    impl btcpay::Btcpay for FakeBtc {
        fn create_invoice<'a>(
            &'a self,
            body: &'a serde_json::Value,
        ) -> btcpay::Call<'a, card::Created> {
            self.0.lock().unwrap().bodies.push(body.clone());
            Box::pin(async {
                Ok(card::Created {
                    id: "inv1".into(),
                    url: "https://pay.test/i/abc".into(),
                })
            })
        }

        fn invoice<'a>(&'a self, invoice_id: &'a str) -> btcpay::Call<'a, btcpay::Invoice> {
            let mut b = self.0.lock().unwrap();
            b.fetches += 1;
            let r = match (b.fetch_fails, b.invoices.get(invoice_id)) {
                (false, Some(i)) => Ok(i.clone()),
                _ => Err("btcpay request failed"),
            };
            Box::pin(async move { r })
        }
    }

    fn with_crypto() -> (Arc<App<Memory>>, FakeBtc) {
        let btc = FakeBtc::default();
        let b = btc.clone();
        let app = app_with(move |a| {
            a.crypto = Some(Crypto {
                btcpay: Box::new(b),
                webhook_secret: HOOK.to_vec(),
                site_url: "https://tausvpn.net".into(),
            });
        });
        (app, btc)
    }

    async fn checkout_crypto_call(
        app: &Arc<App<Memory>>,
        auth: Option<&str>,
        plan: &str,
    ) -> (StatusCode, serde_json::Value) {
        let body = format!(r#"{{"plan":"{plan}"}}"#);
        call(
            app,
            "POST",
            "/v1/checkout/crypto",
            auth,
            &body,
            [1, 1, 1, 1],
        )
        .await
    }

    /// Starts a crypto checkout and returns the order id BTCPay was given.
    async fn started_crypto(
        app: &Arc<App<Memory>>,
        btc: &FakeBtc,
        auth: &str,
        plan: &str,
    ) -> String {
        let (s, j) = checkout_crypto_call(app, Some(auth), plan).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(j["url"], "https://pay.test/i/abc");
        let b = btc.0.lock().unwrap();
        b.bodies.last().unwrap()["metadata"]["orderId"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn btc_webhook(app: &Arc<App<Memory>>, sig: Option<&str>, body: &str) -> StatusCode {
        let mut req = Request::builder().method("POST").uri("/v1/webhooks/btcpay");
        if let Some(sig) = sig {
            req = req.header("btcpay-sig", sig);
        }
        let req = req.body(Body::from(body.to_owned())).unwrap();
        router(app.clone()).oneshot(req).await.unwrap().status()
    }

    async fn btc_delivered(app: &Arc<App<Memory>>, body: &str) -> StatusCode {
        btc_webhook(app, Some(&btcpay::sign(HOOK, body.as_bytes())), body).await
    }

    fn btc_event(kind: &str, invoice: &str) -> String {
        format!(r#"{{"type":"{kind}","storeId":"S1","invoiceId":"{invoice}"}}"#)
    }

    #[tokio::test]
    async fn crypto_endpoints_are_503_when_unconfigured() {
        let app = app();
        let auth = account(&app).await;
        let (s, j) = checkout_crypto_call(&app, Some(&auth), "1m").await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(j["error"], "crypto payments not configured");
        assert_eq!(
            btc_webhook(&app, Some("sha256=00"), "{}").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn crypto_checkout_needs_an_account_and_a_known_plan() {
        let (app, btc) = with_crypto();
        let (s, _) = checkout_crypto_call(&app, None, "1m").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let auth = account(&app).await;
        for plan in ["2m", "", "1M"] {
            let (s, _) = checkout_crypto_call(&app, Some(&auth), plan).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{plan:?}");
        }
        assert!(btc.0.lock().unwrap().bodies.is_empty());
    }

    #[tokio::test]
    async fn btcpay_never_gets_the_account_number() {
        let (app, btc) = with_crypto();
        let auth = account(&app).await;
        let number = auth.strip_prefix("Account ").unwrap().to_owned();
        started_crypto(&app, &btc, &auth, "6m").await;
        let b = btc.0.lock().unwrap();
        assert!(!b.bodies[0].to_string().contains(&number));
        assert_eq!(b.bodies[0]["amount"], "30.00");
        assert_eq!(b.bodies[0]["currency"], "USD");
        assert_eq!(b.bodies[0]["checkout"]["paymentTolerance"], 0);
    }

    #[tokio::test]
    async fn card_and_crypto_share_the_checkout_limit() {
        let (app, _) = with_crypto();
        let auth = account(&app).await;
        for _ in 0..CHECKOUT_BURST {
            assert_eq!(
                checkout_crypto_call(&app, Some(&auth), "1m").await.0,
                StatusCode::OK
            );
        }
        assert_eq!(
            checkout_crypto_call(&app, Some(&auth), "1m").await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn btcpay_webhook_needs_a_valid_signature() {
        let (app, btc) = with_crypto();
        let auth = account(&app).await;
        let reference = started_crypto(&app, &btc, &auth, "1m").await;
        btc.settled(&reference, "5.00");
        let body = btc_event("InvoiceSettled", "inv1");
        let good = btcpay::sign(HOOK, body.as_bytes());
        let other = btcpay::sign(b"other", body.as_bytes());
        let hex = good.strip_prefix("sha256=").unwrap();
        assert_eq!(
            btc_webhook(&app, None, &body).await,
            StatusCode::BAD_REQUEST
        );
        for bad in [other.as_str(), hex, "sha256=", "sha256=zz", "nonsense"] {
            assert_eq!(
                btc_webhook(&app, Some(bad), &body).await,
                StatusCode::BAD_REQUEST,
                "{bad:?}"
            );
        }
        let tampered = format!("{body} ");
        assert_eq!(
            btc_webhook(&app, Some(&good), &tampered).await,
            StatusCode::BAD_REQUEST
        );
        // Nothing was looked up or credited before the signature passed.
        assert_eq!(btc.0.lock().unwrap().fetches, 0);
        assert_eq!(paid_until(&app, &auth).await, 0);
        assert_eq!(btc_webhook(&app, Some(&good), &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 30 * DAY);
    }

    #[tokio::test]
    async fn a_settled_invoice_credits_once() {
        let (app, btc) = with_crypto();
        let auth = account(&app).await;
        let reference = started_crypto(&app, &btc, &auth, "3m").await;
        btc.settled(&reference, "15.00");
        let body = btc_event("InvoiceSettled", "inv1");
        assert_eq!(btc_delivered(&app, &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 90 * DAY);
        // Delivered again: 200, nothing more.
        assert_eq!(btc_delivered(&app, &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 90 * DAY);
        assert!(app.store.credit_exists("inv1").await.unwrap());
    }

    #[tokio::test]
    async fn a_failed_fetch_asks_btcpay_to_retry() {
        let (app, btc) = with_crypto();
        let auth = account(&app).await;
        let reference = started_crypto(&app, &btc, &auth, "1m").await;
        btc.settled(&reference, "5.00");
        btc.0.lock().unwrap().fetch_fails = true;
        let body = btc_event("InvoiceSettled", "inv1");
        assert_eq!(btc_delivered(&app, &body).await, StatusCode::BAD_GATEWAY);
        assert_eq!(paid_until(&app, &auth).await, 0);
        btc.0.lock().unwrap().fetch_fails = false;
        assert_eq!(btc_delivered(&app, &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 30 * DAY);
    }

    #[tokio::test]
    async fn btcpay_mismatches_credit_nothing() {
        let (app, btc) = with_crypto();
        let auth = account(&app).await;
        let reference = started_crypto(&app, &btc, &auth, "3m").await;
        let body = btc_event("InvoiceSettled", "inv1");
        let wrong = "0".repeat(32);
        for (status, currency, amount, order) in [
            ("Processing", "USD", "15.00", Some(reference.as_str())),
            ("Expired", "USD", "15.00", Some(reference.as_str())),
            ("Settled", "USD", "5.00", Some(reference.as_str())),
            ("Settled", "USD", "15.01", Some(reference.as_str())),
            ("Settled", "EUR", "15.00", Some(reference.as_str())),
            ("Settled", "USD", "15.00", Some(wrong.as_str())),
            ("Settled", "USD", "15.00", None),
        ] {
            btc.set("inv1", status, currency, amount, order);
            assert_eq!(btc_delivered(&app, &body).await, StatusCode::OK);
            assert_eq!(
                paid_until(&app, &auth).await,
                0,
                "{status} {currency} {amount}"
            );
        }
        // An unknown invoice (the fetch fails) is a 502, and an id that is not an id is ignored.
        let other = btc_event("InvoiceSettled", "inv2");
        assert_eq!(btc_delivered(&app, &other).await, StatusCode::BAD_GATEWAY);
        let bad = btc_event("InvoiceSettled", "../x");
        assert_eq!(btc_delivered(&app, &bad).await, StatusCode::OK);
        // A settled invoice with another id than the stored one credits nothing either.
        btc.set("inv2", "Settled", "USD", "15.00", Some(&reference));
        assert_eq!(btc_delivered(&app, &other).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 0);
        // The pending checkout survived and still completes.
        btc.settled(&reference, "15.00");
        assert_eq!(btc_delivered(&app, &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 90 * DAY);
    }

    #[tokio::test]
    async fn other_btcpay_events_credit_nothing() {
        let (app, btc) = with_crypto();
        let auth = account(&app).await;
        let reference = started_crypto(&app, &btc, &auth, "1m").await;
        btc.settled(&reference, "5.00");
        for kind in [
            "InvoiceExpired",
            "InvoiceInvalid",
            "InvoiceProcessing",
            "InvoiceCreated",
            "InvoiceReceivedPayment",
        ] {
            let body = btc_event(kind, "inv1");
            assert_eq!(btc_delivered(&app, &body).await, StatusCode::OK, "{kind}");
        }
        // Partial or late payments and payments with nothing pending are only logged.
        for body in [
            r#"{"type":"InvoiceExpired","invoiceId":"inv1","partiallyPaid":true}"#,
            r#"{"type":"InvoiceExpired","invoiceId":"inv1","afterExpiration":true}"#,
            r#"{"type":"InvoiceReceivedPayment","invoiceId":"nope","afterExpiration":true}"#,
            r#"{"type":"InvoiceReceivedPayment"}"#,
        ] {
            assert_eq!(btc_delivered(&app, body).await, StatusCode::OK, "{body}");
        }
        assert_eq!(btc.0.lock().unwrap().fetches, 0);
        assert_eq!(paid_until(&app, &auth).await, 0);
        let paid = btc_event("InvoiceSettled", "inv1");
        assert_eq!(btc_delivered(&app, &paid).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 11 * DAY + 30 * DAY);
        assert_eq!(
            btc_delivered(&app, "not json").await,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn a_card_reference_cannot_be_completed_by_btcpay() {
        let (app, forms) = with_card();
        let btc = FakeBtc::default();
        let b = btc.clone();
        let app = {
            // Same app, with BTCPay switched on as well.
            let mut a = Arc::into_inner(app).unwrap();
            a.crypto = Some(Crypto {
                btcpay: Box::new(b),
                webhook_secret: HOOK.to_vec(),
                site_url: "https://tausvpn.net".into(),
            });
            Arc::new(a)
        };
        let auth = account(&app).await;
        let reference = started(&app, &forms, &auth, "1m").await;
        btc.settled(&reference, "5.00");
        let body = btc_event("InvoiceSettled", "inv1");
        assert_eq!(btc_delivered(&app, &body).await, StatusCode::OK);
        assert_eq!(paid_until(&app, &auth).await, 0);
    }

    #[tokio::test]
    async fn metrics_are_not_on_the_public_router() {
        let app = app();
        let (s, ..) = request(&app, "GET", "/metrics", None, "", PROXY, &[]).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn metrics_count_without_naming_anyone() {
        let app = app();
        let auth = account(&app).await;
        let number = auth.strip_prefix("Account ").unwrap().to_owned();
        credit(&app, &auth, 30, NOW).await;
        let (s, ..) = call(&app, "POST", "/v1/tickets", Some(&auth), "", [9, 9, 9, 9]).await;
        assert_eq!(s, StatusCode::OK);
        // A wrong number, a path with a number in it, a wrong voucher.
        let wrong = "Account 11111111111111111111";
        call(
            &app,
            "GET",
            "/v1/accounts/me",
            Some(wrong),
            "",
            [8, 8, 8, 8],
        )
        .await;
        call(
            &app,
            "GET",
            &format!("/v1/nothing/{number}"),
            None,
            "",
            [8, 8, 8, 8],
        )
        .await;
        let (s, ..) = call(
            &app,
            "POST",
            "/v1/vouchers/redeem",
            Some(&auth),
            r#"{"code":"AAAA-AAAA-AAAA-AAAA"}"#,
            [8, 8, 8, 8],
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let out = app.metrics.render(NOW);
        for line in [
            "taus_http_requests_total{route=\"/v1/accounts\",status=\"201\"} 1",
            "taus_http_requests_total{route=\"/v1/tickets\",status=\"200\"} 1",
            "taus_http_requests_total{route=\"unmatched\",status=\"404\"} 1",
            "taus_accounts_created_total 1",
            "taus_tickets_issued_total{kind=\"new\"} 1",
            "taus_auth_failures_total{kind=\"account\"} 1",
            "taus_auth_failures_total{kind=\"voucher\"} 1",
            "taus_failure_sources{kind=\"account\"} 1",
            "taus_failure_top_source_share{kind=\"account\"} 1",
        ] {
            assert!(
                out.contains(line),
                "{line}
{out}"
            );
        }
        for secret in [
            &number,
            "1111111111",
            "8.8.8.8",
            "9.9.9.9",
            "1.1.1.1",
            "AAAA",
            "127.0.0.1",
        ] {
            assert!(
                !out.contains(secret),
                "{secret} leaked:
{out}"
            );
        }
        assert!(!out.contains("8, 8") && !out.contains("[8"));
    }

    #[tokio::test]
    async fn rate_limit_refusals_are_counted_by_limiter() {
        let app = app();
        for _ in 0..=CREATIONS_PER_HOUR {
            call(&app, "POST", "/v1/accounts", None, "", [7, 7, 7, 7]).await;
        }
        let out = app.metrics.render(NOW);
        assert!(
            out.contains("taus_rate_limited_total{reason=\"creations\"} 1"),
            "{out}"
        );
    }
}
