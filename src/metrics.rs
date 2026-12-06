//! Prometheus metrics, served on their own loopback listener (never on the public router).
//!
//! Totals only: no label carries an account number, ticket, voucher, address or key. The one
//! thing that looks at addresses is `Sources`: for failed or
//! refused requests it keeps HMAC-SHA256(daily random key, address) cut to 8 bytes, in memory,
//! for at most 24 h, capped, and only two aggregates leave the process. It is statistics only:
//! recording never fails, never blocks on anything but its own lock, and nothing reads it
//! when deciding a request.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fmt::Write,
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use axum::{Router, extract::State, http::header::CONTENT_TYPE, routing::get};
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;

use crate::{limit::prefix, store::Method};

const DAY: u64 = 86_400;
const HOUR: u64 = 3_600;
/// Distinct tags kept per kind. Past it, new sources count as "other".
const MAX_TAGS: usize = 100_000;
/// Upper bounds in seconds of the duration histogram.
const BOUNDS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What failed, as in `taus_auth_failures_total{kind}`.
#[derive(Clone, Copy)]
pub enum Kind {
    Account,
    Renew,
    Voucher,
    WebhookStripe,
    WebhookBtcpay,
}

const KINDS: [(Kind, &str); 5] = [
    (Kind::Account, "account"),
    (Kind::Renew, "renew"),
    (Kind::Voucher, "voucher"),
    (Kind::WebhookStripe, "webhook_stripe"),
    (Kind::WebhookBtcpay, "webhook_btcpay"),
];

/// A rate limiter, as in `taus_rate_limited_total{reason}`.
#[derive(Clone, Copy)]
pub enum Limit {
    Failures,
    Creations,
    Tickets,
    Renewals,
    RenewalBudget,
    Checkouts,
}

const LIMITS: [&str; 6] = [
    "failures",
    "creations",
    "tickets",
    "renewals",
    "renewal_budget",
    "checkouts",
];

const METHODS: [&str; 4] = ["card", "crypto", "cash", "voucher"];

fn method_index(m: Method) -> usize {
    match m {
        Method::Card => 0,
        Method::Crypto => 1,
        Method::Cash => 2,
        Method::Voucher => 3,
    }
}

/// The metrics listener's router: `/metrics` and nothing else.
pub fn router(m: Arc<Metrics>) -> Router {
    Router::new()
        .route(
            "/metrics",
            get(|State(m): State<Arc<Metrics>>| async move {
                (
                    [(CONTENT_TYPE, "text/plain; version=0.0.4")],
                    m.render(crate::api::unix_now()),
                )
            }),
        )
        .with_state(m)
}

#[derive(Default)]
struct Route {
    statuses: BTreeMap<u16, u64>,
    buckets: [u64; BOUNDS.len()],
    count: u64,
    sum: f64,
}

#[derive(Default)]
pub struct Metrics {
    /// Keyed by matched route template or "unmatched": a small fixed set.
    routes: Mutex<BTreeMap<String, Route>>,
    auth_failures: [AtomicU64; KINDS.len()],
    rate_limited: [AtomicU64; LIMITS.len()],
    accounts_created: AtomicU64,
    tickets: [AtomicU64; 2],
    payments: [AtomicU64; METHODS.len()],
    days: [AtomicU64; METHODS.len()],
    sources: [Sources; KINDS.len()],
    no_tags: AtomicBool,
}

impl Metrics {
    pub fn request(&self, route: &str, status: u16, took: Duration) {
        let mut routes = lock(&self.routes);
        if !routes.contains_key(route) {
            routes.insert(route.to_owned(), Route::default());
        }
        let r = routes.get_mut(route).expect("just inserted");
        *r.statuses.entry(status).or_default() += 1;
        let secs = took.as_secs_f64();
        let i = BOUNDS.partition_point(|b| *b < secs);
        if let Some(b) = r.buckets.get_mut(i) {
            *b += 1;
        }
        r.count += 1;
        r.sum += secs;
    }

    /// A failed request: counted, and its source remembered as a tag.
    pub fn auth_failure(&self, kind: Kind, ip: Option<IpAddr>, now: u64) {
        self.auth_failures[kind as usize].fetch_add(1, Relaxed);
        if let (Some(ip), false) = (ip, self.no_tags.load(Relaxed)) {
            self.sources[kind as usize].record(ip, now);
        }
    }

    /// Stops remembering sources, for when nothing can read the aggregates.
    pub fn disable_tags(&self) {
        self.no_tags.store(true, Relaxed);
    }

    /// Rotates keys and expires old tags even when no failure arrives. Run hourly.
    pub fn maintain(&self, now: u64) {
        for s in &self.sources {
            s.maintain(now);
        }
    }

    pub fn rate_limited(&self, limit: Limit) {
        self.rate_limited[limit as usize].fetch_add(1, Relaxed);
    }

    pub fn account_created(&self) {
        self.accounts_created.fetch_add(1, Relaxed);
    }

    pub fn ticket(&self, renew: bool) {
        self.tickets[usize::from(renew)].fetch_add(1, Relaxed);
    }

    pub fn credited(&self, method: Method, days: u32) {
        let i = method_index(method);
        self.payments[i].fetch_add(1, Relaxed);
        self.days[i].fetch_add(u64::from(days), Relaxed);
    }

    /// Prometheus text format, version 0.0.4.
    pub fn render(&self, now: u64) -> String {
        let mut o = String::new();
        let w = &mut o;
        let _ = writeln!(w, "# TYPE taus_http_requests_total counter");
        let routes = lock(&self.routes);
        for (route, r) in routes.iter() {
            for (status, n) in &r.statuses {
                let _ = writeln!(
                    w,
                    "taus_http_requests_total{{route=\"{route}\",status=\"{status}\"}} {n}"
                );
            }
        }
        let _ = writeln!(w, "# TYPE taus_http_request_duration_seconds histogram");
        for (route, r) in routes.iter() {
            let mut cumulative = 0;
            for (bound, n) in BOUNDS.iter().zip(r.buckets) {
                cumulative += n;
                let _ = writeln!(
                    w,
                    "taus_http_request_duration_seconds_bucket{{route=\"{route}\",le=\"{bound}\"}} {cumulative}"
                );
            }
            let _ = writeln!(
                w,
                "taus_http_request_duration_seconds_bucket{{route=\"{route}\",le=\"+Inf\"}} {}\n\
                 taus_http_request_duration_seconds_sum{{route=\"{route}\"}} {}\n\
                 taus_http_request_duration_seconds_count{{route=\"{route}\"}} {}",
                r.count, r.sum, r.count
            );
        }
        drop(routes);
        let counter = |w: &mut String, name: &str, label: &str, names: &[&str], v: &[AtomicU64]| {
            let _ = writeln!(w, "# TYPE {name} counter");
            for (n, v) in names.iter().zip(v) {
                let _ = if label.is_empty() {
                    writeln!(w, "{name} {}", v.load(Relaxed))
                } else {
                    writeln!(w, "{name}{{{label}=\"{n}\"}} {}", v.load(Relaxed))
                };
            }
        };
        let kinds = KINDS.map(|(_, n)| n);
        counter(
            w,
            "taus_auth_failures_total",
            "kind",
            &kinds,
            &self.auth_failures,
        );
        counter(
            w,
            "taus_rate_limited_total",
            "reason",
            &LIMITS,
            &self.rate_limited,
        );
        counter(
            w,
            "taus_accounts_created_total",
            "",
            &[""],
            std::slice::from_ref(&self.accounts_created),
        );
        counter(
            w,
            "taus_tickets_issued_total",
            "kind",
            &["new", "renew"],
            &self.tickets,
        );
        counter(
            w,
            "taus_payments_credited_total",
            "method",
            &METHODS,
            &self.payments,
        );
        counter(
            w,
            "taus_days_credited_total",
            "method",
            &METHODS,
            &self.days,
        );
        let _ = writeln!(w, "# TYPE taus_failure_sources gauge");
        let stats = self.sources.each_ref().map(|s| s.stats(now));
        for ((_, name), (n, _)) in KINDS.iter().zip(stats) {
            let _ = writeln!(w, "taus_failure_sources{{kind=\"{name}\"}} {n}");
        }
        let _ = writeln!(w, "# TYPE taus_failure_top_source_share gauge");
        for ((_, name), (_, share)) in KINDS.iter().zip(stats) {
            let _ = writeln!(
                w,
                "taus_failure_top_source_share{{kind=\"{name}\"}} {share}"
            );
        }
        o
    }
}

type Tag = [u8; 8];

/// Failure counts per scrambled source, in hourly buckets so that old ones expire.
struct Window {
    /// Day number (UTC) the key belongs to.
    day: u64,
    key: [u8; 32],
    /// Oldest first: (hour, count per tag).
    buckets: VecDeque<(u64, HashMap<Tag, u64>)>,
    tags: usize,
    /// Failures from sources that did not fit under the cap, per hour.
    other: VecDeque<(u64, u64)>,
    cap: usize,
}

pub struct Sources(Mutex<Option<Window>>);

impl Default for Sources {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl Window {
    fn new(day: u64, cap: usize) -> Self {
        let mut key = [0; 32];
        OsRng.fill_bytes(&mut key);
        Self {
            day,
            key,
            buckets: VecDeque::new(),
            tags: 0,
            other: VecDeque::new(),
            cap,
        }
    }

    /// Drops what is older than 24 h.
    fn expire(&mut self, hour: u64) {
        while let Some((h, m)) = self.buckets.front() {
            if h + 24 > hour {
                break;
            }
            self.tags -= m.len();
            self.buckets.pop_front();
        }
        while self.other.front().is_some_and(|(h, _)| h + 24 <= hour) {
            self.other.pop_front();
        }
    }
}

impl Sources {
    #[cfg(test)]
    fn with_cap(cap: usize) -> Self {
        let s = Self::default();
        *lock(&s.0) = Some(Window::new(0, cap));
        s
    }

    /// Drops everything if the UTC day changed (the key goes with it), else expires by hour.
    pub fn maintain(&self, now: u64) {
        let mut guard = lock(&self.0);
        match &mut *guard {
            Some(w) if w.day != now / DAY => *guard = None,
            Some(w) => w.expire(now / HOUR),
            None => {}
        }
    }

    pub fn record(&self, ip: IpAddr, now: u64) {
        let (day, hour) = (now / DAY, now / HOUR);
        let mut guard = lock(&self.0);
        // A new day gets a new key and an empty table.
        let w = match &mut *guard {
            Some(w) if w.day == day => w,
            // The old tags are dropped with the old key, so nothing is counted twice.
            old => {
                let cap = old.as_ref().map_or(MAX_TAGS, |w| w.cap);
                old.insert(Window::new(day, cap))
            }
        };
        w.expire(hour);
        let mut mac = Hmac::<Sha256>::new_from_slice(&w.key).expect("any key length");
        match ip {
            IpAddr::V4(a) => mac.update(&a.octets()),
            // A /64 is one subscriber: it must not be able to fill the table with tags.
            IpAddr::V6(a) => mac.update(&prefix(a, 64).to_be_bytes()),
        }
        let mut tag = Tag::default();
        tag.copy_from_slice(&mac.finalize().into_bytes()[..8]);
        // Never earlier than the newest bucket, if the clock steps back.
        let newest = w.buckets.back().map_or(hour, |(h, _)| (*h).max(hour));
        if w.buckets.back().is_none_or(|(h, _)| *h != newest) {
            w.buckets.push_back((newest, HashMap::new()));
        }
        let tags = w.tags;
        let m = &mut w.buckets.back_mut().expect("just pushed").1;
        if let Some(n) = m.get_mut(&tag) {
            *n += 1;
        } else if tags < w.cap {
            m.insert(tag, 1);
            w.tags += 1;
        } else {
            if w.other.back().is_none_or(|(h, _)| *h != newest) {
                w.other.push_back((newest, 0));
            }
            w.other.back_mut().expect("just pushed").1 += 1;
        }
    }

    /// Distinct sources in the last 24 h (the overflow counts as one) and the top source's
    /// share of all failures, 0..=1.
    pub fn stats(&self, now: u64) -> (usize, f64) {
        let mut guard = lock(&self.0);
        let Some(w) = &mut *guard else {
            return (0, 0.0);
        };
        w.expire(now / HOUR);
        let mut merged: HashMap<Tag, u64> = HashMap::new();
        for (_, m) in &w.buckets {
            for (t, n) in m {
                *merged.entry(*t).or_default() += n;
            }
        }
        let other: u64 = w.other.iter().map(|(_, n)| n).sum();
        let total = merged.values().sum::<u64>() + other;
        let top = merged.values().copied().max().unwrap_or(0);
        let share = if total == 0 {
            0.0
        } else {
            top as f64 / total as f64
        };
        (merged.len() + usize::from(other > 0), share)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    const T: u64 = 10 * DAY + 5 * HOUR;

    #[test]
    fn counts_sources_and_top_share() {
        let s = Sources::with_cap(100);
        assert_eq!(s.stats(T), (0, 0.0));
        for _ in 0..3 {
            s.record(ip(1), T);
        }
        s.record(ip(2), T);
        let (n, share) = s.stats(T);
        assert_eq!(n, 2);
        assert!((share - 0.75).abs() < 1e-9);
    }

    #[test]
    fn window_expires_after_24_hours() {
        let s = Sources::with_cap(100);
        s.record(ip(1), T);
        assert_eq!(s.stats(T + 23 * HOUR).0, 1);
        assert_eq!(s.stats(T + 24 * HOUR), (0, 0.0));
        assert_eq!(lock(&s.0).as_ref().unwrap().tags, 0);
    }

    #[test]
    fn same_source_across_hours_is_one_source() {
        let s = Sources::with_cap(100);
        s.record(ip(1), T);
        s.record(ip(1), T + 2 * HOUR);
        assert_eq!(s.stats(T + 2 * HOUR), (1, 1.0));
    }

    #[test]
    fn the_key_rotates_at_midnight_utc() {
        let s = Sources::default();
        let before = 11 * DAY - 10;
        s.record(ip(1), before);
        let key = lock(&s.0).as_ref().unwrap().key;
        s.record(ip(1), before + 5);
        assert_eq!(lock(&s.0).as_ref().unwrap().key, key);
        s.record(ip(1), 11 * DAY);
        assert_ne!(lock(&s.0).as_ref().unwrap().key, key);
        // The old key's tags are gone: the address counts once.
        assert_eq!(s.stats(11 * DAY), (1, 1.0));
        assert_eq!(s.stats(11 * DAY + 23 * HOUR).0, 1);
        assert_eq!(s.stats(12 * DAY).0, 0);
    }

    #[test]
    fn the_cap_bounds_memory_and_overflow_is_other() {
        let s = Sources::with_cap(2);
        for n in 1..=5 {
            s.record(ip(n), T);
        }
        // Known sources keep counting at the cap.
        s.record(ip(1), T);
        assert_eq!(lock(&s.0).as_ref().unwrap().tags, 2);
        let (n, share) = s.stats(T);
        assert_eq!(n, 3, "two tags plus other");
        assert!((share - 2.0 / 6.0).abs() < 1e-9);
        // A known source from an older hour needs a new entry: also other, not unbounded.
        s.record(ip(1), T + HOUR);
        assert_eq!(lock(&s.0).as_ref().unwrap().tags, 2);
    }

    #[test]
    fn one_ipv6_64_is_one_source() {
        let s = Sources::with_cap(100);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        for ip in [a, b, c] {
            s.record(ip, T);
        }
        assert_eq!(s.stats(T).0, 2);
        assert_eq!(lock(&s.0).as_ref().unwrap().tags, 2);
    }

    #[test]
    fn maintain_expires_and_rotates_without_new_failures() {
        let s = Sources::default();
        s.record(ip(1), T);
        s.maintain(T + 10 * HOUR);
        assert_eq!(lock(&s.0).as_ref().unwrap().tags, 1);
        // Hourly expiry inside one day: a bucket from 00:xx is gone by 24:xx at the latest,
        // and the midnight rotation comes first.
        let early = Sources::default();
        early.record(ip(1), 10 * DAY);
        early.maintain(10 * DAY + 23 * HOUR + 59 * 60);
        assert_eq!(lock(&early.0).as_ref().unwrap().tags, 1);
        s.record(ip(1), T);
        s.maintain(11 * DAY);
        assert!(lock(&s.0).is_none(), "key and tags gone at midnight");
        assert_eq!(s.stats(11 * DAY), (0, 0.0));
    }

    #[test]
    fn only_failures_leave_tags_and_it_can_be_off() {
        let m = Metrics::default();
        m.auth_failure(Kind::Account, Some(ip(1)), T);
        m.rate_limited(Limit::Failures);
        assert_eq!(m.sources[0].stats(T).0, 1);
        m.disable_tags();
        m.auth_failure(Kind::Voucher, Some(ip(2)), T);
        assert_eq!(m.sources[Kind::Voucher as usize].stats(T).0, 0);
        assert!(m.render(T).contains("taus_auth_failures_total{kind=\"voucher\"} 1"));
    }

    #[test]
    fn requests_render_by_route_and_status() {
        let m = Metrics::default();
        m.request("/v1/tickets", 200, Duration::from_millis(30));
        m.request("/v1/tickets", 401, Duration::from_secs(60));
        m.credited(Method::Cash, 30);
        let out = m.render(T);
        assert!(out.contains("taus_http_requests_total{route=\"/v1/tickets\",status=\"200\"} 1"));
        assert!(out.contains("le=\"0.05\"} 1"));
        assert!(out.contains("le=\"10\"} 1"));
        assert!(out.contains("le=\"+Inf\"} 2"));
        assert!(out.contains("taus_days_credited_total{method=\"cash\"} 30"));
        assert!(out.contains("taus_accounts_created_total 0"));
        assert!(out.contains("taus_failure_sources{kind=\"voucher\"} 0"));
    }
}
