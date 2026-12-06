//! Card payments through Stripe Checkout: the plan table, the checkout form, the Stripe
//! call and webhook signature verification. The HTTP handlers are in `api.rs`.
//!
//! Stripe never sees an account number. It gets a random one-time reference, and
//! `pending_checkouts` maps that back to an account, together with the Stripe session id and
//! the amount. We send no customer email and `customer_creation=if_required` keeps Stripe from
//! creating Customer objects (Checkout itself collects the buyer's email, for Stripe's receipt).

use std::{future::Future, pin::Pin};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use taus_library::api::PlanInfo;

use crate::secrets::unhex;

/// A flat price: no discounts for longer plans.
pub struct Plan {
    pub id: &'static str,
    pub months: u32,
}

pub const PLANS: [Plan; 4] = [
    Plan {
        id: "1m",
        months: 1,
    },
    Plan {
        id: "3m",
        months: 3,
    },
    Plan {
        id: "6m",
        months: 6,
    },
    Plan {
        id: "12m",
        months: 12,
    },
];

const DAYS_PER_MONTH: u32 = 30;
const USD_CENTS_PER_MONTH: u32 = 500;

impl Plan {
    pub fn days(&self) -> u32 {
        DAYS_PER_MONTH * self.months
    }

    pub fn usd_cents(&self) -> u32 {
        USD_CENTS_PER_MONTH * self.months
    }

    pub fn info(&self) -> PlanInfo {
        PlanInfo {
            id: self.id.into(),
            days: self.days(),
            usd_cents: self.usd_cents(),
        }
    }
}

pub fn plan(id: &str) -> Option<&'static Plan> {
    PLANS.iter().find(|p| p.id == id)
}

/// What a provider made for a checkout: its own id for the object (the Stripe session `cs_...`,
/// the BTCPay invoice id) and the page to send the buyer to.
pub struct Created {
    pub id: String,
    pub url: String,
}

/// Creates a Checkout Session from form fields. A trait so tests don't call Stripe. The
/// `idempotency_key` makes a repeated request return the same session. The error is a fixed
/// text: it is logged, so it carries nothing.
pub trait Stripe: Send + Sync {
    fn create_session<'a>(
        &'a self,
        form: &'a [(&'static str, String)],
        idempotency_key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Created, &'static str>> + Send + 'a>>;
}

/// Card payments are on: both secrets were configured.
pub struct Card {
    pub stripe: Box<dyn Stripe>,
    /// The whole `whsec_...` string is the HMAC key.
    pub webhook_secret: Vec<u8>,
    /// No trailing slash.
    pub site_url: String,
}

pub struct StripeHttp {
    client: reqwest::Client,
    key: String,
}

impl StripeHttp {
    pub fn new(key: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client with a timeout");
        Self { client, key }
    }
}

impl Stripe for StripeHttp {
    fn create_session<'a>(
        &'a self,
        form: &'a [(&'static str, String)],
        idempotency_key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Created, &'static str>> + Send + 'a>> {
        Box::pin(async move {
            let res = self
                .client
                .post("https://api.stripe.com/v1/checkout/sessions")
                .bearer_auth(&self.key)
                .header("Idempotency-Key", idempotency_key)
                .form(form)
                .send()
                .await
                .map_err(|_| "stripe request failed")?;
            if !res.status().is_success() {
                return Err("stripe refused the request");
            }
            let v: serde_json::Value = res.json().await.map_err(|_| "bad stripe response")?;
            match (v["id"].as_str(), v["url"].as_str()) {
                (Some(id), Some(url)) => Ok(Created {
                    id: id.into(),
                    url: url.into(),
                }),
                _ => Err("no id or url in stripe response"),
            }
        })
    }
}

/// `https://example.net` or `https://example.net/`. Plain http only for localhost, for tests.
pub fn parse_site_url(s: &str) -> Result<String, String> {
    let s = s.trim().trim_end_matches('/');
    let ok = s.starts_with("https://") || s.starts_with("http://localhost");
    if !ok || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("SITE_URL must be an https:// URL".into());
    }
    Ok(s.into())
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// How long a Checkout Session can be paid, in seconds (Stripe allows 30 minutes to 24 hours).
const SESSION_LIFETIME: u64 = 3600;

/// Appended to the Stripe account's statement prefix on card statements.
/// Stripe allows up to 22 characters for prefix + `* ` + suffix together.
pub const STATEMENT_SUFFIX: &str = "TAUSVPN";

/// The form for `POST /v1/checkout/sessions`. Holds the one-time `reference` and nothing
/// that identifies an account. The session expires an hour after `now`.
pub fn session_form(
    plan: &Plan,
    reference: &str,
    site_url: &str,
    now: u64,
) -> Vec<(&'static str, String)> {
    let months = plan.months;
    let name = format!(
        "TausVPN, {months} month{}",
        if months == 1 { "" } else { "s" }
    );
    vec![
        ("mode", "payment".into()),
        ("payment_method_types[0]", "card".into()),
        ("customer_creation", "if_required".into()),
        // Card statements read "<account prefix>* TAUSVPN" so buyers recognise the charge.
        ("payment_intent_data[statement_descriptor_suffix]", STATEMENT_SUFFIX.into()),
        ("expires_at", (now + SESSION_LIFETIME).to_string()),
        ("success_url", format!("{site_url}/account.html?paid=1")),
        ("cancel_url", format!("{site_url}/account.html?cancelled=1")),
        ("client_reference_id", reference.into()),
        ("metadata[reference]", reference.into()),
        ("line_items[0][quantity]", "1".into()),
        ("line_items[0][price_data][currency]", "usd".into()),
        (
            "line_items[0][price_data][unit_amount]",
            plan.usd_cents().to_string(),
        ),
        ("line_items[0][price_data][product_data][name]", name),
    ]
}

/// Stripe signs `"{t}.{body}"` with HMAC-SHA256. The header is `t=<unix>,v1=<hex>[,v1=<hex>...]`
/// (several `v1` while a secret is being rolled). Any one matching signature is enough; only the
/// first `MAX_V1` are considered, so a header can't make us do unbounded HMAC work.
const MAX_V1: usize = 4;

pub fn verify_signature(secret: &[u8], header: &str, body: &[u8], now: u64) -> bool {
    const TOLERANCE: u64 = 300;
    let mut t = None;
    let mut sigs = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) if t.is_none() => t = Some(v),
            Some(("v1", v)) if sigs.len() < MAX_V1 => sigs.push(v),
            _ => {}
        }
    }
    let Some(t) = t else { return false };
    let Ok(ts) = t.parse::<u64>() else {
        return false;
    };
    if ts.abs_diff(now) > TOLERANCE {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return false;
    };
    mac.update(t.as_bytes());
    mac.update(b".");
    mac.update(body);
    // `verify_slice` compares in constant time. All candidates are checked.
    sigs.iter()
        .filter_map(|s| unhex(s))
        .fold(false, |ok, sig| mac.clone().verify_slice(&sig).is_ok() | ok)
}

/// A valid `Stripe-Signature` header, for tests.
#[cfg(test)]
pub fn sign(secret: &[u8], t: u64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(format!("{t}.").as_bytes());
    mac.update(body);
    format!("t={t},v1={}", hex(&mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"whsec_test";
    const NOW: u64 = 1_800_000_000;
    const BODY: &[u8] = br#"{"type":"x"}"#;

    #[test]
    fn plans_are_flat_priced() {
        let all: Vec<_> = PLANS
            .iter()
            .map(|p| (p.id, p.days(), p.usd_cents()))
            .collect();
        assert_eq!(
            all,
            [
                ("1m", 30, 500),
                ("3m", 90, 1500),
                ("6m", 180, 3000),
                ("12m", 360, 6000)
            ]
        );
        assert!(plan("2m").is_none());
    }

    #[test]
    fn form_has_the_plan_and_no_account() {
        let f = session_form(plan("3m").unwrap(), "abc123", "https://tausvpn.net", 1000);
        let get = |k: &str| f.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("mode"), Some("payment"));
        assert_eq!(get("line_items[0][price_data][unit_amount]"), Some("1500"));
        assert_eq!(get("line_items[0][price_data][currency]"), Some("usd"));
        assert_eq!(
            get("line_items[0][price_data][product_data][name]"),
            Some("TausVPN, 3 months")
        );
        assert_eq!(get("client_reference_id"), Some("abc123"));
        assert_eq!(get("metadata[reference]"), Some("abc123"));
        assert_eq!(
            get("success_url"),
            Some("https://tausvpn.net/account.html?paid=1")
        );
        assert_eq!(
            get("cancel_url"),
            Some("https://tausvpn.net/account.html?cancelled=1")
        );
        assert_eq!(get("customer_creation"), Some("if_required"));
        assert_eq!(get("payment_intent_data[statement_descriptor_suffix]"), Some("TAUSVPN"));
        assert_eq!(get("expires_at"), Some("4600"));
        assert!(get("customer_email").is_none() && get("customer").is_none());
        let one = session_form(plan("1m").unwrap(), "r", "https://x", 0);
        assert!(one.iter().any(|(_, v)| v == "TausVPN, 1 month"));
    }

    #[test]
    fn site_url() {
        assert_eq!(
            parse_site_url("https://tausvpn.net/\n").unwrap(),
            "https://tausvpn.net"
        );
        assert!(parse_site_url("http://tausvpn.net").is_err());
        assert!(parse_site_url("https://a b").is_err());
        assert!(parse_site_url("").is_err());
    }

    #[test]
    fn signature_accepts_valid() {
        assert!(verify_signature(
            SECRET,
            &sign(SECRET, NOW, BODY),
            BODY,
            NOW
        ));
        // Within the tolerance on both sides.
        assert!(verify_signature(
            SECRET,
            &sign(SECRET, NOW - 300, BODY),
            BODY,
            NOW
        ));
        assert!(verify_signature(
            SECRET,
            &sign(SECRET, NOW + 300, BODY),
            BODY,
            NOW
        ));
    }

    #[test]
    fn signature_rejects_wrong_secret_stale_and_tampered() {
        let h = sign(SECRET, NOW, BODY);
        assert!(!verify_signature(b"whsec_other", &h, BODY, NOW));
        assert!(!verify_signature(
            SECRET,
            &sign(SECRET, NOW - 301, BODY),
            BODY,
            NOW
        ));
        assert!(!verify_signature(
            SECRET,
            &sign(SECRET, NOW + 301, BODY),
            BODY,
            NOW
        ));
        assert!(!verify_signature(SECRET, &h, br#"{"type":"y"}"#, NOW));
        // Changing the timestamp invalidates the signature.
        let forged = h.replacen(&NOW.to_string(), &(NOW + 1).to_string(), 1);
        assert!(!verify_signature(SECRET, &forged, BODY, NOW));
        for bad in ["", "t=1", "v1=00", "t=abc,v1=00", "t=,v1=", "garbage"] {
            assert!(!verify_signature(SECRET, bad, BODY, NOW), "{bad:?}");
        }
        // No signature at all, or one that isn't hex.
        assert!(!verify_signature(SECRET, &format!("t={NOW}"), BODY, NOW));
        assert!(!verify_signature(
            SECRET,
            &format!("t={NOW},v1=zz"),
            BODY,
            NOW
        ));
    }

    #[test]
    fn any_of_several_v1_signatures_will_do() {
        let good = sign(SECRET, NOW, BODY);
        let sig = good.split_once("v1=").unwrap().1;
        let bad = "00".repeat(32);
        for h in [
            format!("t={NOW},v1={bad},v1={sig}"),
            format!("t={NOW},v1={sig},v1={bad}"),
            format!("t={NOW},v0={bad},v1={sig}"),
        ] {
            assert!(verify_signature(SECRET, &h, BODY, NOW), "{h}");
        }
        assert!(!verify_signature(
            SECRET,
            &format!("t={NOW},v1={bad},v1={bad}"),
            BODY,
            NOW
        ));
    }

    #[test]
    fn only_the_first_four_v1_are_considered() {
        let good = sign(SECRET, NOW, BODY);
        let sig = good.split_once("v1=").unwrap().1;
        let bad = "00".repeat(32);
        let with_good_at = |i: usize| {
            let v1: Vec<_> = (0..6)
                .map(|n| format!("v1={}", if n == i { sig } else { &bad }))
                .collect();
            format!("t={NOW},{}", v1.join(","))
        };
        assert!(verify_signature(SECRET, &with_good_at(3), BODY, NOW));
        assert!(!verify_signature(SECRET, &with_good_at(4), BODY, NOW));
    }
}
