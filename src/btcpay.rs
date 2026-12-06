//! Crypto payments through a self-hosted BTCPay Server (Greenfield API): the invoice
//! request, the two API calls and webhook signature verification. The HTTP handlers are in
//! `api.rs`.
//!
//! Like Stripe, BTCPay never sees an account number. It gets a random one-time reference as
//! `metadata.orderId`, and `pending_checkouts` maps that back to an account. No buyer email,
//! name or address is sent.

use std::{future::Future, pin::Pin};

use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::{
    card::{Created, Plan},
    secrets::unhex,
};

pub type Call<'a, T> = Pin<Box<dyn Future<Output = Result<T, &'static str>> + Send + 'a>>;

/// The two BTCPay calls we make. A trait so tests don't need a server. Errors are fixed
/// texts: they are logged, so they carry nothing.
pub trait Btcpay: Send + Sync {
    /// Creates an invoice from the request body: its id and `checkoutLink`.
    fn create_invoice<'a>(&'a self, body: &'a Value) -> Call<'a, Created>;
    /// Fetches an invoice, the authority on whether and for how much it was paid.
    fn invoice<'a>(&'a self, invoice_id: &'a str) -> Call<'a, Invoice>;
}

/// The parts of an invoice we check before crediting.
#[derive(Clone)]
pub struct Invoice {
    pub status: String,
    pub currency: String,
    /// Decimal dollars as BTCPay sends them, e.g. `15.00`.
    pub amount: String,
    /// `metadata.orderId`.
    pub order_id: Option<String>,
}

impl Invoice {
    /// The amount in cents, if the invoice is `Settled` and in USD.
    pub fn settled_usd_cents(&self) -> Option<u32> {
        (self.status == "Settled" && self.currency == "USD")
            .then(|| parse_cents(&self.amount))
            .flatten()
    }
}

/// `15`, `15.5` or `15.00` as cents. Extra decimals must be zeros: anything else is not an
/// amount we could have asked for.
fn parse_cents(s: &str) -> Option<u32> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits = |d: &str| d.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(frac) || whole.len() > 8 {
        return None;
    }
    let (frac, rest) = frac.split_at(frac.len().min(2));
    if rest.bytes().any(|b| b != b'0') {
        return None;
    }
    let cents = format!("{frac:0<2}").parse::<u32>().ok()?;
    whole
        .parse::<u32>()
        .ok()?
        .checked_mul(100)?
        .checked_add(cents)
}

/// Crypto payments are on: all four settings were configured.
pub struct Crypto {
    pub btcpay: Box<dyn Btcpay>,
    /// Raw bytes of the webhook secret: the HMAC key.
    pub webhook_secret: Vec<u8>,
    /// No trailing slash.
    pub site_url: String,
}

pub struct BtcpayHttp {
    client: reqwest::Client,
    /// `{BTCPAY_URL}/api/v1/stores/{store id}`
    store_url: String,
    /// The `Authorization` header value.
    auth: String,
}

impl BtcpayHttp {
    pub fn new(url: &str, store_id: &str, api_key: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            // The API key must never follow a redirect.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client with a timeout");
        Self {
            client,
            store_url: format!("{url}/api/v1/stores/{store_id}"),
            auth: format!("token {api_key}"),
        }
    }
}

impl Btcpay for BtcpayHttp {
    fn create_invoice<'a>(&'a self, body: &'a Value) -> Call<'a, Created> {
        Box::pin(async move {
            let res = self
                .client
                .post(format!("{}/invoices", self.store_url))
                .header("authorization", &self.auth)
                .json(body)
                .send()
                .await
                .map_err(|_| "btcpay request failed")?;
            if !res.status().is_success() {
                return Err("btcpay refused the request");
            }
            let v: Value = res.json().await.map_err(|_| "bad btcpay response")?;
            match (
                v["id"].as_str().filter(|id| is_id(id)),
                v["checkoutLink"].as_str(),
            ) {
                (Some(id), Some(url)) => Ok(Created {
                    id: id.into(),
                    url: url.into(),
                }),
                _ => Err("no usable id or checkoutLink in btcpay response"),
            }
        })
    }

    fn invoice<'a>(&'a self, invoice_id: &'a str) -> Call<'a, Invoice> {
        Box::pin(async move {
            // `invoice_id` passed `is_id`, so it can't change the path.
            let res = self
                .client
                .get(format!("{}/invoices/{invoice_id}", self.store_url))
                .header("authorization", &self.auth)
                .send()
                .await
                .map_err(|_| "btcpay request failed")?;
            if !res.status().is_success() {
                return Err("btcpay refused the request");
            }
            let v: Value = res.json().await.map_err(|_| "bad btcpay response")?;
            let text = |x: &Value| x.as_str().unwrap_or_default().to_owned();
            Ok(Invoice {
                status: text(&v["status"]),
                currency: text(&v["currency"]),
                amount: text(&v["amount"]),
                order_id: v["metadata"]["orderId"].as_str().map(String::from),
            })
        })
    }
}

/// `https://pay.example.net` or `https://pay.example.net/`. https only: the API key is sent here.
pub fn parse_url(s: &str) -> Result<String, String> {
    let s = s.trim().trim_end_matches('/');
    let ok = s.len() > "https://".len()
        && s.starts_with("https://")
        && !s.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(s.into())
    } else {
        Err("BTCPAY_URL must be an https:// URL".into())
    }
}

/// BTCPay store and invoice ids are short alphanumeric strings. Checking keeps anything else
/// (slashes, dots, `?`) out of the URL path.
pub fn is_id(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn parse_store_id(s: &str) -> Result<String, String> {
    let s = s.trim();
    if is_id(s) {
        Ok(s.into())
    } else {
        Err("BTCPAY_STORE_ID must be letters and digits only".into())
    }
}

/// Decimal dollars as BTCPay wants them: `15.00`.
fn usd(cents: u32) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// The body for `POST .../invoices`. Holds the one-time `reference` and nothing that
/// identifies an account or a buyer.
pub fn invoice_request(plan: &Plan, reference: &str, site_url: &str) -> Value {
    json!({
        "amount": usd(plan.usd_cents()),
        "currency": "USD",
        "metadata": { "orderId": reference },
        "checkout": {
            "redirectURL": format!("{site_url}/account.html?paid=1"),
            "redirectAutomatically": true,
            // Underpaying by any margin leaves the invoice unsettled.
            "paymentTolerance": 0,
        },
    })
}

/// `BTCPay-Sig: sha256=<hex>`, an HMAC-SHA256 of the raw body. There is no timestamp, so
/// replays are stopped by the credit being once per invoice, not here.
pub fn verify_signature(secret: &[u8], header: &str, body: &[u8]) -> bool {
    let Some(sig) = header.trim().strip_prefix("sha256=").and_then(unhex) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    // `verify_slice` compares in constant time.
    mac.verify_slice(&sig).is_ok()
}

/// A valid `BTCPay-Sig` header, for tests.
#[cfg(test)]
pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", crate::card::hex(&mac.finalize().into_bytes()))
}

/// The settings, already read: URL, store id, API key and webhook secret. All present means
/// on, none means off, and anything in between is a mistake, not a choice.
pub fn all_or_none(
    url: Option<String>,
    store: Option<String>,
    key: Option<String>,
    hook: Option<String>,
) -> Result<Option<[String; 4]>, String> {
    match (url, store, key, hook) {
        (Some(u), Some(s), Some(k), Some(h)) => Ok(Some([
            parse_url(&u)?,
            parse_store_id(&s)?,
            crate::secrets::parse_token(&k, "BTCPAY_API_KEY_FILE")?,
            crate::secrets::parse_token(&h, "BTCPAY_WEBHOOK_SECRET_FILE")?,
        ])),
        (None, None, None, None) => Ok(None),
        _ => Err(
            "set all of BTCPAY_URL, BTCPAY_STORE_ID, BTCPAY_API_KEY_FILE and \
                  BTCPAY_WEBHOOK_SECRET_FILE, or none"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card::plan;

    const SECRET: &[u8] = b"hook-secret";
    const BODY: &[u8] = br#"{"type":"InvoiceSettled"}"#;

    #[test]
    fn request_has_the_plan_and_no_account() {
        let v = invoice_request(plan("3m").unwrap(), "abc123", "https://tausvpn.net");
        assert_eq!(v["amount"], "15.00");
        assert_eq!(v["currency"], "USD");
        assert_eq!(v["metadata"]["orderId"], "abc123");
        assert_eq!(
            v["checkout"]["redirectURL"],
            "https://tausvpn.net/account.html?paid=1"
        );
        assert_eq!(v["checkout"]["redirectAutomatically"], true);
        assert_eq!(v["checkout"]["paymentTolerance"], 0);
        // Only these fields, and no buyer data in metadata.
        let top: Vec<_> = v.as_object().unwrap().keys().collect();
        assert_eq!(top, ["amount", "checkout", "currency", "metadata"]);
        assert_eq!(v["metadata"].as_object().unwrap().len(), 1);
        assert_eq!(
            invoice_request(plan("1m").unwrap(), "r", "https://x")["amount"],
            "5.00"
        );
    }

    #[test]
    fn settled_invoices_in_usd_give_cents() {
        let inv = |status: &str, currency: &str, amount: &str| Invoice {
            status: status.into(),
            currency: currency.into(),
            amount: amount.into(),
            order_id: None,
        };
        assert_eq!(
            inv("Settled", "USD", "15.00").settled_usd_cents(),
            Some(1500)
        );
        assert_eq!(inv("Settled", "USD", "5").settled_usd_cents(), Some(500));
        assert_eq!(inv("Settled", "USD", "5.5").settled_usd_cents(), Some(550));
        assert_eq!(
            inv("Settled", "USD", "5.0000").settled_usd_cents(),
            Some(500)
        );
        for (status, currency, amount) in [
            ("Processing", "USD", "15.00"),
            ("Expired", "USD", "15.00"),
            ("Invalid", "USD", "15.00"),
            ("settled", "USD", "15.00"),
            ("Settled", "EUR", "15.00"),
            ("Settled", "usd", "15.00"),
            ("Settled", "USD", "15.001"),
            ("Settled", "USD", "-1"),
            ("Settled", "USD", ""),
            ("Settled", "USD", "."),
            ("Settled", "USD", "1e3"),
            ("Settled", "USD", "99999999999"),
        ] {
            assert_eq!(
                inv(status, currency, amount).settled_usd_cents(),
                None,
                "{status} {currency} {amount}"
            );
        }
    }

    #[test]
    fn amounts() {
        assert_eq!(usd(500), "5.00");
        assert_eq!(usd(6000), "60.00");
        assert_eq!(usd(1), "0.01");
    }

    #[test]
    fn urls_and_ids() {
        assert_eq!(
            parse_url(" https://pay.example.net/\n").unwrap(),
            "https://pay.example.net"
        );
        for bad in [
            "http://pay.example.net",
            "https://",
            "",
            "https://a b",
            "http://localhost",
        ] {
            assert!(parse_url(bad).is_err(), "{bad:?}");
        }
        assert!(parse_store_id("AbC123\n").is_ok());
        for bad in ["", "a/b", "a?b", "..", "a b", &"a".repeat(65)] {
            assert!(!is_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn signature_accepts_valid() {
        assert!(verify_signature(SECRET, &sign(SECRET, BODY), BODY));
    }

    #[test]
    fn signature_rejects_everything_else() {
        let good = sign(SECRET, BODY);
        assert!(!verify_signature(b"other", &good, BODY));
        assert!(!verify_signature(
            SECRET,
            &good,
            br#"{"type":"InvoiceSettled "}"#
        ));
        let hex = good.strip_prefix("sha256=").unwrap();
        for bad in [
            "",
            "sha256=",
            "sha256=zz",
            "sha256=00",
            hex,
            &format!("sha1={hex}"),
            &format!("sha256={hex}00"),
            &format!("SHA256={hex}"),
        ] {
            assert!(!verify_signature(SECRET, bad, BODY), "{bad:?}");
        }
    }

    #[test]
    fn all_or_none_of_the_settings() {
        let s = |v: &str| Some(v.to_owned());
        assert!(all_or_none(None, None, None, None).unwrap().is_none());
        let all = all_or_none(s("https://p.net/"), s("Store1"), s("key\n"), s("hook"))
            .unwrap()
            .unwrap();
        assert_eq!(all, ["https://p.net", "Store1", "key", "hook"]);
        // Any one missing, in turn, is an error.
        let full = [s("https://p.net"), s("Store1"), s("key"), s("hook")];
        for i in 0..4 {
            let mut v = full.clone();
            v[i] = None;
            let [a, b, c, d] = v;
            assert!(all_or_none(a, b, c, d).is_err(), "missing {i}");
        }
        for i in 0..4 {
            let mut v = [None, None, None, None];
            v[i] = full[i].clone();
            let [a, b, c, d] = v;
            assert!(all_or_none(a, b, c, d).is_err(), "only {i}");
        }
        assert!(all_or_none(s("http://p.net"), s("S"), s("k"), s("h")).is_err());
    }
}
