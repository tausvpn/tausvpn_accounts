//! Admin subcommands. They talk to the database directly: there is no admin HTTP API.

use std::{
    io::{BufRead, IsTerminal, Write},
    path::Path,
};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::SigningKey;
use rand::{RngCore, rngs::OsRng};
use taus_library::pq;

use crate::{
    codes, secrets,
    store::{Method, Store},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    /// The account number is read from stdin.
    Credit {
        days: u32,
        method: Method,
    },
    /// The account number is read from stdin.
    Debit {
        days: u32,
    },
    /// Takes off the days of the credit with this provider reference: no account number.
    DebitReference {
        reference: String,
    },
    Prune,
    GenerateVouchers {
        days: u32,
        count: u32,
    },
    GenerateKey {
        out: Option<String>,
    },
    /// An ML-DSA-65 key for the exit list's `sig_pq`.
    GeneratePqKey {
        out: Option<String>,
    },
    /// Validates an exits file the way the service would; needs no environment.
    ExitsCheck {
        file: String,
    },
}

const MAX_DAYS: u32 = 3650;
const MAX_VOUCHERS: u32 = 10_000;
/// `prune` keeps accounts younger than this, so a person who just created one can still pay.
pub const PRUNE_AFTER_DAYS: u32 = 30;

pub const USAGE: &str = "usage:
  tausvpn_accounts [serve]
  tausvpn_accounts credit --days N --method cash|card|crypto|voucher   (account number on stdin)
  tausvpn_accounts debit <days>                                        (account number on stdin)
  tausvpn_accounts debit --reference ID                                (Stripe pi_... or BTCPay invoice id)
  tausvpn_accounts prune
  tausvpn_accounts vouchers generate --days N --count M
  tausvpn_accounts keys generate [--out FILE]
  tausvpn_accounts keys generate-pq [--out FILE]                       (ML-DSA-65 exit-list key, EXIT_LIST_PQ_KEY_FILE)
  tausvpn_accounts exits check FILE                                    (is this a valid exit list file?)";

/// `--name value` pairs after the positional arguments.
fn flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    let i = args
        .iter()
        .position(|a| a == name)
        .ok_or(format!("missing {name}"))?;
    args.get(i + 1)
        .map(String::as_str)
        .ok_or(format!("{name} needs a value"))
}

fn days(v: &str, name: &str) -> Result<u32, String> {
    let n: u32 = v.parse().map_err(|_| format!("{name} must be a number"))?;
    if (1..=MAX_DAYS).contains(&n) {
        Ok(n)
    } else {
        Err(format!("{name} must be 1 to {MAX_DAYS}"))
    }
}

/// A provider id: one printable word, so it can't hold anything surprising.
fn reference(v: &str) -> Result<String, String> {
    if (1..=255).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Ok(v.into())
    } else {
        Err("--reference must be a provider id (letters, digits, underscores)".into())
    }
}

fn count(args: &[String], name: &str, max: u32) -> Result<u32, String> {
    let n: u32 = flag(args, name)?
        .parse()
        .map_err(|_| format!("{name} must be a number"))?;
    if (1..=max).contains(&n) {
        Ok(n)
    } else {
        Err(format!("{name} must be 1 to {max}"))
    }
}

pub fn parse(args: &[String]) -> Result<Command, String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        [] | ["serve"] => Ok(Command::Serve),
        ["credit", rest @ ..] => {
            if rest.first().is_some_and(|r| !r.starts_with("--")) {
                return Err(
                    "the account number is read from stdin, not given as an argument".into(),
                );
            }
            Ok(Command::Credit {
                days: days(flag(args, "--days")?, "--days")?,
                method: flag(args, "--method")?.parse()?,
            })
        }
        ["debit", "--reference", r] => Ok(Command::DebitReference {
            reference: reference(r)?,
        }),
        ["debit", d] => Ok(Command::Debit {
            days: days(d, "<days>")?,
        }),
        ["prune"] => Ok(Command::Prune),
        ["vouchers", "generate", ..] => Ok(Command::GenerateVouchers {
            days: count(args, "--days", MAX_DAYS)?,
            count: count(args, "--count", MAX_VOUCHERS)?,
        }),
        ["exits", "check", file] => Ok(Command::ExitsCheck {
            file: (*file).into(),
        }),
        ["keys", "generate-pq", ..] => Ok(Command::GeneratePqKey {
            out: flag(args, "--out").ok().map(String::from),
        }),
        ["keys", "generate", ..] => Ok(Command::GenerateKey {
            out: flag(args, "--out").ok().map(String::from),
        }),
        _ => Err("unknown command".into()),
    }
}

/// One line from stdin, with a prompt on stderr if it is a terminal. Not echo-free:
/// pipe it in (`pass show ... | tausvpn_accounts credit ...`) where that matters.
pub fn read_number() -> Result<String, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("account number: ");
        let _ = std::io::stderr().flush();
    }
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line)
}

async fn find<S: Store>(store: &S, pepper: &[u8], number: &str) -> Result<i64, String> {
    let digits = codes::NUMBER_DIGITS;
    let number =
        codes::normalize_number(number).ok_or(format!("not a {digits} digit account number"))?;
    let account = store
        .find_account(&codes::hash_number(pepper, &number))
        .await
        .map_err(|e| e.to_string())?
        .ok_or("no such account")?;
    Ok(account.id)
}

/// Adds time to an account, e.g. for cash received by mail. Returns the new `paid_until`.
pub async fn credit<S: Store>(
    store: &S,
    pepper: &[u8],
    number: &str,
    days: u32,
    method: Method,
    now: u64,
) -> Result<u64, String> {
    let id = find(store, pepper, number).await?;
    store
        .credit(id, days, method, now)
        .await
        .map_err(|e| e.to_string())
}

/// Takes time off an account, e.g. after a refund. Returns the new `paid_until`.
pub async fn debit<S: Store>(
    store: &S,
    pepper: &[u8],
    number: &str,
    days: u32,
) -> Result<u64, String> {
    let id = find(store, pepper, number).await?;
    store.debit(id, days).await.map_err(|e| e.to_string())
}

/// Takes off the days that a payment credited, e.g. after a refund or chargeback.
/// Returns the new `paid_until`. Running it twice for one payment takes the days off twice.
pub async fn debit_reference<S: Store>(store: &S, reference: &str) -> Result<u64, String> {
    store
        .debit_reference(reference)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!("no credit with that reference (they are kept {REFERENCE_MAX_AGE_DAYS} days)")
        })
}

/// `prune` deletes checkouts that were never completed after this many days. A card
/// checkout expires within an hour; a crypto invoice can be paid late, so it stays longer.
const CARD_CHECKOUT_MAX_AGE_DAYS: u32 = 2;
const CRYPTO_CHECKOUT_MAX_AGE_DAYS: u32 = 14;
/// `prune` forgets the provider reference of a credit after this many days: that is how long
/// a refund or chargeback can be matched to an account.
pub const REFERENCE_MAX_AGE_DAYS: u32 = 180;

/// Deletes checkouts that were started and not paid.
pub async fn prune_checkouts<S: Store>(store: &S, now: u64) -> Result<u64, String> {
    store
        .prune_checkouts(
            now,
            CARD_CHECKOUT_MAX_AGE_DAYS,
            CRYPTO_CHECKOUT_MAX_AGE_DAYS,
        )
        .await
        .map_err(|e| e.to_string())
}

/// Clears the provider reference of credits older than `REFERENCE_MAX_AGE_DAYS`.
pub async fn prune_references<S: Store>(store: &S, now: u64) -> Result<u64, String> {
    store
        .prune_references(now, REFERENCE_MAX_AGE_DAYS)
        .await
        .map_err(|e| e.to_string())
}

/// Deletes accounts that never paid, have no credits and are older than `PRUNE_AFTER_DAYS`.
pub async fn prune<S: Store>(store: &S, now: u64) -> Result<u64, String> {
    store
        .prune(now, PRUNE_AFTER_DAYS)
        .await
        .map_err(|e| e.to_string())
}

/// Stores the hashes and returns the codes. They exist in the clear only in this return value.
pub async fn generate_vouchers<S: Store>(
    store: &S,
    pepper: &[u8],
    days: u32,
    count: u32,
) -> Result<Vec<String>, String> {
    let codes: Vec<String> = (0..count).map(|_| codes::new_voucher()).collect();
    let hashes: Vec<_> = codes
        .iter()
        .map(|c| codes::hash_voucher(pepper, &codes::normalize_voucher(c).expect("own format")))
        .collect();
    store
        .add_vouchers(days, &hashes)
        .await
        .map_err(|e| e.to_string())?;
    Ok(codes)
}

/// Writes a new signing key (base64 seed) that must not exist yet, readable by the owner only.
/// Returns the base64 public key, which the exits need.
pub fn generate_key(path: &Path) -> std::io::Result<String> {
    #[cfg(not(unix))]
    eprintln!(
        "warning: no access control is applied to the key file on this platform; restrict it yourself"
    );
    let key = SigningKey::generate(&mut OsRng);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    writeln!(f, "{}", B64.encode(key.to_bytes()))?;
    Ok(B64.encode(key.verifying_key().to_bytes()))
}

/// Like `generate_key` for an ML-DSA-65 key: the file holds `mldsa65-seed:<base64 seed>`, mode
/// 0600, and the base64 public key is returned. See `taus_library::pq`.
pub fn generate_pq_key(path: &Path) -> std::io::Result<String> {
    #[cfg(not(unix))]
    eprintln!(
        "warning: no access control is applied to the key file on this platform; restrict it yourself"
    );
    let mut seed = pq::Zeroizing::new([0u8; pq::SEED_LEN]);
    OsRng.fill_bytes(&mut *seed);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)?.write_all(pq::seed_file_text(&seed).as_bytes())?;
    Ok(pq::encode_key(&pq::public_key(&pq::signing_key(&seed))))
}

pub fn load_pq_key(path: &Path) -> Result<pq::SigningKey, String> {
    let text = pq::Zeroizing::new(secrets::read_private(path)?);
    let key = pq::parse_seed_file(&text)
        .ok_or("post-quantum key file is not an mldsa65-seed key (keys generate-pq)")?;
    // The test seeds are public: a service signing with one would sign for anyone.
    if pq::is_test_key(&pq::public_key(&key)) {
        return Err("post-quantum key file holds the published TEST key".into());
    }
    Ok(key)
}

pub fn load_key(path: &Path) -> Result<SigningKey, String> {
    let text = secrets::read_private(path)?;
    let seed: [u8; 32] = B64
        .decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("signing key file is not a base64 32 byte key")?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{DAY, Memory};

    const NUMBER: &str = "12345678901234567890";

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses() {
        assert_eq!(parse(&[]), Ok(Command::Serve));
        assert_eq!(
            parse(&args("credit --days 30 --method cash")),
            Ok(Command::Credit {
                days: 30,
                method: Method::Cash
            })
        );
        assert_eq!(parse(&args("debit 5")), Ok(Command::Debit { days: 5 }));
        assert_eq!(parse(&args("prune")), Ok(Command::Prune));
        assert_eq!(
            parse(&args("vouchers generate --days 30 --count 5")),
            Ok(Command::GenerateVouchers { days: 30, count: 5 })
        );
        assert_eq!(
            parse(&args("keys generate")),
            Ok(Command::GenerateKey { out: None })
        );
        assert_eq!(
            parse(&args("exits check /tmp/exits.json")),
            Ok(Command::ExitsCheck {
                file: "/tmp/exits.json".into()
            })
        );
        for bad in ["exits", "exits check", "exits check a b", "exits verify a"] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
        assert!(parse(&args("credit --days 0 --method cash")).is_err());
        assert!(parse(&args("credit --days 5 --method gold")).is_err());
        assert!(parse(&args("credit --days 5")).is_err());
        assert!(parse(&args("debit")).is_err());
        assert!(parse(&args("debit 0")).is_err());
        assert!(parse(&args("debit x")).is_err());
        assert_eq!(
            parse(&args("debit --reference pi_3Abc")),
            Ok(Command::DebitReference {
                reference: "pi_3Abc".into()
            })
        );
        for bad in [
            "debit --reference",
            "debit --reference a/b",
            "debit --reference 5 x",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
        assert!(parse(&args("prune now")).is_err());
        assert!(parse(&args("frobnicate")).is_err());
    }

    #[test]
    fn number_is_not_an_argument() {
        // The positional form is gone: a number on the command line would end up in shell history.
        let e = parse(&args(&format!("credit {NUMBER} --days 30 --method cash"))).unwrap_err();
        assert!(e.contains("stdin"), "{e}");
    }

    #[tokio::test]
    async fn credit_through_the_store() {
        let store = Memory::default();
        let hash = codes::hash_number(b"p", NUMBER);
        store.create_account(hash, 0).await.unwrap();
        let until = credit(
            &store,
            b"p",
            "1234 5678 9012 3456 7890\n",
            30,
            Method::Cash,
            1000,
        )
        .await;
        assert_eq!(until, Ok(DAY + 30 * DAY));
        assert_eq!(
            store.find_account(&hash).await.unwrap().unwrap().paid_until,
            31 * DAY
        );
        assert!(
            credit(&store, b"p", &"0".repeat(20), 1, Method::Cash, 0)
                .await
                .is_err()
        );
        for short in ["12", "1234567890123456"] {
            assert!(
                credit(&store, b"p", short, 1, Method::Cash, 0)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn debit_through_the_store() {
        let store = Memory::default();
        store
            .create_account(codes::hash_number(b"p", NUMBER), 0)
            .await
            .unwrap();
        credit(&store, b"p", NUMBER, 30, Method::Cash, 0)
            .await
            .unwrap();
        assert_eq!(debit(&store, b"p", NUMBER, 10).await, Ok(21 * DAY));
        assert_eq!(debit(&store, b"p", NUMBER, 100).await, Ok(0));
        assert!(debit(&store, b"p", &"0".repeat(20), 1).await.is_err());
    }

    #[tokio::test]
    async fn debit_reference_through_the_store() {
        use crate::store::Checkout;
        let store = Memory::default();
        store.create_account([1; 32], 0).await.unwrap();
        let c = Checkout {
            reference: "r",
            provider_id: "cs_1",
            method: Method::Card,
            account: 1,
            plan: "1m",
            days: 30,
            usd_cents: 500,
        };
        store.add_checkout(&c, 0).await.unwrap();
        store
            .complete_checkout("r", Method::Card, "cs_1", 500, "pi_1", 0)
            .await
            .unwrap();
        assert_eq!(debit_reference(&store, "pi_1").await, Ok(DAY));
        assert!(debit_reference(&store, "pi_2").await.is_err());
    }

    #[tokio::test]
    async fn prune_windows() {
        use crate::store::Checkout;
        let store = Memory::default();
        store.create_account([1; 32], 0).await.unwrap();
        for (r, m) in [("card", Method::Card), ("crypto", Method::Crypto)] {
            let c = Checkout {
                reference: r,
                provider_id: r,
                method: m,
                account: 1,
                plan: "1m",
                days: 30,
                usd_cents: 500,
            };
            store.add_checkout(&c, 7).await.unwrap();
        }
        assert_eq!(prune_checkouts(&store, 2 * DAY).await, Ok(0));
        assert_eq!(
            prune_checkouts(&store, 3 * DAY).await,
            Ok(1),
            "card goes after 2 days"
        );
        assert_eq!(prune_checkouts(&store, 14 * DAY).await, Ok(0));
        assert_eq!(
            prune_checkouts(&store, 15 * DAY).await,
            Ok(1),
            "crypto after 14"
        );
        store
            .add_checkout(
                &Checkout {
                    reference: "x",
                    provider_id: "cs_x",
                    method: Method::Card,
                    account: 1,
                    plan: "1m",
                    days: 30,
                    usd_cents: 500,
                },
                0,
            )
            .await
            .unwrap();
        store
            .complete_checkout("x", Method::Card, "cs_x", 500, "pi_x", 0)
            .await
            .unwrap();
        assert_eq!(prune_references(&store, 180 * DAY).await, Ok(0));
        assert_eq!(prune_references(&store, 181 * DAY).await, Ok(1));
        assert!(debit_reference(&store, "pi_x").await.is_err());
    }

    #[tokio::test]
    async fn prune_through_the_store() {
        let store = Memory::default();
        store.create_account([1; 32], 0).await.unwrap();
        assert_eq!(prune(&store, 29 * DAY).await, Ok(0));
        assert_eq!(prune(&store, 31 * DAY).await, Ok(1));
    }

    #[tokio::test]
    async fn generated_vouchers_redeem_once() {
        let store = Memory::default();
        store.create_account([1; 32], 0).await.unwrap();
        let codes = generate_vouchers(&store, b"p", 10, 3).await.unwrap();
        assert_eq!(codes.len(), 3);
        let hash = codes::hash_voucher(b"p", &codes::normalize_voucher(&codes[0]).unwrap());
        assert_eq!(
            store.redeem(&hash, 1, 0).await.unwrap(),
            Some((11 * DAY, 10))
        );
        assert_eq!(store.redeem(&hash, 1, 0).await.unwrap(), None);
    }

    #[test]
    fn key_file_round_trips_and_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("taus-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("signing.key");
        let public = generate_key(&path).unwrap();
        let key = load_key(&path).unwrap();
        assert_eq!(B64.encode(key.verifying_key().to_bytes()), public);
        assert!(generate_key(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pq_key_file_round_trips_and_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("taus-pq-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("exit-list-pq.key");
        let public = generate_pq_key(&path).unwrap();
        let key = load_pq_key(&path).unwrap();
        assert_eq!(pq::encode_key(&pq::public_key(&key)), public);
        assert!(generate_pq_key(&path).is_err());
        // The Ed25519 key file format is not accepted as a PQ key.
        let ed = dir.join("ed.key");
        generate_key(&ed).unwrap();
        assert!(load_pq_key(&ed).is_err());
        // The published test keys are refused at load.
        for n in [0x51u8, 0x52] {
            let test = dir.join(format!("test{n}.key"));
            std::fs::write(&test, pq::seed_file_text(&[n; 32]).as_bytes()).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&test, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
            assert!(load_pq_key(&test).unwrap_err().contains("TEST"), "{n}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parses_generate_pq() {
        assert_eq!(parse(&args("keys generate-pq")), Ok(Command::GeneratePqKey { out: None }));
        assert_eq!(
            parse(&args("keys generate-pq --out /tmp/k")),
            Ok(Command::GeneratePqKey { out: Some("/tmp/k".into()) })
        );
    }
}
