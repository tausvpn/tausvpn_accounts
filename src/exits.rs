//! The signed exit list served at `GET /v1/exits`.
//!
//! `EXITS_FILE` is a JSON array of exits (public data, written by the operator). It is read and
//! signed at request time and the answer is kept for `REFRESH` seconds, so an edit shows
//! within a minute with no signal or restart, and `issued_at` never gets old while the
//! service runs. A file that turns bad is not read again until the next refresh, is logged at
//! most once a minute, and the last good list keeps being served, signed afresh. The signing
//! key is a long-lived one that clients embed.

use std::{io::Read, path::Path, path::PathBuf, sync::Mutex};

use ed25519_dalek::SigningKey;
use taus_library::exits::{Exit, ExitList, VERSION, sign_exit_list};
use taus_library::pq;

/// How long a signed answer (or a refusal) is reused, in seconds. Also the least time between
/// two log lines about a broken file.
const REFRESH: u64 = 60;
/// The file is a few KiB; refuse to slurp anything big.
const MAX_FILE: u64 = 256 * 1024;

pub struct ExitFeed {
    file: PathBuf,
    key: SigningKey,
    /// The ML-DSA-65 key for `sig_pq`; none while it is being rolled out.
    pq: Option<pq::SigningKey>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The last list that parsed.
    good: Option<Vec<Exit>>,
    /// `(when, answer)`: the signed envelope, or why there is none.
    answer: Option<(u64, Result<String, String>)>,
    /// When the file's problem was last logged.
    logged: Option<u64>,
}

impl ExitFeed {
    pub fn new(file: PathBuf, key: SigningKey, pq: Option<pq::SigningKey>) -> Self {
        Self { file, key, pq, state: Mutex::default() }
    }

    /// The signed envelope as of `now` (unix seconds). Errors only if the file has never
    /// held a valid list since start; the error is kept for `REFRESH` seconds as well.
    pub fn envelope(&self, now: u64) -> Result<String, String> {
        // The lock covers the read and the signature (both tiny), so a burst of requests
        // does the work once.
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, answer)) = &st.answer
            && now >= *at
            && now - at < REFRESH
        {
            return answer.clone();
        }
        match read_list(&self.file, now) {
            Ok(list) => st.good = Some(list.exits),
            Err(e) => {
                if st.logged.is_none_or(|at| now < at || now - at >= REFRESH) {
                    st.logged = Some(now);
                    eprintln!("exit list: {e}");
                }
                if st.good.is_none() {
                    st.answer = Some((now, Err(e.clone())));
                    return Err(e);
                }
            }
        }
        let exits = st.good.clone().unwrap_or_default();
        let envelope = sign_exit_list(&self.key, self.pq.as_ref(), &ExitList { v: VERSION, issued_at: now, exits });
        st.answer = Some((now, Ok(envelope.clone())));
        Ok(envelope)
    }
}

/// The file as a validated list issued at `now`.
fn read_list(path: &Path, now: u64) -> Result<ExitList, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE).read_to_string(&mut text))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    parse_list(&text, now)
}

/// `tausvpn-accounts exits check FILE`: how many exits the file holds, or why it is refused.
pub fn check_file(path: &Path) -> Result<usize, String> {
    read_list(path, 0).map(|l| l.exits.len())
}

/// The file's text as a validated list issued at `now`.
fn parse_list(text: &str, now: u64) -> Result<ExitList, String> {
    let exits: Vec<Exit> =
        serde_json::from_str(text).map_err(|e| format!("not a list of exits: {e}"))?;
    let list = ExitList { v: VERSION, issued_at: now, exits };
    list.validate().map_err(|e| e.to_string())?;
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use taus_library::exits::{MAX_AGE, verify_exit_list};

    const EXIT: &str = r#"{"id":"no-osl-1","country":"NO","city":"Oslo","api_url":"https://203.0.113.5:8443",
        "api_cert":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n","wg_endpoint":"203.0.113.5:51820"}"#;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[3; 32])
    }

    fn file(name: &str, text: Option<&str>) -> PathBuf {
        let path = std::env::temp_dir().join(format!("taus-exits-{}-{name}", std::process::id()));
        match text {
            Some(t) => std::fs::write(&path, t).unwrap(),
            None => drop(std::fs::remove_file(&path)),
        }
        path
    }

    #[test]
    fn parses_only_valid_lists() {
        assert_eq!(parse_list(&format!("[{EXIT}]"), 7).unwrap().issued_at, 7);
        assert!(parse_list("[]", 7).is_err());
        assert!(parse_list("{}", 7).is_err());
        assert!(
            parse_list(&format!("[{EXIT},{EXIT}]"), 7)
                .unwrap_err()
                .contains("duplicate")
        );
        assert!(parse_list(&EXIT.replace("https", "http"), 7).is_err());
        assert!(parse_list(&format!("[{}]", EXIT.replace("NO", "no")), 7).is_err());
    }

    #[test]
    fn signs_reuses_and_rereads() {
        let path = file("reuse", Some(&format!("[{EXIT}]")));
        let feed = ExitFeed::new(path.clone(), key(), None);
        let keys = [key().verifying_key()];
        let first = feed.envelope(1_000).unwrap();
        assert_eq!(
            verify_exit_list(&first, &keys, &[], 1_000, MAX_AGE)
                .unwrap()
                .exits
                .len(),
            1
        );
        // Within the window: the same answer, even if the file changed.
        std::fs::write(
            &path,
            format!("[{EXIT},{}]", EXIT.replace("no-osl-1", "no-osl-2")),
        )
        .unwrap();
        assert_eq!(feed.envelope(1_000 + REFRESH - 1).unwrap(), first);
        // After it: re-read and signed again at the new time.
        let list = verify_exit_list(
            &feed.envelope(1_000 + REFRESH).unwrap(),
            &keys,
            &[],
            2_000,
            MAX_AGE,
        )
        .unwrap();
        assert_eq!((list.exits.len(), list.issued_at), (2, 1_000 + REFRESH));
        // A clock that went backwards does not serve a list from its future.
        assert_eq!(
            verify_exit_list(&feed.envelope(10).unwrap(), &keys, &[], 10, MAX_AGE)
                .unwrap()
                .issued_at,
            10
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn signs_sig_pq_only_with_a_pq_key() {
        let path = file("pq", Some(&format!("[{EXIT}]")));
        let keys = [key().verifying_key()];
        let pq_key = || pq::signing_key(&[5; 32]);
        let pq_pub = [pq::public_key(&pq_key())];
        let plain = ExitFeed::new(path.clone(), key(), None).envelope(1_000).unwrap();
        assert!(!plain.contains("sig_pq"), "rollout: Ed25519 only");
        assert!(verify_exit_list(&plain, &keys, &[], 1_000, MAX_AGE).is_ok());
        assert!(verify_exit_list(&plain, &keys, &pq_pub, 1_000, MAX_AGE).is_err());
        let dual = ExitFeed::new(path.clone(), key(), Some(pq_key())).envelope(1_000).unwrap();
        assert!(verify_exit_list(&dual, &keys, &pq_pub, 1_000, MAX_AGE).is_ok());
        assert!(verify_exit_list(&dual, &keys, &[], 1_000, MAX_AGE).is_ok(), "old clients ignore sig_pq");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_or_broken_file_is_an_error() {
        let feed = ExitFeed::new(file("missing", None), key(), None);
        assert!(feed.envelope(1).is_err());
        let feed = ExitFeed::new(file("broken", Some("[{")), key(), None);
        assert!(feed.envelope(1).is_err());
        let _ = std::fs::remove_file(file("broken", None));
    }

    #[test]
    fn a_refusal_is_kept_for_the_refresh_interval_and_logged_once() {
        let path = file("cached-error", Some("[{"));
        let feed = ExitFeed::new(path.clone(), key(), None);
        let first = feed.envelope(1_000).unwrap_err();
        // The file is fixed, but the refusal stands until the interval is over.
        std::fs::write(&path, format!("[{EXIT}]")).unwrap();
        assert_eq!(feed.envelope(1_000 + REFRESH - 1).unwrap_err(), first);
        assert!(feed.envelope(1_000 + REFRESH).is_ok());
        assert_eq!(feed.state.lock().unwrap().logged, Some(1_000), "one line for the whole minute");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn the_last_good_list_is_served_again_while_the_file_is_broken() {
        let path = file("last-good", Some(&format!("[{EXIT}]")));
        let feed = ExitFeed::new(path.clone(), key(), None);
        let keys = [key().verifying_key()];
        feed.envelope(1_000).unwrap();
        std::fs::write(&path, "[{").unwrap();
        let t = 1_000 + REFRESH;
        let list = verify_exit_list(&feed.envelope(t).unwrap(), &keys, &[], t, MAX_AGE).unwrap();
        assert_eq!((list.exits.len(), list.issued_at), (1, t), "re-signed, so it does not age");
        // Logged now (a minute after the first good read), then quiet until a minute has passed.
        assert_eq!(feed.state.lock().unwrap().logged, Some(t));
        std::fs::write(&path, format!("[{EXIT},{}]", EXIT.replace("no-osl-1", "no-osl-2"))).unwrap();
        let t = t + REFRESH;
        assert_eq!(verify_exit_list(&feed.envelope(t).unwrap(), &keys, &[], t, MAX_AGE).unwrap().exits.len(), 2);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn exits_check_accepts_only_a_good_file() {
        let good = file("check-good", Some(&format!("[{EXIT}]")));
        assert_eq!(check_file(&good), Ok(1));
        let bad = file("check-bad", Some(&format!("[{}]", EXIT.replace("203.0.113.5:51820", "exit.example.com:1"))));
        assert!(check_file(&bad).unwrap_err().contains("wg_endpoint"));
        assert!(check_file(&file("check-none", None)).is_err());
        std::fs::write(&bad, "[]").unwrap();
        assert!(check_file(&bad).is_err());
        for p in [good, bad] {
            std::fs::remove_file(p).unwrap();
        }
    }
}
