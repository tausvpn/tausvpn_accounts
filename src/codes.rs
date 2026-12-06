//! Account numbers and voucher codes: generation, normalisation, hashing.

use hmac::{Hmac, Mac};
use rand::{Rng, RngCore, rngs::OsRng};
use sha2::Sha256;

pub type Hash = [u8; 32];

/// No 0/O, 1/I: codes get typed in from paper.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Length of an account number.
pub const NUMBER_DIGITS: usize = 20;

/// 20 random digits (~66 bits). Only the HMAC of this is ever stored.
pub fn new_number() -> String {
    (0..NUMBER_DIGITS)
        .map(|_| char::from(b'0' + OsRng.gen_range(0..10)))
        .collect()
}

/// `XXXXX-XXXXX-XXXXX-XXXXX`: 100 bits.
pub fn new_voucher() -> String {
    let mut s = String::with_capacity(23);
    for i in 0..20 {
        if i > 0 && i % 5 == 0 {
            s.push('-');
        }
        s.push(char::from(ALPHABET[OsRng.gen_range(0..32)]));
    }
    s
}

pub fn new_id() -> [u8; 16] {
    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    id
}

/// Accepts what a person might paste or pipe in: whitespace (also a trailing newline) and dashes are dropped.
/// Returns the 20 digits, or `None` if it isn't an account number.
pub fn normalize_number(s: &str) -> Option<String> {
    let n: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    (n.len() == NUMBER_DIGITS && n.bytes().all(|b| b.is_ascii_digit())).then_some(n)
}

/// Uppercased, spaces and dashes dropped. `None` if it can't be a voucher.
pub fn normalize_voucher(s: &str) -> Option<String> {
    let c: String = s
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (c.len() == 20 && c.bytes().all(|b| ALPHABET.contains(&b))).then_some(c)
}

fn mac(pepper: &[u8], domain: &[u8], value: &str) -> Hash {
    let mut m = Hmac::<Sha256>::new_from_slice(pepper).expect("HMAC takes any key length");
    m.update(domain);
    m.update(value.as_bytes());
    m.finalize().into_bytes().into()
}

/// `HMAC-SHA256(pepper, number)` of a normalised number.
pub fn hash_number(pepper: &[u8], number: &str) -> Hash {
    mac(pepper, b"", number)
}

/// Domain-separated from account numbers, so a voucher can't collide with one.
pub fn hash_voucher(pepper: &[u8], code: &str) -> Hash {
    mac(pepper, b"voucher:", code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_is_stable_and_keyed() {
        let a = hash_number(b"pepper", "12345678901234567890");
        assert_eq!(a, hash_number(b"pepper", "12345678901234567890"));
        assert_ne!(a, hash_number(b"other", "12345678901234567890"));
        assert_ne!(a, hash_number(b"pepper", "12345678901234567891"));
        // Known HMAC-SHA256 vector (computed with Python's hmac), so a dependency change can't silently re-key every account.
        assert_eq!(
            a.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "687fbfa766fe8c06b685bc9a4e2f1ea64f71af3015bd6346b4dfab07bbbb8dce"
        );
    }

    #[test]
    fn voucher_hash_is_domain_separated() {
        assert_ne!(hash_number(b"p", "ABCDE"), hash_voucher(b"p", "ABCDE"));
    }

    #[test]
    fn generated_codes_have_the_right_shape() {
        let n = new_number();
        assert_eq!(normalize_number(&n).as_deref(), Some(n.as_str()));
        let v = new_voucher();
        assert_eq!(v.len(), 23);
        assert!(normalize_voucher(&v).is_some());
        assert_eq!(n.len(), 20);
        assert_ne!(new_number(), new_number());
    }

    #[test]
    fn normalising() {
        assert_eq!(
            normalize_number("1234 5678-9012 3456 7890").unwrap(),
            "12345678901234567890"
        );
        assert!(normalize_number("123").is_none());
        assert!(normalize_number("1234567890123456789x").is_none());
        assert!(
            normalize_number("1234567890123456").is_none(),
            "old 16 digit numbers are gone"
        );
        assert!(normalize_number("123456789012345678901").is_none());
        assert_eq!(
            normalize_voucher("abcde-fghjk-mnpqr-stuvw").unwrap(),
            "ABCDEFGHJKMNPQRSTUVW"
        );
        assert!(normalize_voucher("ABCDE-FGHJK-MNPQR-STUV0").is_none());
    }
}
