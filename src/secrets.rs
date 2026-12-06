//! Secret files: the pepper, the ticket signing key and the Stripe secrets.

use std::{fs::File, io::Read, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD as B64};

/// The shortest pepper accepted, in bytes after decoding.
pub const MIN_PEPPER: usize = 32;

/// Reads a secret file. On Unix it must be a regular file, owned by the user this
/// process runs as, and closed to group and others. The checks run on the open
/// file, so the file can't be swapped between the check and the read.
///
/// A file in systemd's credentials directory (`$CREDENTIALS_DIRECTORY`, see `LoadCredential=`)
/// is held to the directory's rules instead: the directory must be ours and closed to group and
/// others, and the file ours or root's. systemd makes both root's and lets the service user in
/// with an ACL, so the group bits (the ACL mask) are allowed but never the "others" bits.
pub fn read_private(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    check_private(&f.metadata().map_err(|e| e.to_string())?, credential_dir(path))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut text = String::new();
    f.read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text)
}

/// `path`'s directory, if it is exactly `$CREDENTIALS_DIRECTORY`.
#[cfg(unix)]
fn credential_dir(path: &Path) -> Option<std::fs::Metadata> {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from)?;
    (path.parent()? == dir).then(|| std::fs::symlink_metadata(&dir).ok()).flatten()
}

/// `dir` is the metadata of the credentials directory when the file is one of its credentials.
#[cfg(unix)]
fn check_private(md: &std::fs::Metadata, dir: Option<std::fs::Metadata>) -> Result<(), &'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if !md.is_file() {
        return Err("not a regular file");
    }
    let mode = md.permissions().mode();
    let closed = match &dir {
        Some(d) => d.is_dir() && d.permissions().mode() & 0o007 == 0 && [me, 0].contains(&d.uid()) && mode & 0o007 == 0,
        None => mode & 0o077 == 0,
    };
    if !closed {
        return Err("must not be accessible by group or others (chmod 600)");
    }
    if md.uid() != me && !(dir.is_some() && md.uid() == 0) {
        return Err("must be owned by the user running this process");
    }
    Ok(())
}

/// Hex or base64 (standard alphabet), surrounding whitespace ignored. A string that is
/// valid as both is read as hex. Needs at least `MIN_PEPPER` bytes once decoded.
pub fn parse_pepper(text: &str) -> Result<Vec<u8>, String> {
    let t = text.trim();
    let bytes = unhex(t)
        .or_else(|| B64.decode(t).ok())
        .ok_or("pepper file must hold hex or base64, e.g. `openssl rand -hex 32`")?;
    if bytes.len() < MIN_PEPPER {
        return Err(format!("pepper must decode to at least {MIN_PEPPER} bytes"));
    }
    Ok(bytes)
}

/// A Stripe API key, whitespace around it ignored: a restricted key (`rk_live_`, `rk_test_`)
/// or a test secret key (`sk_test_`). A live secret key (`sk_live_`) can do anything to the
/// account, so it is refused.
pub fn parse_stripe_key(text: &str) -> Result<String, String> {
    if text.trim().starts_with("sk_live_") {
        return Err("sk_live_ keys are refused: use a restricted rk_live_ key".into());
    }
    prefixed(text, &["rk_live_", "rk_test_", "sk_test_"], "Stripe key")
}

/// A webhook signing secret (`whsec_...`).
pub fn parse_webhook_secret(text: &str) -> Result<String, String> {
    prefixed(text, &["whsec_"], "Stripe webhook secret")
}

/// A BTCPay API key or webhook secret: no format is promised, so any run of printable ASCII
/// without whitespace. That keeps it safe to put in an HTTP header.
pub fn parse_token(text: &str, what: &str) -> Result<String, String> {
    let t = text.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{what} must be one printable word"));
    }
    Ok(t.into())
}

fn prefixed(text: &str, prefixes: &[&str], what: &str) -> Result<String, String> {
    let t = text.trim();
    let ok = prefixes
        .iter()
        .any(|p| t.starts_with(p) && t.len() > p.len())
        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ok {
        Ok(t.into())
    } else {
        Err(format!("not a {what} (expected {})", prefixes.join(" or ")))
    }
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let hi = char::from(p[0]).to_digit(16)?;
            let lo = char::from(p[1]).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pepper_hex_and_base64() {
        let hex = "ab".repeat(32);
        assert_eq!(parse_pepper(&format!("{hex}\n")).unwrap(), vec![0xab; 32]);
        assert_eq!(parse_pepper(&hex.to_uppercase()).unwrap(), vec![0xab; 32]);
        let b64 = B64.encode([7u8; 40]);
        assert_eq!(parse_pepper(&format!(" {b64} \n")).unwrap(), vec![7; 40]);
    }

    #[test]
    fn pepper_rejects_short_and_garbage() {
        assert!(parse_pepper(&"ab".repeat(31)).is_err(), "31 bytes");
        assert!(parse_pepper(&B64.encode([1u8; 31])).is_err());
        for bad in ["", "   ", "not a pepper!", "abc"] {
            assert!(parse_pepper(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stripe_secrets() {
        assert_eq!(
            parse_stripe_key(
                " sk_test_abc123
"
            )
            .unwrap(),
            "sk_test_abc123"
        );
        assert!(parse_stripe_key("pk_test_abc").is_err());
        assert!(parse_stripe_key("sk_").is_err());
        assert_eq!(parse_stripe_key("rk_live_abc\n").unwrap(), "rk_live_abc");
        assert_eq!(parse_stripe_key("rk_test_abc").unwrap(), "rk_test_abc");
        let e = parse_stripe_key(" sk_live_abc\n").unwrap_err();
        assert!(e.contains("refused"), "{e}");
        assert!(parse_stripe_key("rk_abc").is_err() && parse_stripe_key("sk_abc").is_err());
        assert!(parse_stripe_key("sk_test_a b").is_err());
        assert_eq!(
            parse_webhook_secret(
                "whsec_Xy9
"
            )
            .unwrap(),
            "whsec_Xy9"
        );
        assert!(parse_webhook_secret("sk_test_abc").is_err());
    }

    #[test]
    fn tokens() {
        assert_eq!(parse_token(" abc123\n", "key").unwrap(), "abc123");
        for bad in ["", "  ", "a b", "a\nb", "k\u{e9}y"] {
            assert!(parse_token(bad, "key").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hex_wins_when_ambiguous() {
        // 64 chars of hex digits are also valid base64 (48 bytes); hex gives 32.
        assert_eq!(parse_pepper(&"0".repeat(64)).unwrap().len(), 32);
    }

    #[cfg(unix)]
    #[test]
    fn private_files_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("taus-secret-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pepper");
        std::fs::write(&path, "x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_private(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private(&path).unwrap(), "x");
        assert!(read_private(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn credentials_are_judged_by_their_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("taus-cred-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, "x").unwrap();
        let mode = |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let md = || std::fs::metadata(&path).unwrap();
        let dmd = || std::fs::symlink_metadata(&dir).ok();
        // systemd: a directory and a file open to their group (the ACL mask), not to others.
        mode(&dir, 0o750);
        mode(&path, 0o440);
        assert!(check_private(&md(), None).is_err(), "elsewhere that is too open");
        assert!(check_private(&md(), dmd()).is_ok());
        // Open to others, in the directory or the file, makes the credential public.
        mode(&dir, 0o755);
        assert!(check_private(&md(), dmd()).is_err());
        mode(&dir, 0o750);
        mode(&path, 0o444);
        assert!(check_private(&md(), dmd()).is_err());
        // Without the variable pointing here, nothing is trusted.
        assert!(credential_dir(&path).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
