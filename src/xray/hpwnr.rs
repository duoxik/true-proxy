//! Local Happ and v2RayTun link decryption through the verified upstream CLI.

use super::{assets, runtime::run_link_decoder};
use anyhow::{Context, Result, ensure};
use percent_encoding::percent_decode_str;
use std::{borrow::Cow, path::Path};

struct EncryptedLink<'a> {
    scheme: &'static str,
    action: &'static str,
    label: &'static str,
    payload: &'a str,
}

fn parse_encrypted(input: &str) -> Option<EncryptedLink<'_>> {
    let (scheme, path) = input.trim().split_once("://")?;
    let (action, payload) = path.split_once('/').unwrap_or((path, ""));
    if scheme.eq_ignore_ascii_case("v2raytun") && action.eq_ignore_ascii_case("crypt") {
        return Some(EncryptedLink {
            scheme: "v2raytun",
            action: "crypt",
            label: "v2RayTun",
            payload,
        });
    }
    if scheme.eq_ignore_ascii_case("happ") {
        let action = match action.to_ascii_lowercase().as_str() {
            "crypt" => "crypt",
            "crypt2" => "crypt2",
            "crypt3" => "crypt3",
            "crypt4" => "crypt4",
            "crypt5" => "crypt5",
            _ => return None,
        };
        return Some(EncryptedLink {
            scheme: "happ",
            action,
            label: "Happ",
            payload,
        });
    }
    None
}

pub fn encrypted(input: &str) -> bool {
    parse_encrypted(input).is_some()
}

pub(super) fn resolve<'a>(root: &Path, input: &'a str) -> Result<Cow<'a, str>> {
    let input = input.trim();
    let Some(link) = parse_encrypted(input) else {
        return Ok(Cow::Borrowed(input));
    };

    ensure!(
        link.payload.len() <= 24 * 1024,
        "The encrypted {} link is too long",
        link.label
    );
    let payload = percent_decode_str(link.payload)
        .decode_utf8()
        .with_context(|| format!("Invalid encoding in the encrypted {} link", link.label))?;
    // The CLI accepts one positional argument. Restrict it to the ciphertext alphabet
    // so Windows cannot parse any part of the link as a separate argument.
    let allow_colon = link.scheme == "happ" && link.action == "crypt5";
    ensure!(
        !payload.is_empty()
            && payload.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b"+/_-=".contains(&b) || (allow_colon && b == b':')
            }),
        "Invalid encrypted {} link",
        link.label
    );
    let binary = assets::hpwnr_installation(root)?.with_context(|| {
        format!(
            "Install the hpwnr module to import encrypted {} links",
            link.label
        )
    })?;
    let output = run_link_decoder(
        &binary.executable,
        &binary.sha256,
        &format!("hpwnr.exe {}://{}/{}", link.scheme, link.action, payload),
    )?;
    Ok(Cow::Owned(plaintext(&output)?.to_owned()))
}

fn plaintext(output: &[u8]) -> Result<&str> {
    let output = std::str::from_utf8(output)
        .context("hpwnr did not return a valid link")?
        .trim_matches([' ', '\t', '\r', '\n']);
    ensure!(
        !output.chars().any(char::is_control)
            && output.split_once("://").is_some_and(|(scheme, _)| {
                scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("vless")
            }),
        "The encrypted link must contain a single HTTPS subscription or VLESS link"
    );
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_import_bypasses_decoder_and_malformed_ciphertext_is_rejected() {
        let root = Path::new("");
        for url in [
            "v2raytun://import/https://example.test/list",
            "happ://add/https://example.test/list",
        ] {
            assert_eq!(resolve(root, url).unwrap(), url);
        }
        for input in [
            "v2raytun://crypt",
            "v2raytun://crypt/abc%22%20fetch",
            "happ://crypt",
            "happ://crypt3",
            "happ://crypt3/abc:def",
            "happ://crypt3/abc%22%20fetch",
            "happ://crypt5/abc%22%20fetch",
        ] {
            assert!(
                resolve(root, input)
                    .unwrap_err()
                    .to_string()
                    .contains("Invalid encrypted"),
                "{input}"
            );
        }
    }

    #[test]
    fn decoder_output_must_be_a_single_supported_link() {
        let url = "https://example.test/list?token=a+b%2Fc";
        assert_eq!(plaintext(format!("{url}\r\n").as_bytes()).unwrap(), url);
        assert!(plaintext(b"http://example.test/list").is_err());
        assert!(plaintext(b"https://example.test/a\nhttps://example.test/b").is_err());
    }

    #[test]
    fn missing_module_never_downloads_during_import() {
        let root = std::env::temp_dir().join(format!("hpwnr-absent-{}", std::process::id()));
        assert!(!root.exists());
        for input in [
            "V2RayTun://CRYPT/abcd",
            "happ://crypt/abcd",
            "happ://crypt2/abcd",
            "HAPP://CRYPT3/abcd+ef/g=",
            "happ://crypt4/abcd",
            "happ://crypt5/abcd12:efgh=",
        ] {
            assert!(encrypted(input), "{input}");
            assert!(
                resolve(&root, input)
                    .unwrap_err()
                    .to_string()
                    .contains("Install the hpwnr module"),
                "{input}"
            );
        }
        for plain in [
            "v2raytun://import/https://example.test",
            "happ://add/https://example.test",
            "happ://crypt6/abcd",
        ] {
            assert!(!encrypted(plain), "{plain}");
        }
        assert!(!root.exists(), "import must not create a download stage");
    }
}
