//! GitHub release policy and bounded staging, independent of the UI/network engine.
use anyhow::{Context, Result, ensure};
#[cfg(windows)]
pub mod installer;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPOSITORY: &str = "duoxik/true-proxy";
pub const API: &str = "https://api.github.com/repos/duoxik/true-proxy/releases/latest";
pub const RELEASES_API: &str =
    "https://api.github.com/repos/duoxik/true-proxy/releases?per_page=20";
pub const MAX_EXE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_RELEASES_RESPONSE: usize = 1024 * 1024;
const MAX_CHANGELOG_RELEASES: usize = 20;
const MAX_NOTES_BYTES: usize = 32 * 1024;
const MAX_TOTAL_NOTES_BYTES: usize = 128 * 1024;
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ReleaseNotesEntry {
    pub version: String,
    pub notes: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Release {
    pub version: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub changelog: Vec<ReleaseNotesEntry>,
    pub asset_id: u64,
    pub size: u64,
    pub sha256: String,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    body: Option<String>,
    draft: bool,
    prerelease: bool,
    assets: Vec<GithubAsset>,
}
#[derive(Deserialize)]
struct GithubAsset {
    id: u64,
    name: String,
    size: u64,
    digest: Option<String>,
    state: String,
}

pub fn parse_release(bytes: &[u8]) -> Result<Option<Release>> {
    ensure!(
        bytes.len() <= 512 * 1024,
        "The GitHub response is too large"
    );
    let raw: GithubRelease =
        serde_json::from_slice(bytes).context("Invalid GitHub Releases response")?;
    if raw.draft || raw.prerelease {
        return Ok(None);
    }
    let version = Version::parse(raw.tag_name.strip_prefix('v').unwrap_or(&raw.tag_name))
        .context("Invalid release version")?;
    if !version.pre.is_empty() {
        return Ok(None);
    }
    parse_release_item(raw, version)
}

pub fn parse_releases(bytes: &[u8], installed: &str) -> Result<Option<Release>> {
    ensure!(
        bytes.len() <= MAX_RELEASES_RESPONSE,
        "The GitHub response is too large"
    );
    let installed = Version::parse(installed).context("Invalid installed version")?;
    let raw_list: Vec<GithubRelease> =
        serde_json::from_slice(bytes).context("Invalid GitHub Releases response")?;
    let mut stable = Vec::new();
    for raw in raw_list {
        if raw.draft || raw.prerelease {
            continue;
        }
        let Ok(version) = Version::parse(raw.tag_name.strip_prefix('v').unwrap_or(&raw.tag_name))
        else {
            continue;
        };
        if !version.pre.is_empty() {
            continue;
        }
        stable.push((version, raw));
    }
    stable.sort_by(|a, b| b.0.cmp(&a.0));
    let mut deduped: Vec<(Version, GithubRelease)> = Vec::with_capacity(stable.len());
    for (version, raw) in stable {
        if deduped.last().is_some_and(|(prev, _)| prev == &version) {
            continue;
        }
        deduped.push((version, raw));
    }
    let mut iter = deduped.into_iter();
    let Some((latest_version, latest_raw)) = iter.next() else {
        return Ok(None);
    };
    let Some(mut release) = parse_release_item(latest_raw, latest_version.clone())? else {
        return Ok(None);
    };
    if latest_version > installed {
        let mut total_bytes = release.notes.len();
        for (version, raw) in iter {
            if version <= installed || release.changelog.len() >= MAX_CHANGELOG_RELEASES {
                break;
            }
            let remaining = MAX_TOTAL_NOTES_BYTES.saturating_sub(total_bytes);
            if remaining == 0 {
                break;
            }
            let limit = MAX_NOTES_BYTES.min(remaining);
            let notes = release_notes_limited(
                raw.body.as_deref().unwrap_or_default(),
                &raw.tag_name,
                limit,
            );
            total_bytes += notes.len();
            release.changelog.push(ReleaseNotesEntry {
                version: version.to_string(),
                notes,
            });
        }
    }
    Ok(Some(release))
}

fn parse_release_item(raw: GithubRelease, version: Version) -> Result<Option<Release>> {
    let mut assets = raw
        .assets
        .into_iter()
        .filter(|asset| asset.name == "TrueProxy.exe" && asset.state == "uploaded");
    let Some(asset) = assets.next() else {
        return Ok(None);
    };
    ensure!(
        assets.next().is_none(),
        "The release contains multiple TrueProxy.exe files"
    );
    ensure!(
        asset.id > 0 && (1024..=MAX_EXE_SIZE).contains(&asset.size),
        "Invalid update size"
    );
    let digest = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .context("GitHub did not provide the update SHA-256 hash")?;
    validate_digest(digest)?;
    let notes = release_notes(raw.body.as_deref().unwrap_or_default(), &raw.tag_name);
    let version_text = version.to_string();
    Ok(Some(Release {
        changelog: vec![ReleaseNotesEntry {
            version: version_text.clone(),
            notes: notes.clone(),
        }],
        notes,
        version: version_text,
        asset_id: asset.id,
        size: asset.size,
        sha256: digest.to_ascii_lowercase(),
    }))
}

/// Display the headings, bullets and inline styles used in our GitHub release notes
/// as local text. Nothing in the release body is opened or fetched.
fn release_notes(body: &str, tag: &str) -> String {
    release_notes_limited(body, tag, MAX_NOTES_BYTES)
}

fn release_notes_limited(body: &str, tag: &str, max_bytes: usize) -> String {
    let title = format!("True Proxy {}", tag.strip_prefix('v').unwrap_or(tag));
    let mut notes = String::new();
    let mut paragraph_break = false;
    for line in body.lines().map(str::trim) {
        if line.is_empty() {
            paragraph_break = true;
            continue;
        }
        if (line.starts_with("[![") || line.starts_with("![")) && line.ends_with(')') {
            continue;
        }
        let line = line
            .trim_start_matches('#')
            .strip_prefix(' ')
            .unwrap_or(line);
        if notes.is_empty() && line == title {
            continue;
        }
        if !notes.is_empty() {
            notes.push_str(if paragraph_break { "\n\n" } else { "\n" });
        }
        paragraph_break = false;
        let text = if let Some(bullet) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* "))
        {
            notes.push_str("• ");
            bullet
        } else {
            line
        };
        for (index, part) in text.split('`').enumerate() {
            if index.is_multiple_of(2) && part.contains("**") {
                notes.push_str(&part.replace("**", ""));
            } else {
                notes.push_str(part);
            }
        }
        if notes.len() > max_bytes {
            let ellipsis = '…'.len_utf8();
            if max_bytes >= ellipsis {
                notes.truncate(notes.floor_char_boundary(max_bytes - ellipsis));
                notes.push('…');
            } else {
                notes.truncate(notes.floor_char_boundary(max_bytes));
            }
            notes.shrink_to_fit();
            break;
        }
    }
    notes
}

pub fn is_newer(release: &Release, installed: &str) -> Result<bool> {
    Ok(Version::parse(&release.version)? > Version::parse(installed)?)
}
pub fn validate_digest(digest: &str) -> Result<()> {
    ensure!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Invalid update SHA-256 hash"
    );
    Ok(())
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub automatic: bool,
}
impl Default for Preferences {
    fn default() -> Self {
        Self { automatic: true }
    }
}
impl Preferences {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        ensure!(
            fs::metadata(path)?.len() < 4096,
            "The update preferences file is too large"
        );
        serde_json::from_slice(&fs::read(path)?).context("Could not read update preferences")
    }
    pub fn save(self, path: &Path) -> Result<()> {
        fs::create_dir_all(path.parent().context("The settings directory is missing")?)?;
        let temporary = path.with_extension("tmp");
        let mut file = fs::File::create(&temporary)?;
        file.write_all(&serde_json::to_vec(&self)?)?;
        file.sync_all()?;
        drop(file);
        crate::platform::replace_file(&temporary, path)
    }
}

/// A URL is never accepted from release prose; only HTTPS GitHub download hosts.
pub fn split_https(url: &str) -> Result<(&str, &str)> {
    ensure!(
        url.is_ascii()
            && !url
                .bytes()
                .any(|byte| byte <= b' ' || byte == 127 || byte == b'\\' || byte == b'#'),
        "Invalid update URL"
    );
    let remainder = url
        .strip_prefix("https://")
        .context("Updates require HTTPS")?;
    let (host, path) = remainder.split_once('/').context("Invalid update URL")?;
    ensure!(
        matches!(
            host,
            "api.github.com"
                | "github.com"
                | "release-assets.githubusercontent.com"
                | "objects.githubusercontent.com"
        ),
        "The update URL points outside GitHub"
    );
    Ok((host, &url[url.len() - path.len() - 1..]))
}

#[cfg(windows)]
pub fn latest() -> Result<Option<Release>> {
    let mut bytes = Vec::new();
    let status = crate::platform::windows::http::get(API, false, 512 * 1024, |chunk| {
        bytes.extend_from_slice(chunk);
        Ok(())
    })?;
    if status == 404 {
        return Ok(None);
    }
    ensure!(
        status == 200,
        "GitHub returned HTTP {status}. Check again later."
    );
    parse_release(&bytes)
}
#[cfg(not(windows))]
pub fn latest() -> Result<Option<Release>> {
    anyhow::bail!("Update checks are currently available only on Windows")
}

#[cfg(windows)]
pub fn latest_since(installed: &str) -> Result<Option<Release>> {
    let mut bytes = Vec::new();
    let status = crate::platform::windows::http::get(
        RELEASES_API,
        false,
        MAX_RELEASES_RESPONSE as u64,
        |chunk| {
            bytes.extend_from_slice(chunk);
            Ok(())
        },
    )?;
    if status == 404 {
        return Ok(None);
    }
    ensure!(
        status == 200,
        "GitHub returned HTTP {status}. Check again later."
    );
    parse_releases(&bytes, installed)
}
#[cfg(not(windows))]
pub fn latest_since(_installed: &str) -> Result<Option<Release>> {
    anyhow::bail!("Update checks are currently available only on Windows")
}

pub fn validate_pe(path: &Path) -> Result<()> {
    let mut file = fs::File::open(path)?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos)?;
    ensure!(&dos[..2] == b"MZ", "The update is not a Windows executable");
    let offset = u32::from_le_bytes(dos[60..64].try_into()?);
    ensure!(
        (64..=1024 * 1024).contains(&offset),
        "Invalid executable header"
    );
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset as u64))?;
    let mut pe = [0u8; 24];
    file.read_exact(&mut pe)?;
    ensure!(
        &pe[..4] == b"PE\0\0" && pe[4..6] == [0x64, 0x86],
        "The update must be a Windows x64 executable"
    );
    ensure!(
        u16::from_le_bytes(pe[22..24].try_into()?) & 0x2002 == 2,
        "The update is not an executable application"
    );
    Ok(())
}

pub struct Staged {
    pub directory: PathBuf,
    pub release: Release,
}
impl Staged {
    pub fn payload(&self) -> PathBuf {
        self.directory.join("payload.exe")
    }
}

pub fn stage_directory(root: &Path) -> Result<PathBuf> {
    fs::create_dir_all(root)?;
    // Only known files in our own staging folders are removed. No recursive deletes.
    let mut previous = fs::read_dir(root)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("true-proxy-update-"))
                && entry
                    .file_type()
                    .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
                && !is_reparse(&entry.path())
        })
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    previous.sort();
    for directory in previous.iter().take(previous.len().saturating_sub(1)) {
        for name in [
            "payload.exe",
            "payload.part",
            "updater.exe",
            "previous.exe",
            "ready",
            "error.txt",
        ] {
            let _ = fs::remove_file(directory.join(name));
        }
        let _ = fs::remove_dir(directory);
    }
    ensure!(
        fs::read_dir(root)?.count() < 8,
        "Could not clear the updates directory. Clear it before downloading again."
    );
    let id = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let directory = root.join(format!("true-proxy-update-{id}-{}", std::process::id()));
    #[cfg(windows)]
    crate::platform::windows::update::create_private_dir(&directory)?;
    #[cfg(not(windows))]
    fs::create_dir(&directory)?;
    Ok(directory)
}

fn is_reparse(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        fs::symlink_metadata(path).map_or(true, |metadata| metadata.file_attributes() & 0x400 != 0)
    }
    #[cfg(not(windows))]
    {
        fs::symlink_metadata(path).map_or(true, |metadata| metadata.file_type().is_symlink())
    }
}

#[cfg(windows)]
pub fn download(
    release: &Release,
    root: &Path,
    mut progress: impl FnMut(u64, u64),
) -> Result<Staged> {
    ensure!(
        (1024..=MAX_EXE_SIZE).contains(&release.size),
        "Invalid update size"
    );
    validate_digest(&release.sha256)?;
    let directory = stage_directory(root)?;
    let partial = directory.join("payload.part");
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)?;
        let mut received = 0;
        let mut last = std::time::Instant::now();
        let url = format!(
            "https://api.github.com/repos/{REPOSITORY}/releases/assets/{}",
            release.asset_id
        );
        let status = crate::platform::windows::http::get(&url, true, release.size, |bytes| {
            file.write_all(bytes)?;
            received += bytes.len() as u64;
            if last.elapsed() >= Duration::from_millis(500) {
                progress(received, release.size);
                last = std::time::Instant::now();
            }
            Ok(())
        })?;
        ensure!(status == 200, "Update download failed with HTTP {status}");
        ensure!(
            received == release.size,
            "The update download is incomplete"
        );
        file.sync_all()?;
        drop(file);
        verify_file(&partial, &release.sha256)?;
        validate_pe(&partial)?;
        fs::rename(&partial, directory.join("payload.exe"))?;
        progress(received, release.size);
        Ok(Staged {
            directory: directory.clone(),
            release: release.clone(),
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(partial);
    }
    result
}

#[cfg(windows)]
pub fn verify_file(path: &Path, expected: &str) -> Result<()> {
    validate_digest(expected)?;
    ensure!(
        crate::platform::windows::update::sha256(path)?.eq_ignore_ascii_case(expected),
        "Installation canceled because the update SHA-256 hash did not match"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn json() -> serde_json::Value {
        serde_json::json!({"tag_name":"v0.10.0", "draft":false, "prerelease":false,
        "assets":[{"id":42,"name":"TrueProxy.exe","state":"uploaded","size":12000000,"digest":format!("sha256:{}", "ab".repeat(32))}]})
    }
    #[test]
    fn release_selection_uses_semver_and_requires_verified_executable() {
        let mut json = json();
        let parsed = parse_release(&serde_json::to_vec(&json).unwrap())
            .unwrap()
            .unwrap();
        assert!(is_newer(&parsed, "0.9.0").unwrap());
        assert!(!is_newer(&parsed, "0.10.0").unwrap());
        assert!(!is_newer(&parsed, "1.0.0").unwrap());
        json["assets"][0]["digest"] = serde_json::Value::Null;
        assert!(parse_release(&serde_json::to_vec(&json).unwrap()).is_err());
        json = self::json();
        json["draft"] = true.into();
        assert!(
            parse_release(&serde_json::to_vec(&json).unwrap())
                .unwrap()
                .is_none()
        );
        json = self::json();
        json["prerelease"] = true.into();
        assert!(
            parse_release(&serde_json::to_vec(&json).unwrap())
                .unwrap()
                .is_none()
        );
        json = self::json();
        json["assets"][0]["size"] = (MAX_EXE_SIZE + 1).into();
        assert!(parse_release(&serde_json::to_vec(&json).unwrap()).is_err());
    }

    #[test]
    fn release_notes_stay_with_the_selected_asset_and_read_as_local_text() {
        let mut json = json();
        json["body"] = concat!(
            "# True Proxy 0.10.0\r\n\r\n## Changes\r\n",
            "- **Исправлено** `**/*.exe`\r\n\r\nUse #42.\r\n\r\n",
            "[![Made with Slint](https://example.com/badge.png)](https://slint.dev)"
        )
        .into();
        let selected = parse_release(&serde_json::to_vec(&json).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(selected.version, "0.10.0");
        assert_eq!(selected.asset_id, 42);
        assert_eq!(selected.notes, "Changes\n• Исправлено **/*.exe\n\nUse #42.");
        for body in [None, Some(serde_json::Value::Null), Some(" \r\n ".into())] {
            if let Some(body) = body {
                json["body"] = body;
            } else {
                json.as_object_mut().unwrap().remove("body");
            }
            assert!(
                parse_release(&serde_json::to_vec(&json).unwrap())
                    .unwrap()
                    .unwrap()
                    .notes
                    .is_empty()
            );
        }
    }

    #[test]
    fn long_notes_end_at_a_complete_utf8_character() {
        let notes = release_notes(&"界".repeat(MAX_NOTES_BYTES), "v1.0.0");
        assert!(notes.len() <= MAX_NOTES_BYTES);
        assert!(notes.ends_with("界…"));
    }

    #[test]
    fn release_list_collects_all_missed_stable_changelogs_newest_first() {
        let item = |tag: &str, body: Option<&str>, id: u64, draft: bool, prerelease: bool| {
            serde_json::json!({
                "tag_name": tag,
                "body": body,
                "draft": draft,
                "prerelease": prerelease,
                "assets": [{
                    "id": id,
                    "name": "TrueProxy.exe",
                    "state": "uploaded",
                    "size": 12_000_000,
                    "digest": format!("sha256:{}", "ab".repeat(32)),
                }]
            })
        };
        let payload = serde_json::json!([
            item("v0.12.18-rc.1", Some("- RC change"), 180, false, true),
            item(
                "v0.12.17",
                Some("True Proxy 0.12.17\n\n- Added Happ links."),
                170,
                false,
                false
            ),
            item("v0.12.16", None, 160, false, false),
            item("v0.12.15", Some("- Gzip subscriptions."), 150, false, false),
            item("v0.12.14", Some("- Draft ignored."), 141, true, false),
            item("v0.12.14", Some("- Installed release."), 140, false, false),
            item("v0.12.13", Some("- Older release."), 130, false, false),
        ]);
        let selected = parse_releases(&serde_json::to_vec(&payload).unwrap(), "0.12.14")
            .unwrap()
            .unwrap();
        assert_eq!(selected.version, "0.12.17");
        assert_eq!(selected.asset_id, 170);
        assert_eq!(selected.notes, "• Added Happ links.");
        assert_eq!(
            selected.changelog,
            vec![
                ReleaseNotesEntry {
                    version: "0.12.17".into(),
                    notes: "• Added Happ links.".into(),
                },
                ReleaseNotesEntry {
                    version: "0.12.16".into(),
                    notes: String::new(),
                },
                ReleaseNotesEntry {
                    version: "0.12.15".into(),
                    notes: "• Gzip subscriptions.".into(),
                },
            ]
        );

        let up_to_date = parse_releases(&serde_json::to_vec(&payload).unwrap(), "0.12.17")
            .unwrap()
            .unwrap();
        assert_eq!(up_to_date.changelog.len(), 1);
        assert_eq!(up_to_date.changelog[0].version, "0.12.17");

        // Never fall back to an older release if the newest stable release lacks a verified EXE.
        let mut missing_exe = payload.clone();
        missing_exe[1]["assets"] = serde_json::json!([]);
        assert!(
            parse_releases(&serde_json::to_vec(&missing_exe).unwrap(), "0.12.14")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn update_links_cannot_downgrade_https_or_leave_github() {
        assert_eq!(
            split_https("https://release-assets.githubusercontent.com/file?x=1").unwrap(),
            ("release-assets.githubusercontent.com", "/file?x=1")
        );
        for link in [
            "http://github.com/x",
            "https://github.com.evil/x",
            "https://github.com@evil/x",
            "https://evil/x",
            "https://github.com/x\r\n",
            "https://github.com/x#y",
            "https://github.com\\evil/x",
        ] {
            assert!(split_https(link).is_err(), "{link}");
        }
    }

    #[test]
    fn automatic_preference_persists_and_corrupt_file_is_not_overwritten() {
        let directory =
            std::env::temp_dir().join(format!("true-proxy-update-prefs-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("updates.json");
        assert!(Preferences::load(&path).unwrap().automatic);
        Preferences { automatic: false }.save(&path).unwrap();
        assert!(!Preferences::load(&path).unwrap().automatic);
        fs::write(&path, b"broken").unwrap();
        assert!(Preferences::load(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"broken");
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
