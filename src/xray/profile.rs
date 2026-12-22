use super::assets;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    net::{IpAddr, ToSocketAddrs},
    path::Path,
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

mod json;
mod migration;
mod ports;
pub use ports::Port;

const MAX_PROFILES: usize = 128;
const MAX_IMPORT: usize = 1024 * 1024;
const MAX_SETTINGS: u64 = 2 * 1024 * 1024;
const HOST_LOOKUP_CONCURRENCY: usize = 4;
const HOST_LOOKUP_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    protected: String,
    pub subscription: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    pub port_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protected_source_id: Option<String>,
}

impl Profile {
    pub fn same_outbound(&self, other: &Self) -> bool {
        self.protected == other.protected
    }

    pub fn outbound(&self) -> Result<Value> {
        let text = crate::platform::unprotect(&self.protected)
            .context("Could not open the saved VLESS profile")?;
        serde_json::from_str(&text).context("Invalid saved VLESS profile")
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Subscription {
    id: String,
    protected_url: String,
    #[serde(default)]
    active_profile_removed: bool,
    #[serde(default)]
    use_hwid: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub ports: Vec<Port>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grandfathered_port: Option<u16>,
    pub profiles: Vec<Profile>,
    subscriptions: Vec<Subscription>,
    pub dns: Vec<String>,
    pub hosts: BTreeMap<String, IpAddr>,
    pub direct_ips: Vec<String>,
    pub direct_domains: Vec<String>,
    pub geoip_url: String,
    pub geosite_url: String,
    pub geo_refresh_hours: u16,
    pub geo_refreshed_at: u64,
    pub log_recording: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            ports: vec![Port::default()],
            grandfathered_port: None,
            profiles: Vec::new(),
            subscriptions: Vec::new(),
            dns: Vec::new(),
            hosts: BTreeMap::new(),
            direct_ips: vec!["geoip:ru".into()],
            direct_domains: vec!["geosite:category-ru".into()],
            geoip_url: assets::DEFAULT_GEOIP_URL.into(),
            geosite_url: assets::DEFAULT_GEOSITE_URL.into(),
            geo_refresh_hours: 24,
            geo_refreshed_at: 0,
            log_recording: false,
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Result<Self> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_SETTINGS + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_SETTINGS,
            "Xray settings exceed 2 MiB"
        );
        let mut document: Value =
            serde_json::from_slice(&bytes).context("Invalid Xray settings")?;
        let migrated = migration::upgrade_ports(&mut document)?;
        if let Some(fields) = document.as_object_mut() {
            fields.remove("dns_exit_profile_id");
        }
        let settings: Self = serde_json::from_value(document).context("Invalid Xray settings")?;
        if migrated {
            settings.save(path)?;
        } else {
            settings.validate()?;
        }
        Ok(settings)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let contents = serde_json::to_vec_pretty(self)?;
        ensure!(
            contents.len() as u64 <= MAX_SETTINGS,
            "Xray settings exceed 2 MiB"
        );
        fs::create_dir_all(path.parent().context("Missing Xray settings directory")?)?;
        let temporary = path.with_extension("tmp");
        let mut file = File::create(&temporary)?;
        file.write_all(&contents)?;
        file.sync_all()?;
        drop(file);
        crate::platform::replace_file(&temporary, path).context("Could not save Xray settings")
    }

    fn validate(&self) -> Result<()> {
        self.validate_ports()?;
        ensure!(
            self.profiles.len() <= MAX_PROFILES,
            "Too many Xray profiles"
        );
        ensure!(
            self.subscriptions.len() <= MAX_PROFILES && self.hosts.len() <= MAX_PROFILES,
            "Too many Xray settings entries"
        );
        let ids: HashSet<_> = self
            .profiles
            .iter()
            .map(|profile| profile.id.as_str())
            .collect();
        let sources: HashSet<_> = self
            .subscriptions
            .iter()
            .map(|source| source.id.as_str())
            .collect();
        ensure!(
            ids.len() == self.profiles.len() && sources.len() == self.subscriptions.len(),
            "Duplicate Xray profile IDs"
        );
        for profile in &self.profiles {
            ensure!(
                !profile.id.is_empty()
                    && profile.port != 0
                    && profile.host.len() <= 253
                    && !profile.name.is_empty()
                    && profile.name.chars().count() <= 80
                    && profile
                        .subscription
                        .as_deref()
                        .is_none_or(|id| sources.contains(id)),
                "Invalid Xray profile"
            );
        }
        ensure!(
            self.geo_refresh_hours <= 720,
            "Geo refresh must be between 0 and 720 hours"
        );
        https_url(&self.geoip_url)?;
        https_url(&self.geosite_url)?;
        parse_tags(&self.direct_ips.join(","), "geoip")?;
        parse_tags(&self.direct_domains.join(","), "geosite")?;
        parse_dns(&self.dns.join(","))?;
        Ok(())
    }

    pub fn selected(&self) -> Result<&Profile> {
        self.enabled_profiles()
            .next()
            .context("Turn on a VLESS profile first")
    }

    pub fn import_with_assets(&mut self, input: &str, root: &Path) -> Result<BTreeSet<String>> {
        self.import_source(&super::hpwnr::resolve(root, input)?, Some(root))
    }

    pub fn import(&mut self, input: &str) -> Result<BTreeSet<String>> {
        self.import_source(input, None)
    }

    fn import_source(&mut self, input: &str, root: Option<&Path>) -> Result<BTreeSet<String>> {
        let input = input.trim();
        ensure!(input.len() <= MAX_IMPORT, "Xray import exceeds 1 MiB");
        let input = unwrap_deeplink(input)?;
        if link_scheme(&input).eq_ignore_ascii_case("https") {
            let url = https_url(&input)?;
            let existing = self.subscriptions.iter().find(|entry| {
                crate::platform::unprotect(&entry.protected_url)
                    .is_ok_and(|value| value == url.as_str())
            });
            if let Some(existing) = existing {
                return self.refresh_source(&existing.id.clone(), root);
            }
            ensure!(
                self.subscriptions.len() < MAX_PROFILES,
                "Too many subscriptions"
            );
            let (nodes, use_hwid) = fetch_subscription(&url, root, false)?;
            ensure!(!nodes.is_empty(), "The subscription contains no profiles");
            let id = new_id();
            let protected_url = crate::platform::windows::protect_secret(url.as_str())?;
            let domains = self.merge_nodes(nodes, Some(&id))?;
            self.subscriptions.push(Subscription {
                id,
                protected_url,
                active_profile_removed: false,
                use_hwid,
            });
            Ok(domains)
        } else {
            self.merge_nodes(parse_nodes(input.as_bytes())?, None)
        }
    }

    pub fn subscription_ids(&self) -> impl Iterator<Item = &str> {
        self.subscriptions.iter().map(|source| source.id.as_str())
    }

    pub fn refresh_subscription(&mut self, id: &str) -> Result<BTreeSet<String>> {
        self.refresh_source(id, None)
    }

    pub fn refresh_subscription_with_assets(
        &mut self,
        id: &str,
        root: &Path,
    ) -> Result<BTreeSet<String>> {
        self.refresh_source(id, Some(root))
    }

    fn refresh_source(&mut self, id: &str, root: Option<&Path>) -> Result<BTreeSet<String>> {
        let subscription = self
            .subscriptions
            .iter()
            .find(|source| source.id == id)
            .context("Subscription not found")?;
        let prefer_hwid = subscription.use_hwid;
        let url = crate::platform::unprotect(&subscription.protected_url)
            .context("Could not open the subscription URL")?;
        let (nodes, used_hwid) = fetch_subscription(&https_url(&url)?, root, prefer_hwid)?;
        if used_hwid
            && let Some(source) = self.subscriptions.iter_mut().find(|source| source.id == id)
        {
            source.use_hwid = true;
        }
        self.merge_nodes(nodes, Some(id))
    }

    fn merge_nodes(
        &mut self,
        nodes: Vec<Node>,
        subscription: Option<&str>,
    ) -> Result<BTreeSet<String>> {
        struct SavedNode<'a> {
            profile: &'a Profile,
            source_id: Option<String>,
            endpoint: (String, u16, String),
            outbound: String,
        }
        let select_first = self.profiles.is_empty() && self.subscriptions.is_empty();
        let domains = nodes
            .iter()
            .filter(|node| node.host.parse::<IpAddr>().is_err())
            .map(|node| node.host.clone())
            .collect();
        let endpoint = |host: &str, port, outbound: &Value| {
            (
                host.to_ascii_lowercase(),
                port,
                outbound["settings"]["id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
            )
        };
        let mut existing = Vec::new();
        for profile in self
            .profiles
            .iter()
            .filter(|profile| profile.subscription.as_deref() == subscription)
        {
            let outbound = profile.outbound()?;
            let key = endpoint(&profile.host, profile.port, &outbound);
            let source_id = profile
                .protected_source_id
                .as_deref()
                .map(crate::platform::unprotect)
                .transpose()?;
            existing.push(SavedNode {
                profile,
                source_id,
                endpoint: key,
                outbound: serde_json::to_string(&outbound)?,
            });
        }
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();
        let mut incoming = BTreeMap::new();
        let mut source_ids = HashSet::new();
        for mut node in nodes {
            if subscription.is_none() {
                node.source_id = None;
            }
            let serialized = serde_json::to_string(&node.outbound)?;
            if seen.insert((node.source_id.clone(), serialized.clone())) {
                if let Some(id) = &node.source_id {
                    ensure!(
                        source_ids.insert(id.clone()),
                        "Duplicate provider profile ID in the subscription"
                    );
                }
                let key = endpoint(&node.host, node.port, &node.outbound);
                *incoming.entry(key.clone()).or_insert(0usize) += 1;
                candidates.push((node, serialized, key));
            }
        }
        let default_port_id = &self.default_port().id;
        let mut replaced = Vec::new();
        for (node, serialized, key) in candidates {
            if subscription.is_none() && existing.iter().any(|saved| saved.outbound == serialized) {
                continue;
            }
            let by_provider = node.source_id.as_ref().and_then(|id| {
                existing
                    .iter()
                    .find(|saved| saved.source_id.as_ref() == Some(id))
            });
            // Exact settings disambiguate TLS variants sharing a host, port and UUID.
            // A new provider ID can adopt a unique legacy endpoint on its first refresh.
            let compatible = existing.iter().filter(|saved| {
                saved.endpoint == key
                    && match (&node.source_id, &saved.source_id) {
                        (None, Some(id)) => !source_ids.contains(id),
                        (Some(_), Some(_)) => false,
                        (Some(_), None) => incoming.get(&key) == Some(&1),
                        (None, None) => true,
                    }
            });
            let same = by_provider.or_else(|| {
                subscription?;
                let mut exact = compatible
                    .clone()
                    .filter(|saved| saved.outbound == serialized);
                let first = exact.next();
                if first.is_some() && exact.next().is_none() {
                    return first;
                }
                let mut matches = compatible;
                let first = matches.next()?;
                (incoming.get(&key) == Some(&1) && matches.next().is_none()).then_some(first)
            });
            let protected_source_id = match (&node.source_id, same) {
                (Some(id), Some(saved)) if saved.source_id.as_ref() == Some(id) => {
                    saved.profile.protected_source_id.clone()
                }
                (Some(id), _) => Some(crate::platform::windows::protect_secret(id)?),
                // A provider may temporarily omit its identifier. Keep the last
                // confirmed one when the endpoint still identifies this profile.
                (None, saved) => saved.and_then(|node| node.profile.protected_source_id.clone()),
            };
            let saved = same.map(|node| node.profile);
            replaced.push(Profile {
                id: saved.map_or_else(new_id, |profile| profile.id.clone()),
                name: node.name,
                host: node.host,
                port: node.port,
                protected: match same {
                    Some(saved) if saved.outbound == serialized => saved.profile.protected.clone(),
                    _ => crate::platform::windows::protect_secret(&serialized)?,
                },
                subscription: subscription.map(str::to_owned),
                enabled: saved.is_some_and(|profile| profile.enabled),
                port_id: saved.map_or(default_port_id, |p| &p.port_id).clone(),
                protected_source_id,
            });
        }
        let retained = self
            .profiles
            .iter()
            .filter(|profile| {
                subscription.is_none() || profile.subscription.as_deref() != subscription
            })
            .count();
        ensure!(
            retained + replaced.len() <= MAX_PROFILES,
            "Xray supports up to 128 profiles"
        );
        if let Some(id) = subscription {
            if let Some(source) = self.subscriptions.iter_mut().find(|source| source.id == id) {
                source.active_profile_removed |= self.profiles.iter().any(|profile| {
                    profile.subscription.as_deref() == Some(id)
                        && profile.enabled
                        && !replaced.iter().any(|next| next.id == profile.id)
                });
            }
            self.profiles
                .retain(|profile| profile.subscription.as_deref() != Some(id));
        }
        if select_first && let Some(first) = replaced.first_mut() {
            first.enabled = true;
        }
        self.profiles.extend(replaced);
        self.prune_hosts();
        Ok(domains)
    }

    pub fn remove_profile(&mut self, id: &str) {
        let Some(index) = self.profiles.iter().position(|profile| profile.id == id) else {
            return;
        };
        if let Some(id) = self.profiles.remove(index).subscription
            && !self
                .profiles
                .iter()
                .any(|profile| profile.subscription.as_deref() == Some(&id))
        {
            self.subscriptions.retain(|source| source.id != id);
        }
        self.prune_hosts();
    }

    pub fn remove_subscription(&mut self, id: &str) {
        self.profiles
            .retain(|profile| profile.subscription.as_deref() != Some(id));
        self.subscriptions.retain(|source| source.id != id);
        self.prune_hosts();
    }

    pub fn clear_manual_profiles(&mut self) {
        self.profiles
            .retain(|profile| profile.subscription.is_some());
        self.prune_hosts();
    }

    pub fn host_domains(&self) -> BTreeSet<&str> {
        self.profiles
            .iter()
            .map(|profile| profile.host.as_str())
            .filter(|host| host.parse::<IpAddr>().is_err())
            .collect()
    }

    pub fn upstream_ip(&self, profile: &Profile) -> Option<IpAddr> {
        profile
            .host
            .parse()
            .ok()
            .or_else(|| self.hosts.get(&profile.host).copied())
    }

    pub fn prune_hosts(&mut self) {
        self.hosts.retain(|host, _| {
            host.parse::<IpAddr>().is_err()
                && self.profiles.iter().any(|profile| profile.host == *host)
        });
    }

    pub fn resolve_hosts(&mut self, mut domains: BTreeSet<String>) -> usize {
        let mut active_domains: Vec<_> = self
            .enabled_profiles()
            .filter_map(|profile| domains.take(profile.host.as_str()))
            .collect();
        active_domains.extend(domains);
        resolve_addresses(active_domains.into_iter(), &mut self.hosts)
    }
}

pub(super) fn resolve_addresses(
    mut domains: impl ExactSizeIterator<Item = String>,
    hosts: &mut BTreeMap<String, IpAddr>,
) -> usize {
    let count = domains.len();
    if count == 0 {
        return 0;
    }
    // Share the blocking thread limit even if Windows takes longer than our deadline.
    static RESOLVER: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    let Some(resolver) = RESOLVER.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(HOST_LOOKUP_CONCURRENCY)
            .build()
            .ok()
    }) else {
        return count;
    };
    let mut lookups = tokio::task::JoinSet::new();
    let mut resolved = 0;
    resolver.block_on(async {
        let _ = tokio::time::timeout(HOST_LOOKUP_TIMEOUT, async {
            loop {
                while lookups.len() < HOST_LOOKUP_CONCURRENCY {
                    let Some(host) = domains.next() else { break };
                    let previous = hosts.get(&host).copied();
                    lookups.spawn_blocking(move || {
                        let mut addresses = (host.as_str(), 0).to_socket_addrs().ok()?;
                        let first = addresses.next()?.ip();
                        let address = previous
                            .filter(|ip| {
                                *ip == first || addresses.any(|address| address.ip() == *ip)
                            })
                            .unwrap_or(first);
                        Some((host, address))
                    });
                }
                match lookups.join_next().await {
                    Some(Ok(Some((host, address)))) => {
                        hosts.insert(host, address);
                        resolved += 1;
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        })
        .await;
    });
    count - resolved
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn new_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(1);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{stamp:x}-{:x}", SEQUENCE.fetch_add(1, Ordering::Relaxed))
}

pub fn https_url(input: &str) -> Result<Url> {
    ensure!(input.len() <= 8192, "The HTTPS URL is too long");
    let url = Url::parse(input.trim()).map_err(|_| anyhow::anyhow!("Enter a valid HTTPS URL"))?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "Enter an HTTPS URL without credentials or a fragment"
    );
    Ok(url)
}

pub fn parse_dns(text: &str) -> Result<Vec<String>> {
    if matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "system" | "default"
    ) {
        return Ok(Vec::new());
    }
    let servers = split_list(text);
    ensure!(
        !servers.is_empty() || text.trim().is_empty(),
        "Enter a DNS resolver or Default."
    );
    validate_dns_servers(&servers)?;
    Ok(servers)
}

pub(super) fn validate_dns_servers(servers: &[String]) -> Result<()> {
    ensure!(servers.len() <= 8, "Enter at most eight DNS servers");
    for server in servers {
        if server.parse::<IpAddr>().is_ok() {
            continue;
        }
        ensure!(
            server.len() <= 1024 && !server.chars().any(char::is_whitespace),
            "Enter a DNS server address up to 1024 characters without whitespace"
        );
        if server.starts_with("tcp://") {
            let url = Url::parse(server).context("Enter a TCP DNS URL such as tcp://1.1.1.1:53")?;
            ensure!(
                url.host_str()
                    .is_some_and(|host| url::Host::parse(host).is_ok())
                    && !server.contains(['@', '%', '\\'])
                    && url.port() != Some(0)
                    && url.path().is_empty()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "Enter a TCP DNS URL with a host and optional port, such as tcp://1.1.1.1:53"
            );
        } else {
            let url = https_url(server)
                .context("DNS servers must be IP addresses, TCP DNS URLs or HTTPS DoH URLs")?;
            ensure!(
                url.path() != "/" && url.port() != Some(0),
                "Enter a complete HTTPS DoH URL"
            );
        }
    }
    Ok(())
}

pub fn parse_tags(text: &str, kind: &str) -> Result<Vec<String>> {
    let tags = split_list(text);
    ensure!(tags.len() <= 32, "Enter at most 32 geo tags per field");
    tags.into_iter()
        .map(|tag| {
            let value = tag
                .strip_prefix(kind)
                .and_then(|value| value.strip_prefix(':'))
                .unwrap_or(&tag);
            ensure!(valid_geo_code(value, kind), "Invalid {kind} tag");
            Ok(format!("{kind}:{}", value.to_ascii_lowercase()))
        })
        .collect()
}

pub(super) fn valid_geo_code(code: &str, kind: &str) -> bool {
    !code.is_empty()
        && code.len() <= 80
        && !code.starts_with(['!', '@'])
        && code.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_')
                || matches!((kind, byte), ("geoip", b'@') | ("geosite", b'!'))
        })
}

fn split_list(text: &str) -> Vec<String> {
    text.split([',', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

fn fetch_subscription(
    url: &Url,
    root: Option<&Path>,
    prefer_hwid: bool,
) -> Result<(Vec<Node>, bool)> {
    fetch_subscription_using(url, root, prefer_hwid, assets::get_subscription_with_hwid)
}

fn has_hwid_placeholder(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| {
        let name = node.name.to_lowercase();
        name.contains("устройство не определено")
            || name.contains("проверьте hwid")
            || name.contains("device not detected")
            || name.contains("check hwid")
    })
}

fn fetch_subscription_using(
    url: &Url,
    root: Option<&Path>,
    prefer_hwid: bool,
    mut fetch: impl FnMut(&str, Option<&str>) -> Result<assets::SubscriptionFetch>,
) -> Result<(Vec<Node>, bool)> {
    let load_hwid = || -> Result<String> {
        super::shadownet::device_id(root.context(
            "This subscription requires a device identity (HWID) stored in the local module directory",
        )?)
    };
    if !prefer_hwid {
        match fetch(url.as_str(), None)? {
            assets::SubscriptionFetch::Body(bytes) => {
                let nodes = parse_subscription(&bytes)?;
                if !has_hwid_placeholder(&nodes) {
                    return Ok((nodes, false));
                }
            }
            assets::SubscriptionFetch::HwidRequired => {}
        }
    }
    let hwid = load_hwid()?;
    let bytes = match fetch(url.as_str(), Some(&hwid))? {
        assets::SubscriptionFetch::Body(bytes) => bytes,
        assets::SubscriptionFetch::HwidRequired => {
            anyhow::bail!("The subscription provider did not accept this device identity (HWID).");
        }
    };
    let nodes = parse_subscription(&bytes)?;
    ensure!(
        !has_hwid_placeholder(&nodes),
        "The subscription provider did not accept this device. Check the device list and available device slots in your provider account."
    );
    Ok((nodes, true))
}

fn link_scheme(input: &str) -> &str {
    input.split_once("://").map_or("", |(scheme, _)| scheme)
}

fn unwrap_deeplink(input: &str) -> Result<Cow<'_, str>> {
    let Some((scheme, path)) = input.split_once("://") else {
        return Ok(Cow::Borrowed(input));
    };
    let (label, expected_action, encrypted_actions): (&str, &str, &[&str]) =
        if scheme.eq_ignore_ascii_case("v2raytun") {
            ("v2RayTun", "import", &["crypt"])
        } else if scheme.eq_ignore_ascii_case("happ") {
            (
                "Happ",
                "add",
                &["crypt", "crypt2", "crypt3", "crypt4", "crypt5"],
            )
        } else {
            return Ok(Cow::Borrowed(input));
        };
    let (action, payload) = path.split_once('/').unwrap_or((path, ""));
    ensure!(
        !encrypted_actions
            .iter()
            .any(|encrypted| action.eq_ignore_ascii_case(encrypted)),
        "Encrypted {label} links require the original HTTPS subscription or VLESS link"
    );
    ensure!(
        action.eq_ignore_ascii_case(expected_action) && !payload.is_empty(),
        "Expected a {}://{expected_action}/ link with a VLESS or HTTPS URL",
        scheme.to_ascii_lowercase()
    );

    let supported = |value: &str| {
        let scheme = link_scheme(value);
        scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("vless")
    };
    // Decode only an encoded wrapper. Escapes in an already plain URL belong to that URL.
    let payload = if supported(payload) {
        Cow::Borrowed(payload)
    } else {
        percent_decode_str(payload)
            .decode_utf8()
            .with_context(|| format!("Invalid encoding in the {label} import link"))?
    };
    ensure!(
        supported(&payload) && !payload.chars().any(char::is_control),
        "A {label} import link must contain a single VLESS or HTTPS URL"
    );
    Ok(payload)
}

struct Node {
    source_id: Option<String>,
    name: String,
    host: String,
    port: u16,
    outbound: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RealitySettings {
    server_name: String,
    fingerprint: String,
    pub(super) password: String,
    short_id: String,
    spider_x: String,
    pub(super) mldsa65_verify: String,
}

impl RealitySettings {
    pub(super) fn validate(&self) -> Result<()> {
        let key_length = |value: &str, size| {
            general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .is_ok_and(|bytes| bytes.len() == size)
        };
        ensure!(
            valid_server_name(&self.server_name),
            "Invalid REALITY server name"
        );
        ensure!(
            valid_fingerprint(&self.fingerprint)
                && !matches!(
                    self.fingerprint.to_ascii_lowercase().as_str(),
                    "unsafe" | "hellogolang"
                ),
            "Invalid REALITY fingerprint"
        );
        ensure!(
            key_length(&self.password, 32),
            "Invalid REALITY public key (pbk)"
        );
        ensure!(
            self.short_id.len() <= 16
                && self.short_id.len().is_multiple_of(2)
                && self.short_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Invalid REALITY short ID (sid)"
        );
        let path = self.spider_x.as_bytes();
        ensure!(
            path.is_empty()
                || (path.starts_with(b"/")
                    && !path.starts_with(b"//")
                    && !self.spider_x.chars().any(char::is_control)
                    && path.iter().enumerate().all(|(i, &byte)| byte != b'%'
                        || path
                            .get(i + 1..i + 3)
                            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)))),
            "Invalid REALITY spider path (spx)"
        );
        ensure!(
            self.mldsa65_verify.is_empty() || key_length(&self.mldsa65_verify, 1952),
            "Invalid REALITY verification key (pqv)"
        );
        Ok(())
    }
}

fn valid_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn valid_fingerprint(fingerprint: &str) -> bool {
    !fingerprint.is_empty()
        && fingerprint.len() <= 32
        && fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn parse_nodes(bytes: &[u8]) -> Result<Vec<Node>> {
    parse_nodes_inner(bytes, false)
}

fn parse_subscription(bytes: &[u8]) -> Result<Vec<Node>> {
    ensure!(bytes.len() <= MAX_IMPORT, "Xray subscription exceeds 1 MiB");
    // Detect gzip even when a provider omits Content-Encoding.
    if !bytes.starts_with(b"\x1f\x8b") {
        return parse_nodes_inner(bytes, true);
    }

    let mut decoded = Vec::new();
    flate2::read::MultiGzDecoder::new(bytes)
        .take((MAX_IMPORT + 1) as u64)
        .read_to_end(&mut decoded)
        .context("Invalid gzip-compressed Xray subscription")?;
    parse_nodes_inner(&decoded, true)
}

fn parse_nodes_inner(bytes: &[u8], subscription: bool) -> Result<Vec<Node>> {
    ensure!(bytes.len() <= MAX_IMPORT, "Xray subscription exceeds 1 MiB");
    let text = std::str::from_utf8(bytes)
        .context("The subscription must be UTF-8")?
        .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let decoded;
    let text = if text.starts_with(['{', '[']) || text.contains("://") {
        text
    } else {
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        decoded = [
            general_purpose::STANDARD,
            general_purpose::STANDARD_NO_PAD,
            general_purpose::URL_SAFE,
            general_purpose::URL_SAFE_NO_PAD,
        ]
        .into_iter()
        .find_map(|engine| engine.decode(&compact).ok())
        .context("Paste a vless:// link or a text/Base64 VLESS subscription")?;
        std::str::from_utf8(&decoded).context("The subscription must be UTF-8")?
    };
    if text.trim_start().starts_with(['{', '[']) {
        if subscription
            && text
                .bytes()
                .filter(|byte| !byte.is_ascii_whitespace())
                .eq(*b"[]")
        {
            return Ok(Vec::new());
        }
        return json::parse_nodes(text);
    }
    if text.lines().count() == 1 {
        return parse_node(text.trim()).map(|node| vec![node]);
    }
    let mut nodes = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Ok(node) = parse_node(line) {
            nodes.push(node);
            ensure!(
                nodes.len() <= MAX_PROFILES,
                "Subscription contains more than 128 supported nodes"
            );
        }
    }
    ensure!(
        !nodes.is_empty(),
        "No supported VLESS RAW/TCP profiles with TLS or REALITY were found"
    );
    Ok(nodes)
}

fn parse_node(line: &str) -> Result<Node> {
    ensure!(line.len() <= 8192, "The VLESS link is too long");
    let url = Url::parse(line).map_err(|_| anyhow::anyhow!("Invalid VLESS link"))?;
    ensure!(
        url.scheme() == "vless" && url.password().is_none(),
        "Expected a vless:// link"
    );
    let host = url
        .host_str()
        .context("Missing VLESS server")?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let port = url
        .port()
        .filter(|port| *port != 0)
        .context("Missing VLESS server port")?;
    let id = url.username();
    ensure!(
        id.len() == 36
            && id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            }),
        "The VLESS link must contain a valid UUID"
    );
    let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    // Panels often emit empty query parameters (e.g. headerType=&encryption=&sni=&fp=);
    // treat empty strings the same as omitted defaults.
    let field = |key, default| {
        query
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(default)
    };
    let security = field("security", "");
    ensure!(
        matches!(field("type", "tcp"), "tcp" | "raw")
            && matches!(security, "tls" | "reality")
            && field("headerType", "none") == "none"
            && field("encryption", "none") == "none",
        "Only VLESS RAW/TCP with TLS or REALITY is supported"
    );
    let flow = field("flow", "");
    ensure!(
        matches!(flow, "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"),
        "Unsupported VLESS flow"
    );
    ensure!(
        !matches!(field("allowInsecure", ""), "1" | "true")
            && !matches!(field("insecure", ""), "1" | "true"),
        "TLS verification is required"
    );
    let sni = field("sni", &host);
    let stream = if security == "reality" {
        let reality = RealitySettings {
            server_name: sni.to_owned(),
            fingerprint: field("fp", "chrome").to_owned(),
            password: field("pbk", "").to_owned(),
            short_id: field("sid", "").to_owned(),
            spider_x: field("spx", "").to_owned(),
            mldsa65_verify: field("pqv", "").to_owned(),
        };
        reality.validate()?;
        json!({"network": "raw", "security": "reality", "realitySettings": reality})
    } else {
        ensure!(valid_server_name(sni), "Invalid TLS server name");
        let mut tls = json!({"serverName": sni});
        let fingerprint = field("fp", "");
        if !fingerprint.is_empty() {
            ensure!(valid_fingerprint(fingerprint), "Invalid TLS fingerprint");
            tls["fingerprint"] = json!(fingerprint);
        }
        let alpn = split_list(field("alpn", ""));
        if !alpn.is_empty() {
            ensure!(
                alpn.len() <= 8
                    && alpn
                        .iter()
                        .all(|value| value.len() <= 32 && !value.chars().any(char::is_control)),
                "Invalid TLS ALPN"
            );
            tls["alpn"] = json!(alpn);
        }
        json!({"network": "raw", "security": "tls", "tlsSettings": tls})
    };
    let name = url
        .fragment()
        .map(|fragment| {
            percent_encoding::percent_decode_str(fragment)
                .decode_utf8_lossy()
                .into_owned()
        })
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect::<String>();
    if host.is_empty() || host.len() > 253 {
        bail!("Invalid VLESS server address");
    }
    let fallback_name: String = host.chars().take(80).collect();
    Ok(Node {
        source_id: query
            .get("profileId")
            .filter(|id| !id.trim().is_empty())
            .cloned(),
        name: if name.is_empty() { fallback_name } else { name },
        host: host.clone(),
        port,
        outbound: json!({
            "protocol": "vless",
            "settings": { "address": host, "port": port, "id": id.to_ascii_lowercase(), "encryption": "none", "flow": flow },
            "streamSettings": stream
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    const NODE: &str = "vless://00000000-0000-4000-8000-000000000001@vpn.example.test:443?type=tcp&security=tls&flow=xtls-rprx-vision&sni=cert.example.test&alpn=http%2F1.1&fp=chrome#Demo";

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        gzip_with(bytes, Compression::fast())
    }

    fn gzip_with(bytes: &[u8], compression: Compression) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), compression);
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn subscription_fetch_accepts_plain_text_and_gzip_text_or_base64() {
        let url = https_url("https://example.test/subscription").unwrap();
        let base64 = general_purpose::STANDARD.encode(NODE);
        for body in [
            NODE.as_bytes().to_vec(),
            gzip(NODE.as_bytes()),
            gzip(base64.as_bytes()),
        ] {
            let (nodes, used_hwid) = fetch_subscription_using(&url, None, false, |_, _| {
                Ok(assets::SubscriptionFetch::Body(body.clone()))
            })
            .unwrap();
            assert!(!used_hwid);
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].host, "vpn.example.test");
        }
    }

    #[test]
    fn subscription_rejects_truncated_gzip_and_invalid_checksum() {
        let mut compressed = gzip(NODE.as_bytes());
        assert_eq!(
            parse_subscription(&compressed[..compressed.len() - 1])
                .err()
                .unwrap()
                .to_string(),
            "Invalid gzip-compressed Xray subscription"
        );
        let crc = compressed.len() - 8;
        compressed[crc] ^= 1;
        assert_eq!(
            parse_subscription(&compressed).err().unwrap().to_string(),
            "Invalid gzip-compressed Xray subscription"
        );
    }

    #[test]
    fn subscription_limits_the_uncompressed_document_to_one_mib() {
        let mut document = NODE.as_bytes().to_vec();
        document.resize(MAX_IMPORT, b' ');
        assert_eq!(parse_subscription(&gzip(&document)).unwrap().len(), 1);
        document.push(b' ');
        assert_eq!(
            parse_subscription(&gzip(&document))
                .err()
                .unwrap()
                .to_string(),
            "Xray subscription exceeds 1 MiB"
        );
    }

    #[test]
    fn subscription_limits_the_compressed_body_to_one_mib() {
        let mut document = NODE.as_bytes().to_vec();
        document.resize(MAX_IMPORT, b' ');
        let compressed = gzip_with(&document, Compression::none());
        assert!(compressed.len() > MAX_IMPORT);
        assert_eq!(
            parse_subscription(&compressed).err().unwrap().to_string(),
            "Xray subscription exceeds 1 MiB"
        );
    }

    #[test]
    fn hwid_is_negotiated_for_any_provider_and_reused_while_plain_sources_never_send_it() {
        let root = std::env::temp_dir().join(format!("true-proxy-subscription-{}", new_id()));
        let url = https_url("https://sub.any-provider.example/token").unwrap();

        // Plain subscription: single request without HWID; device identity file is never created.
        let mut calls = 0;
        let (nodes, used_hwid) =
            fetch_subscription_using(&url, Some(&root), false, |source, hwid| {
                calls += 1;
                assert_eq!(source, url.as_str());
                assert!(hwid.is_none());
                Ok(assets::SubscriptionFetch::Body(NODE.as_bytes().to_vec()))
            })
            .unwrap();
        assert_eq!((calls, nodes.len(), used_hwid), (1, 1, false));
        assert!(!root.join("subscription-device.dpapi").exists());

        // Provider returning HwidRequired: automatically retries once with a saved stable HWID.
        let mut saved = String::new();
        let mut attempts = 0;
        let (nodes, used_hwid) = fetch_subscription_using(&url, Some(&root), false, |_, hwid| {
            attempts += 1;
            match hwid {
                None => Ok(assets::SubscriptionFetch::HwidRequired),
                Some(id) => {
                    saved = id.to_owned();
                    Ok(assets::SubscriptionFetch::Body(NODE.as_bytes().to_vec()))
                }
            }
        })
        .unwrap();
        assert_eq!((attempts, nodes.len(), used_hwid), (2, 1, true));
        assert_eq!(saved.len(), 64);

        // Subsequent refresh with prefer_hwid sends the same HWID on the first request.
        let mut refresh_calls = 0;
        let (nodes, used_hwid) = fetch_subscription_using(&url, Some(&root), true, |_, hwid| {
            refresh_calls += 1;
            assert_eq!(hwid, Some(saved.as_str()));
            Ok(assets::SubscriptionFetch::Body(NODE.as_bytes().to_vec()))
        })
        .unwrap();
        assert_eq!((refresh_calls, nodes.len(), used_hwid), (1, 1, true));

        // Provider returning a HWID placeholder node without HWID triggers one retry with HWID.
        let placeholder = NODE.replace("#Demo", "#Check%20HWID");
        let mut placeholder_calls = 0;
        let (nodes, used_hwid) = fetch_subscription_using(&url, Some(&root), false, |_, hwid| {
            placeholder_calls += 1;
            if hwid.is_none() {
                Ok(assets::SubscriptionFetch::Body(
                    placeholder.as_bytes().to_vec(),
                ))
            } else {
                assert_eq!(hwid, Some(saved.as_str()));
                Ok(assets::SubscriptionFetch::Body(NODE.as_bytes().to_vec()))
            }
        })
        .unwrap();
        assert_eq!((placeholder_calls, nodes.len(), used_hwid), (2, 1, true));

        // If the server still rejects the device with HWID, fail cleanly without looping.
        let error = fetch_subscription_using(&url, Some(&root), true, |_, _| {
            Ok(assets::SubscriptionFetch::Body(
                placeholder.as_bytes().to_vec(),
            ))
        })
        .err()
        .unwrap();
        assert!(error.to_string().contains("did not accept this device"));

        let error = fetch_subscription_using(&url, Some(&root), false, |_, _| {
            Ok(assets::SubscriptionFetch::HwidRequired)
        })
        .err()
        .unwrap();
        assert!(
            error
                .to_string()
                .contains("did not accept this device identity")
        );

        fs::remove_file(root.join("subscription-device.dpapi")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn imports_wrapped_vless_and_keeps_subscription_url_escapes() {
        let mut settings = Settings::default();
        let encoded_node =
            percent_encoding::utf8_percent_encode(NODE, percent_encoding::NON_ALPHANUMERIC);
        for link in [
            format!("v2raytun://import/{NODE}"),
            format!("V2RAYTUN://IMPORT/{encoded_node}"),
            format!("happ://add/{NODE}"),
            format!("HAPP://ADD/{encoded_node}"),
        ] {
            settings.import(&link).unwrap();
        }
        assert_eq!(settings.profiles.len(), 1);
        assert_eq!(settings.selected().unwrap().name, "Demo");

        let url = "https://example.test/list?token=a+b%2Fc&option=1";
        let encoded =
            percent_encoding::utf8_percent_encode(url, percent_encoding::NON_ALPHANUMERIC);
        for link in [
            format!("v2raytun://import/{url}"),
            format!("v2raytun://import/{encoded}"),
            format!("happ://add/{url}"),
            format!("happ://add/{encoded}"),
        ] {
            assert_eq!(unwrap_deeplink(&link).unwrap(), url, "{link}");
        }
    }

    #[test]
    fn rejects_encrypted_and_unsupported_deeplinks() {
        let mut settings = Settings::default();
        let error = settings.import("v2raytun://crypt/example").unwrap_err();
        assert!(error.to_string().contains("Encrypted v2RayTun links"));
        for action in ["crypt", "crypt2", "crypt3", "crypt4", "crypt5"] {
            let error = settings
                .import(&format!("happ://{action}/example"))
                .unwrap_err();
            assert!(
                error.to_string().contains("Encrypted Happ links"),
                "{action}: {error}"
            );
        }
        for invalid in [
            "v2raytun://import/http://example.test",
            "v2raytun://import/https%3A%2F%2Fexample.test%0Aother",
            "happ://add/",
            "happ://add/http://example.test",
            "happ://add/https%3A%2F%2Fexample.test%0Aother",
            "happ://unknown/https://example.test",
        ] {
            assert!(settings.import(invalid).is_err(), "{invalid}");
        }
        assert!(settings.profiles.is_empty());
    }

    #[test]
    fn vless_and_base64_subscription_preserve_tls_and_filter_unsupported_nodes() {
        let nodes = parse_nodes(NODE.as_bytes()).unwrap();
        assert_eq!(nodes[0].outbound["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(
            nodes[0].outbound["streamSettings"]["tlsSettings"]["serverName"],
            "cert.example.test"
        );
        let subscription = general_purpose::STANDARD.encode(format!(
            "{NODE}\n{}",
            NODE.replace("security=tls", "security=reality")
        ));
        assert_eq!(parse_nodes(subscription.as_bytes()).unwrap().len(), 1);
        assert!(parse_nodes(NODE.replace("security=tls", "security=none").as_bytes()).is_err());
    }

    #[test]
    fn profile_secret_is_protected_and_selection_survives_round_trip() {
        let mut settings = Settings::default();
        settings.import(NODE).unwrap();
        let serialized = serde_json::to_string(&settings).unwrap();
        assert!(!serialized.contains("00000000-0000-4000-8000-000000000001"));
        let restored: Settings = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.default_port().number, 2081);
        assert_eq!(
            restored.selected().unwrap().outbound().unwrap()["settings"]["address"],
            "vpn.example.test"
        );
        assert_eq!(
            restored.selected().unwrap().id,
            settings.selected().unwrap().id
        );
    }

    fn add_source(settings: &mut Settings, id: &str, body: &str) {
        settings
            .merge_nodes(parse_nodes(body.as_bytes()).unwrap(), Some(id))
            .unwrap();
        settings.subscriptions.push(Subscription {
            id: id.to_owned(),
            protected_url: String::new(),
            active_profile_removed: false,
            use_hwid: false,
        });
    }

    #[test]
    fn loading_old_dns_exit_keeps_the_resolver_and_drops_only_the_obsolete_field() {
        let directory = std::env::temp_dir().join(format!("true-proxy-dns-{}", new_id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("settings.json");
        let settings = Settings {
            dns: vec!["https://resolver.test/dns-query".into()],
            ..Settings::default()
        };
        let current = serde_json::to_value(&settings).unwrap();
        let mut old = current.clone();
        old["dns_exit_profile_id"] = json!("removed-profile");
        fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();

        let restored = Settings::load(&path).unwrap();
        assert_eq!(restored.dns, settings.dns);
        restored.save(&path).unwrap();
        let saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved, current);
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn toggling_and_rebinding_replace_only_the_active_profile_on_the_same_port() {
        let mut settings = Settings::default();
        let second_node = NODE
            .replace("vpn.example.test", "us.example.test")
            .replace("#Demo", "#USA");
        add_source(&mut settings, "A", &format!("{NODE}\n{second_node}"));
        add_source(&mut settings, "B", NODE);
        let first = settings.profiles[0].id.clone();
        let second = settings.profiles[1].id.clone();
        let third = settings.profiles[2].id.clone();
        let us_port = settings.add_port(&[]).unwrap();
        let default = settings.default_port().id.clone();
        assert!(settings.profiles.iter().all(|p| p.port_id == default));
        assert_eq!(settings.set_profile_port(&second, &us_port).unwrap(), None);
        assert_eq!(settings.toggle_profile(&second).unwrap(), None);
        assert_eq!(
            settings.toggle_profile(&third).unwrap().as_deref(),
            Some("Demo")
        );
        assert!(!settings.profiles[0].enabled);
        assert!(settings.profiles[1].enabled);
        assert!(settings.profiles[2].enabled);
        assert_eq!(
            settings
                .set_profile_port(&third, &us_port)
                .unwrap()
                .as_deref(),
            Some("USA")
        );
        assert!(!settings.profiles[1].enabled);
        assert!(settings.profiles[2].enabled);
        assert_eq!(settings.toggle_profile(&first).unwrap(), None);
        assert_eq!(settings.enabled_profiles().count(), 2);
        settings.toggle_profile(&third).unwrap();
        assert!(settings.profiles[0].enabled);
        assert_eq!(settings.enabled_profiles().count(), 1);
    }

    #[test]
    fn refresh_preserves_identity_through_rename_and_tls_change_but_does_not_replace_removed_node()
    {
        let mut settings = Settings::default();
        add_source(&mut settings, "A", NODE);
        let original = settings.profiles[0].clone();
        let port = settings.add_port(&[]).unwrap();
        settings.set_profile_port(&original.id, &port).unwrap();
        let renamed = NODE.replace("#Demo", "#Riga");
        settings
            .merge_nodes(parse_nodes(renamed.as_bytes()).unwrap(), Some("A"))
            .unwrap();
        assert!(settings.profiles[0].same_outbound(&original));
        let rotated = renamed.replace("fp=chrome", "fp=firefox");
        settings
            .merge_nodes(parse_nodes(rotated.as_bytes()).unwrap(), Some("A"))
            .unwrap();
        let profile = &settings.profiles[0];
        assert!(profile.enabled && !profile.same_outbound(&original));
        assert_eq!(profile.id, original.id);
        assert_eq!(profile.port_id, port);
        let other = rotated.replace("vpn.example.test", "other.example.test");
        settings
            .merge_nodes(parse_nodes(other.as_bytes()).unwrap(), Some("A"))
            .unwrap();
        assert_eq!(settings.enabled_profiles().count(), 0);
        assert!(settings.active_profile_removed(Some("A")));
        assert_ne!(settings.profiles[0].id, original.id);
        assert_eq!(settings.profiles[0].port_id, settings.default_port().id);
        for body in ["[ ]", "W10="] {
            let nodes = parse_nodes_inner(body.as_bytes(), true).unwrap();
            settings.merge_nodes(nodes, Some("A")).unwrap();
            assert!(settings.profiles.is_empty());
            assert!(settings.active_profile_removed(Some("A")));
        }
    }

    #[test]
    fn migration_atomically_preserves_legacy_listener_and_every_profile_id() {
        for active in [true, false] {
            let directory = std::env::temp_dir().join(format!("true-proxy-migrate-{}", new_id()));
            fs::create_dir_all(&directory).unwrap();
            let path = directory.join("settings.json");
            let mut fixture = Settings::default();
            add_source(&mut fixture, "A", NODE);
            add_source(&mut fixture, "B", NODE);
            let old = json!({
                "socks_port": 2082, "enabled": true, "dns": ["192.0.2.53"],
                "active": active.then(|| fixture.profiles[1].id.clone()),
                "profiles": fixture.profiles.iter().map(|profile| json!({
                    "id": profile.id, "name": profile.name, "host": profile.host,
                    "port": profile.port, "protected": profile.protected, "subscription": profile.subscription
                })).collect::<Vec<_>>(),
                "subscriptions": [{"id":"A","protected_url":""},{"id":"B","protected_url":""}]
            });
            fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
            let migrated = Settings::load(&path).unwrap();
            assert_eq!(migrated.default_port().number, 2082);
            assert_eq!(migrated.default_port().name, "Default");
            assert!(
                migrated
                    .profiles
                    .iter()
                    .all(|p| p.port_id == migrated.default_port().id)
            );
            assert_eq!(migrated.profiles[1].enabled, active);
            assert_eq!(migrated.profiles[1].id, fixture.profiles[1].id);
            assert_eq!(migrated.enabled_profiles().count(), usize::from(active));
            assert_eq!(migrated.dns, ["192.0.2.53"]);
            assert!(migrated.enabled);
            assert_eq!(migrated.ports.len(), 1);
            let saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert!(saved.get("socks_port").is_none() && saved.get("active").is_none());
            assert_eq!(Settings::load(&path).unwrap().ports, migrated.ports);
            fs::remove_file(path).unwrap();
            fs::remove_dir(directory).unwrap();
        }
    }

    #[test]
    fn disabled_bindings_protect_the_port_and_delete_reports_the_first_three_names() {
        let mut settings = Settings::default();
        let default = settings.default_port().id.clone();
        assert!(
            settings
                .remove_port(&default)
                .unwrap_err()
                .to_string()
                .contains("Default")
        );
        let port = settings.add_port(&[]).unwrap();
        let mut ids = Vec::new();
        for index in 1..=7 {
            let name = format!("Node {index}");
            settings
                .import(
                    &NODE
                        .replace(":443?", &format!(":44{index}?"))
                        .replace("Demo", &format!("Node%20{index}")),
                )
                .unwrap();
            let profile = settings.profiles.last().unwrap();
            assert_eq!(profile.name, name);
            let id = profile.id.clone();
            settings.set_profile_port(&id, &port).unwrap();
            ids.push(id);
        }
        settings.toggle_profile(&ids[0]).unwrap();
        assert_eq!(settings.enabled_profiles().count(), 0);
        assert_eq!(
            settings.remove_port(&port).unwrap_err().to_string(),
            "Used by Node 1, Node 2, Node 3 and 4 more. Unbind them first, then delete."
        );
        for id in &ids[1..] {
            settings.set_profile_port(id, &default).unwrap();
        }
        assert_eq!(
            settings.remove_port(&port).unwrap_err().to_string(),
            "Used by Node 1. Unbind it first, then delete."
        );
        settings.set_profile_port(&ids[0], &default).unwrap();
        settings.remove_port(&port).unwrap();
        assert_eq!(settings.ports.len(), 1);
    }

    #[test]
    fn port_edits_validate_names_range_uniqueness_and_socket_ownership() {
        use std::net::{Ipv4Addr, TcpListener, UdpSocket};
        let mut settings = Settings::default();
        settings.import(NODE).unwrap();
        let default = settings.default_port().id.clone();
        let second = settings.add_port(&[]).unwrap();
        assert!(settings.rename_port(&second, "  dEfAuLt  ").is_err());
        assert!(settings.rename_port(&default, " ").is_err());
        settings.rename_port(&default, "  Main  ").unwrap();
        assert_eq!(settings.default_port().name, "Main");
        assert!(settings.set_port_number(&second, 2081, &[2081]).is_err());
        assert!(settings.set_port_number(&default, 1023, &[1023]).is_err());
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for occupied in [
            tcp.local_addr().unwrap().port(),
            udp.local_addr().unwrap().port(),
        ] {
            assert!(settings.set_port_number(&default, occupied, &[]).is_err());
            settings
                .set_port_number(&default, occupied, &[occupied])
                .unwrap();
            assert_eq!(settings.default_port().number, occupied);
            assert_eq!(settings.profiles[0].port_id, default);
        }
        settings.set_port_number(&default, 65535, &[65535]).unwrap();
        assert_eq!(settings.effective_port(&settings.profiles[0]), 65535);
    }

    #[test]
    fn provider_id_keeps_a_renamed_and_moved_node_and_distinguishes_replacement_at_same_endpoint() {
        let mut settings = Settings::default();
        let source = NODE.replace("#Demo", "&profileId=server-1#Demo");
        add_source(&mut settings, "A", &source);
        let id = settings.profiles[0].id.clone();
        let port = settings.add_port(&[]).unwrap();
        settings.set_profile_port(&id, &port).unwrap();
        settings
            .merge_nodes(parse_nodes(NODE.as_bytes()).unwrap(), Some("A"))
            .unwrap();
        assert_eq!(settings.profiles[0].id, id);
        assert_eq!(settings.profiles[0].port_id, port);
        let moved = source
            .replace("vpn.example.test", "different.example.test")
            .replace("#Demo", "#Moved");
        settings
            .merge_nodes(parse_nodes(moved.as_bytes()).unwrap(), Some("A"))
            .unwrap();
        assert_eq!(settings.profiles[0].id, id);
        assert_eq!(settings.profiles[0].port_id, port);
        assert!(settings.profiles[0].enabled);
        let other = moved.replace("server-1", "server-2");
        settings
            .merge_nodes(parse_nodes(other.as_bytes()).unwrap(), Some("A"))
            .unwrap();
        assert_ne!(settings.profiles[0].id, id);
        assert!(!settings.profiles[0].enabled);
        assert!(settings.active_profile_removed(Some("A")));
    }

    #[test]
    fn only_a_valid_empty_subscription_removes_its_last_active_node() {
        for body in ["[ \n ]", "W10="] {
            let mut settings = Settings::default();
            add_source(&mut settings, "A", NODE);
            let active = settings.selected().unwrap().id.clone();
            for invalid in ["", "not a subscription", "{", "[{}]"] {
                let refreshed = parse_nodes_inner(invalid.as_bytes(), true)
                    .and_then(|nodes| settings.merge_nodes(nodes, Some("A")));
                assert!(refreshed.is_err());
                assert_eq!(settings.selected().unwrap().id, active);
                assert!(!settings.active_profile_removed(Some("A")));
            }
            assert!(parse_nodes(body.as_bytes()).is_err());
            let nodes = parse_nodes_inner(body.as_bytes(), true).unwrap();
            settings.merge_nodes(nodes, Some("A")).unwrap();
            assert_eq!(settings.enabled_profiles().count(), 0);
            assert_eq!(settings.subscription_ids().collect::<Vec<_>>(), ["A"]);
            assert!(settings.active_profile_removed(Some("A")));
            settings
                .merge_nodes(parse_nodes(NODE.as_bytes()).unwrap(), Some("A"))
                .unwrap();
            assert!(!settings.profiles[0].enabled);
        }
    }

    #[test]
    fn host_cache_keeps_shared_domain_until_its_last_profile_is_removed() {
        let mut settings = Settings::default();
        let domains = settings.import(NODE).unwrap();
        assert_eq!(domains, BTreeSet::from(["vpn.example.test".to_owned()]));
        settings.import(&NODE.replace(":443?", ":8443?")).unwrap();
        settings
            .import(&NODE.replace("vpn.example.test", "192.0.2.10"))
            .unwrap();
        let address = "192.0.2.11".parse().unwrap();
        settings.hosts.insert("vpn.example.test".into(), address);

        let first = settings.profiles[0].id.clone();
        settings.remove_profile(&first);
        assert_eq!(settings.upstream_ip(&settings.profiles[0]), Some(address));
        assert_eq!(
            settings.upstream_ip(&settings.profiles[1]),
            Some("192.0.2.10".parse().unwrap())
        );

        let last = settings.profiles[0].id.clone();
        settings.remove_profile(&last);
        assert!(settings.hosts.is_empty());
    }

    #[test]
    fn removing_subscription_or_manual_profiles_prunes_unused_hosts_only() {
        let mut settings = Settings::default();
        let shared = "192.0.2.10".parse().unwrap();
        let sub_only = "192.0.2.20".parse().unwrap();
        let manual_only = "192.0.2.30".parse().unwrap();

        let sub_a = "sub-a".to_owned();
        let sub_b = "sub-b".to_owned();
        let sub_empty = "sub-empty".to_owned();
        for id in [&sub_a, &sub_b, &sub_empty] {
            settings.subscriptions.push(Subscription {
                id: id.clone(),
                protected_url: String::new(),
                active_profile_removed: false,
                use_hwid: false,
            });
        }
        let nodes = [
            (NODE, Some(sub_a.as_str())),
            (
                &NODE.replace("vpn.example.test", "sub-a.example.test"),
                Some(sub_a.as_str()),
            ),
            (NODE, Some(sub_b.as_str())),
            (
                &NODE.replace("vpn.example.test", "manual.example.test"),
                None,
            ),
        ];
        for (link, source) in nodes {
            settings
                .merge_nodes(parse_nodes(link.as_bytes()).unwrap(), source)
                .unwrap();
        }
        settings.hosts.insert("vpn.example.test".into(), shared);
        settings.hosts.insert("sub-a.example.test".into(), sub_only);
        settings
            .hosts
            .insert("manual.example.test".into(), manual_only);

        settings.remove_subscription(&sub_empty);
        assert_eq!(
            settings.subscription_ids().collect::<Vec<_>>(),
            ["sub-a", "sub-b"]
        );

        settings.remove_subscription(&sub_a);
        assert_eq!(settings.subscription_ids().collect::<Vec<_>>(), ["sub-b"]);
        assert_eq!(settings.profiles.len(), 2);
        assert!(settings.hosts.contains_key("vpn.example.test"));
        assert!(!settings.hosts.contains_key("sub-a.example.test"));
        assert!(settings.hosts.contains_key("manual.example.test"));

        settings.clear_manual_profiles();
        assert_eq!(settings.profiles.len(), 1);
        assert_eq!(settings.profiles[0].subscription.as_deref(), Some("sub-b"));
        assert!(settings.hosts.contains_key("vpn.example.test"));
        assert!(!settings.hosts.contains_key("manual.example.test"));
    }

    #[test]
    fn failed_host_resolution_preserves_previously_saved_address() {
        let mut settings = Settings::default();
        let address = "192.0.2.11".parse().unwrap();
        // The system resolver rejects a name containing a NUL before querying DNS.
        let host = "invalid\0host".to_owned();
        settings.hosts.insert(host.clone(), address);

        assert_eq!(settings.resolve_hosts(BTreeSet::from([host.clone()])), 1);
        assert_eq!(settings.hosts.get(&host), Some(&address));
    }

    #[test]
    fn tunnel_dns_accepts_tcp_resolvers_with_optional_ports() {
        let resolvers = [
            "tcp://192.0.2.53:8853",
            "tcp://[2001:db8::53]:5353",
            "tcp://resolver.example",
            "https://resolver.example/dns-query",
            "192.0.2.54",
        ];
        assert_eq!(parse_dns(&resolvers.join(", ")).unwrap(), resolvers);
        for invalid in [
            ", ,",
            "tcp://",
            "tcp://resolver.example:0",
            "tcp://resolver.example:65536",
            "tcp://resolver.example:8853/path",
            "tcp://resolver.example?key=value",
            "tcp://resolver.example#fragment",
            "tcp://user@resolver.example",
            "tcp://%65xample.test",
            "tcp+local://resolver.example",
        ] {
            assert!(parse_dns(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn vless_parser_handles_empty_defaults_fragment_symbols_and_long_hostnames() {
        let link = "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?type=&headerType=&encryption=&security=tls&sni=&fp=#A+B&C=D%20%F0%9F%87%A9%F0%9F%87%AA";
        let node = parse_node(link).unwrap();
        assert_eq!(node.name, "A+B&C=D 🇩🇪");
        assert_eq!(
            node.outbound["streamSettings"]["tlsSettings"]["serverName"],
            "vpn.example.com"
        );

        let long_host = format!("{}.{}.example.com", "a".repeat(50), "b".repeat(50));
        let long_link = format!(
            "vless://11111111-2222-3333-4444-555555555555@{long_host}:443?security=tls&sni=vpn.example.com"
        );
        let long_node = parse_node(&long_link).unwrap();
        assert_eq!(long_node.name.chars().count(), 80);
        assert_eq!(long_node.host, long_host);
    }
}
