//! Threat intelligence index, built-in baseline feeds, and online open-source feed parsers.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use eep_core::{FeedStats, PolicyRule, RuleAction, RuleKind};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use jiff::Timestamp;
use tracing::warn;
use url::Url;

/// SHA-256 of the standard 68-byte EICAR antivirus test file.
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// Public abuse.ch Feodo Tracker recommended IP blocklist (plain text, one IP per line).
const FEODO_IP_FEED_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";

/// Public abuse.ch `URLhaus` active malicious URLs feed (plain text, one URL per line).
const URLHAUS_TEXT_FEED_URL: &str = "https://urlhaus.abuse.ch/downloads/text_online/";

/// Curated public DNS-over-HTTPS (`DoH`) IPv4 endpoints blocked when DNS bypass protection is active.
const PUBLIC_DOH_IPV4: &[&str] = &[
    "1.0.0.1/32",         // Cloudflare
    "1.1.1.1/32",         // Cloudflare
    "8.8.4.4/32",         // Google
    "8.8.8.8/32",         // Google
    "9.9.9.9/32",         // Quad9
    "45.90.28.0/24",      // NextDNS
    "45.90.30.0/24",      // NextDNS
    "94.140.14.14/32",    // AdGuard
    "94.140.15.15/32",    // AdGuard
    "149.112.112.112/32", // Quad9
    "194.242.2.2/32",     // Mullvad
    "208.67.220.220/32",  // OpenDNS
    "208.67.222.222/32",  // OpenDNS
];

/// Curated public DNS-over-HTTPS (`DoH`) IPv6 endpoints blocked when DNS bypass protection is active.
const PUBLIC_DOH_IPV6: &[&str] = &[
    "2001:4860:4860::8844/128", // Google
    "2001:4860:4860::8888/128", // Google
    "2606:4700:4700::1001/128", // Cloudflare
    "2606:4700:4700::1111/128", // Cloudflare
    "2620:fe::9/128",           // Quad9
    "2620:fe::fe/128",          // Quad9
    "2620:119:35::35/128",      // OpenDNS
    "2620:119:53::53/128",      // OpenDNS
    "2a07:a8c0::/32",           // NextDNS
    "2a07:a8c1::/32",           // NextDNS
    "2a07:e340::2/128",         // Mullvad
    "2a10:50c0::ad1:ff/128",    // AdGuard
    "2a10:50c0::ad2:ff/128",    // AdGuard
];

/// In-memory threat indicator index combining feeds and custom local policy rules.
#[derive(Debug, Clone, Default)]
pub struct ThreatIndex {
    feed_ipv4: HashSet<Ipv4Net>,
    feed_ipv6: HashSet<Ipv6Net>,
    feed_fqdns: HashMap<String, String>,
    feed_hashes: HashMap<String, String>,

    custom_block_ipv4: HashSet<Ipv4Net>,
    custom_block_ipv6: HashSet<Ipv6Net>,
    custom_allow_ipv4: HashSet<Ipv4Net>,
    custom_allow_ipv6: HashSet<Ipv6Net>,

    custom_block_fqdns: HashSet<String>,
    custom_allow_fqdns: HashSet<String>,

    custom_block_hashes: HashSet<String>,
    custom_allow_hashes: HashSet<String>,

    last_updated_at: Option<Timestamp>,
}

impl ThreatIndex {
    /// Creates an index pre-populated with safe baseline test indicators (EICAR + RFC 2606/5737).
    #[must_use]
    pub fn with_baseline() -> Self {
        let mut index = Self::default();
        index.load_baseline();
        index
    }

    /// Loads deterministic, safe baseline indicators for local and VM functional testing.
    pub fn load_baseline(&mut self) {
        // RFC 5737 TEST-NET-2 & TEST-NET-3 IPs (never route to real hosts on the public Internet).
        if let Ok(net) = "203.0.113.10/32".parse::<Ipv4Net>() {
            self.feed_ipv4.insert(net);
        }
        if let Ok(net) = "198.51.100.10/32".parse::<Ipv4Net>() {
            self.feed_ipv4.insert(net);
        }

        // RFC 2606 `.example` FQDNs reserved for testing (forwarded by systemd-resolved, unlike `.invalid`).
        self.feed_fqdns.insert(
            "malware.eep.example".to_owned(),
            "eep_baseline_fqdn".to_owned(),
        );
        self.feed_fqdns.insert(
            "phishing.eep.example".to_owned(),
            "eep_baseline_fqdn".to_owned(),
        );

        // Standard EICAR antivirus test file SHA-256.
        self.feed_hashes
            .insert(EICAR_SHA256.to_owned(), "EICAR-Test-File".to_owned());

        self.last_updated_at = Some(Timestamp::now());
    }

    /// Rebuilds the custom rule overlay from persisted [`PolicyRule`] records.
    pub fn apply_custom_rules(&mut self, rules: &[PolicyRule]) {
        self.custom_block_ipv4.clear();
        self.custom_block_ipv6.clear();
        self.custom_allow_ipv4.clear();
        self.custom_allow_ipv6.clear();
        self.custom_block_fqdns.clear();
        self.custom_allow_fqdns.clear();
        self.custom_block_hashes.clear();
        self.custom_allow_hashes.clear();

        for rule in rules {
            match rule.kind {
                RuleKind::Ip => {
                    if let Some(net) = parse_ip_or_cidr(&rule.value) {
                        match (net, rule.action) {
                            (IpNet::V4(v4), RuleAction::Block) => {
                                self.custom_block_ipv4.insert(v4);
                            }
                            (IpNet::V4(v4), RuleAction::Allow) => {
                                self.custom_allow_ipv4.insert(v4);
                            }
                            (IpNet::V6(v6), RuleAction::Block) => {
                                self.custom_block_ipv6.insert(v6);
                            }
                            (IpNet::V6(v6), RuleAction::Allow) => {
                                self.custom_allow_ipv6.insert(v6);
                            }
                        }
                    }
                }
                RuleKind::Fqdn => {
                    let domain = normalize_fqdn(&rule.value);
                    if !domain.is_empty() {
                        match rule.action {
                            RuleAction::Block => {
                                self.custom_block_fqdns.insert(domain);
                            }
                            RuleAction::Allow => {
                                self.custom_allow_fqdns.insert(domain);
                            }
                        }
                    }
                }
                RuleKind::Url => {
                    if let Some(extracted) = extract_url_host(&rule.value) {
                        match extracted {
                            UrlHost::Ip(IpNet::V4(v4)) => match rule.action {
                                RuleAction::Block => {
                                    self.custom_block_ipv4.insert(v4);
                                }
                                RuleAction::Allow => {
                                    self.custom_allow_ipv4.insert(v4);
                                }
                            },
                            UrlHost::Ip(IpNet::V6(v6)) => match rule.action {
                                RuleAction::Block => {
                                    self.custom_block_ipv6.insert(v6);
                                }
                                RuleAction::Allow => {
                                    self.custom_allow_ipv6.insert(v6);
                                }
                            },
                            UrlHost::Fqdn(domain) => match rule.action {
                                RuleAction::Block => {
                                    self.custom_block_fqdns.insert(domain);
                                }
                                RuleAction::Allow => {
                                    self.custom_allow_fqdns.insert(domain);
                                }
                            },
                        }
                    }
                }
                RuleKind::Sha256 => {
                    let digest = rule.value.trim().to_ascii_lowercase();
                    if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
                        match rule.action {
                            RuleAction::Block => {
                                self.custom_block_hashes.insert(digest);
                            }
                            RuleAction::Allow => {
                                self.custom_allow_hashes.insert(digest);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Inserts a single IP/CIDR indicator into the feed set.
    pub fn insert_ip_net(&mut self, net: IpNet) -> bool {
        match net {
            IpNet::V4(v4) => self.feed_ipv4.insert(v4),
            IpNet::V6(v6) => self.feed_ipv6.insert(v6),
        }
    }

    /// Inserts a normalized FQDN indicator into the feed map.
    pub fn insert_fqdn(&mut self, fqdn: &str, source_name: &str) -> bool {
        let normalized = normalize_fqdn(fqdn);
        if normalized.is_empty() {
            return false;
        }
        self.feed_fqdns
            .insert(normalized, source_name.to_owned())
            .is_none()
    }

    /// Inserts a lowercase SHA-256 hash indicator into the feed map.
    pub fn insert_hash(&mut self, sha256: &str, rule_name: &str) -> bool {
        let digest = sha256.trim().to_ascii_lowercase();
        if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        self.feed_hashes
            .insert(digest, rule_name.to_owned())
            .is_none()
    }

    /// Parses a newline-delimited IP/CIDR blocklist feed (ignoring `#` comments).
    pub fn ingest_ip_feed(&mut self, content: &str) -> usize {
        let mut added = 0;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(net) = parse_ip_or_cidr(trimmed) {
                match net {
                    IpNet::V4(v4) => {
                        if self.feed_ipv4.insert(v4) {
                            added += 1;
                        }
                    }
                    IpNet::V6(v6) => {
                        if self.feed_ipv6.insert(v6) {
                            added += 1;
                        }
                    }
                }
            }
        }
        self.last_updated_at = Some(Timestamp::now());
        added
    }

    /// Parses a newline-delimited malicious URL feed (like abuse.ch `URLhaus`),
    /// extracting FQDNs and IP literals for non-MITM blocking.
    pub fn ingest_url_feed(&mut self, content: &str, source_name: &str) -> usize {
        let mut added = 0;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(host) = extract_url_host(trimmed) {
                match host {
                    UrlHost::Ip(IpNet::V4(v4)) => {
                        if self.feed_ipv4.insert(v4) {
                            added += 1;
                        }
                    }
                    UrlHost::Ip(IpNet::V6(v6)) => {
                        if self.feed_ipv6.insert(v6) {
                            added += 1;
                        }
                    }
                    UrlHost::Fqdn(domain) => {
                        if self
                            .feed_fqdns
                            .insert(domain, source_name.to_owned())
                            .is_none()
                        {
                            added += 1;
                        }
                    }
                }
            }
        }
        self.last_updated_at = Some(Timestamp::now());
        added
    }

    /// Fetches public open-source threat feeds (Feodo Tracker + `URLhaus`) over HTTPS.
    pub async fn refresh_online_feeds(&mut self) -> FeedStats {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(Duration::from_secs(20))
            .build();

        let Ok(client) = client else {
            return self.stats();
        };

        if let Ok(resp) = client.get(FEODO_IP_FEED_URL).send().await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
        {
            let _ = self.ingest_ip_feed(&text);
        } else {
            warn!("failed to refresh Feodo IP feed; keeping existing indicators");
        }

        if let Ok(resp) = client.get(URLHAUS_TEXT_FEED_URL).send().await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
        {
            let _ = self.ingest_url_feed(&text, "urlhaus");
        } else {
            warn!("failed to refresh URLhaus feed; keeping existing indicators");
        }

        self.last_updated_at = Some(Timestamp::now());
        self.stats()
    }

    /// Returns effective blocked IPv4 networks (feeds + custom blocks - custom allows).
    #[must_use]
    pub fn effective_blocked_ipv4(&self) -> Vec<Ipv4Net> {
        let mut nets: Vec<Ipv4Net> = self
            .feed_ipv4
            .union(&self.custom_block_ipv4)
            .copied()
            .filter(|net| !self.custom_allow_ipv4.contains(net))
            .collect();
        nets.sort();
        nets
    }

    /// Returns effective blocked IPv6 networks (feeds + custom blocks - custom allows).
    #[must_use]
    pub fn effective_blocked_ipv6(&self) -> Vec<Ipv6Net> {
        let mut nets: Vec<Ipv6Net> = self
            .feed_ipv6
            .union(&self.custom_block_ipv6)
            .copied()
            .filter(|net| !self.custom_allow_ipv6.contains(net))
            .collect();
        nets.sort();
        nets
    }

    /// Returns curated public `DoH` IPv4 endpoints not explicitly allowlisted by custom IP rules.
    #[must_use]
    pub fn effective_blocked_doh_ipv4(&self) -> Vec<Ipv4Net> {
        let mut nets: Vec<Ipv4Net> = PUBLIC_DOH_IPV4
            .iter()
            .filter_map(|raw| raw.parse::<Ipv4Net>().ok())
            .filter(|net| {
                !self
                    .custom_allow_ipv4
                    .iter()
                    .any(|allow| allow == net || allow.contains(net))
            })
            .collect();
        nets.sort();
        nets
    }

    /// Returns curated public `DoH` IPv6 endpoints not explicitly allowlisted by custom IP rules.
    #[must_use]
    pub fn effective_blocked_doh_ipv6(&self) -> Vec<Ipv6Net> {
        let mut nets: Vec<Ipv6Net> = PUBLIC_DOH_IPV6
            .iter()
            .filter_map(|raw| raw.parse::<Ipv6Net>().ok())
            .filter(|net| {
                !self
                    .custom_allow_ipv6
                    .iter()
                    .any(|allow| allow == net || allow.contains(net))
            })
            .collect();
        nets.sort();
        nets
    }

    /// Checks whether a queried FQDN (or any of its parent domains) is blocked.
    /// Returns the matching rule/feed source name if blocked.
    #[must_use]
    pub fn match_blocked_fqdn(&self, raw_domain: &str) -> Option<String> {
        let domain = normalize_fqdn(raw_domain);
        if domain.is_empty() {
            return None;
        }

        // Check allowlist across exact domain and parent suffixes first.
        for candidate in domain_suffixes(&domain) {
            if self.custom_allow_fqdns.contains(candidate) {
                return None;
            }
        }

        for candidate in domain_suffixes(&domain) {
            if self.custom_block_fqdns.contains(candidate) {
                return Some("custom_blocklist".to_owned());
            }
            if let Some(source) = self.feed_fqdns.get(candidate) {
                return Some(source.clone());
            }
        }

        None
    }

    /// Checks whether a SHA-256 hex digest is explicitly allowlisted.
    #[must_use]
    pub fn is_hash_allowlisted(&self, sha256: &str) -> bool {
        self.custom_allow_hashes
            .contains(&sha256.trim().to_ascii_lowercase())
    }

    /// Checks whether a SHA-256 hex digest matches a blocked hash (respecting allowlists).
    #[must_use]
    pub fn match_blocked_hash(&self, sha256: &str) -> Option<String> {
        let digest = sha256.trim().to_ascii_lowercase();
        if self.custom_allow_hashes.contains(&digest) {
            return None;
        }
        if self.custom_block_hashes.contains(&digest) {
            return Some("custom_hash_blocklist".to_owned());
        }
        self.feed_hashes.get(&digest).cloned()
    }

    /// Returns aggregate indicator counts.
    #[must_use]
    pub fn stats(&self) -> FeedStats {
        FeedStats {
            blocked_ips: self.effective_blocked_ipv4().len() + self.effective_blocked_ipv6().len(),
            blocked_fqdns: self
                .feed_fqdns
                .keys()
                .chain(self.custom_block_fqdns.iter())
                .filter(|d| !self.custom_allow_fqdns.contains(*d))
                .collect::<HashSet<_>>()
                .len(),
            blocked_hashes: self
                .feed_hashes
                .keys()
                .chain(self.custom_block_hashes.iter())
                .filter(|h| !self.custom_allow_hashes.contains(*h))
                .collect::<HashSet<_>>()
                .len(),
            last_updated_at: self.last_updated_at,
        }
    }
}

/// Host extracted from a URL indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlHost {
    /// IPv4/IPv6 host literal.
    Ip(IpNet),
    /// Normalized domain name.
    Fqdn(String),
}

/// Normalizes a domain name to lowercase without trailing dot.
#[must_use]
pub fn normalize_fqdn(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parses either a single IP address or a CIDR prefix into an [`IpNet`].
#[must_use]
pub fn parse_ip_or_cidr(raw: &str) -> Option<IpNet> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Some(net);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(IpNet::from(ip));
    }
    None
}

/// Extracts the host (FQDN or IP) from a full URL string.
#[must_use]
pub fn extract_url_host(raw: &str) -> Option<UrlHost> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let host = parsed.host_str()?;
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(UrlHost::Ip(IpNet::from(ip)));
    }
    let fqdn = normalize_fqdn(unbracketed);
    if fqdn.is_empty() {
        None
    } else {
        Some(UrlHost::Fqdn(fqdn))
    }
}

fn domain_suffixes(domain: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(domain), |current| {
        current.split_once('.').map(|(_, rest)| rest)
    })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn baseline_blocks_exact_and_subdomains_and_respects_allowlist() {
        let mut index = ThreatIndex::with_baseline();
        assert!(index.match_blocked_fqdn("malware.eep.example").is_some());
        assert!(
            index
                .match_blocked_fqdn("drop.sub.MALWARE.eep.example.")
                .is_some()
        );
        assert!(index.match_blocked_fqdn("fedoraproject.org").is_none());

        let allow = PolicyRule {
            id: Uuid::new_v4(),
            kind: RuleKind::Fqdn,
            value: "malware.eep.example".to_owned(),
            action: RuleAction::Allow,
            reason: Some("override".to_owned()),
            created_at: Timestamp::now(),
        };
        index.apply_custom_rules(&[allow]);
        assert!(index.match_blocked_fqdn("malware.eep.example").is_none());
    }

    #[test]
    fn url_feed_extracts_both_fqdns_and_ip_literals() {
        let mut index = ThreatIndex::default();
        let feed = "\
# comment line
http://evil-host.test.invalid/dropper.bin
https://198.51.100.42:8443/stage2
";
        let added = index.ingest_url_feed(feed, "test_urlhaus");
        assert_eq!(added, 2);
        assert_eq!(
            index
                .match_blocked_fqdn("evil-host.test.invalid")
                .as_deref(),
            Some("test_urlhaus")
        );
        assert!(
            index
                .effective_blocked_ipv4()
                .contains(&"198.51.100.42/32".parse().expect("valid net"))
        );
    }

    #[test]
    fn curated_doh_lists_respect_custom_ip_allowlist() {
        let mut index = ThreatIndex::default();
        let cf_v4: Ipv4Net = "1.1.1.1/32".parse().expect("valid v4");
        let google_v4: Ipv4Net = "8.8.8.8/32".parse().expect("valid v4");
        let cf_v6: Ipv6Net = "2606:4700:4700::1111/128".parse().expect("valid v6");

        let v4_list = index.effective_blocked_doh_ipv4();
        let v6_list = index.effective_blocked_doh_ipv6();
        assert!(v4_list.contains(&cf_v4));
        assert!(v4_list.contains(&google_v4));
        assert!(v6_list.contains(&cf_v6));

        let allow_rules = vec![
            PolicyRule {
                id: Uuid::new_v4(),
                kind: RuleKind::Ip,
                value: "1.1.1.0/24".to_owned(),
                action: RuleAction::Allow,
                reason: Some("allow cloudflare doh".to_owned()),
                created_at: Timestamp::now(),
            },
            PolicyRule {
                id: Uuid::new_v4(),
                kind: RuleKind::Ip,
                value: "2606:4700:4700::1111/128".to_owned(),
                action: RuleAction::Allow,
                reason: Some("allow cloudflare doh v6".to_owned()),
                created_at: Timestamp::now(),
            },
        ];
        index.apply_custom_rules(&allow_rules);

        let v4_filtered = index.effective_blocked_doh_ipv4();
        let v6_filtered = index.effective_blocked_doh_ipv6();
        assert!(!v4_filtered.contains(&cf_v4));
        assert!(v4_filtered.contains(&google_v4));
        assert!(!v6_filtered.contains(&cf_v6));
    }
}
