//! Public block lists an administrator can add with one choice. They are
//! suggestions of the app: the coordinator treats one like any other URL.

use crate::BlocklistFormat;

/// What a list is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DnsListCategory {
    /// Advertising and tracking.
    Ads,
    /// Malware, phishing and scams.
    Security,
    /// Social networks.
    Social,
    /// Adult content.
    Adult,
    /// Gambling.
    Gambling,
    /// Ways around DNS filtering.
    Bypass,
}

impl DnsListCategory {
    /// Every category, in the order they are offered.
    pub const ALL: [Self; 6] = [
        Self::Ads,
        Self::Security,
        Self::Social,
        Self::Adult,
        Self::Gambling,
        Self::Bypass,
    ];
}

/// A public list, kept up to date by its authors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsListPreset {
    /// Stable key; names its texts in the interface.
    pub key: &'static str,
    /// Its authors' name for it.
    pub name: &'static str,
    /// What it is about.
    pub category: DnsListCategory,
    /// Who maintains it.
    pub author: &'static str,
    /// The project's page.
    pub home: &'static str,
    /// SPDX id of its licence.
    pub license: &'static str,
    /// Where it is downloaded from.
    pub url: &'static str,
    /// Line format.
    pub format: BlocklistFormat,
    /// About how many names it blocks.
    pub rules: u32,
}

impl DnsListPreset {
    /// The preset downloaded from `url`.
    #[must_use]
    pub fn of_url(url: &str) -> Option<&'static Self> {
        DNS_LIST_PRESETS.iter().find(|preset| preset.url == url)
    }
}

/// The public lists offered, by category.
pub const DNS_LIST_PRESETS: &[DnsListPreset] = &[
    DnsListPreset {
        key: "ads-light",
        name: "HaGeZi Light",
        category: DnsListCategory::Ads,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 103_000,
    },
    DnsListPreset {
        key: "ads-balanced",
        name: "HaGeZi Pro mini",
        category: DnsListCategory::Ads,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.mini-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 124_000,
    },
    DnsListPreset {
        key: "ads-strict",
        name: "HaGeZi Pro",
        category: DnsListCategory::Ads,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 240_000,
    },
    DnsListPreset {
        key: "ads-hosts",
        name: "StevenBlack hosts",
        category: DnsListCategory::Ads,
        author: "StevenBlack",
        home: "https://github.com/StevenBlack/hosts",
        license: "MIT",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        format: BlocklistFormat::Hosts,
        rules: 92_000,
    },
    DnsListPreset {
        key: "threats",
        name: "HaGeZi Threat Intelligence mini",
        category: DnsListCategory::Security,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 125_000,
    },
    DnsListPreset {
        key: "threats-wide",
        name: "HaGeZi Threat Intelligence medium",
        category: DnsListCategory::Security,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 284_000,
    },
    DnsListPreset {
        key: "scams",
        name: "HaGeZi Fake",
        category: DnsListCategory::Security,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 9_700,
    },
    DnsListPreset {
        key: "social",
        name: "HaGeZi Social",
        category: DnsListCategory::Social,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/social-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 8_300,
    },
    DnsListPreset {
        key: "facebook",
        name: "Facebook",
        category: DnsListCategory::Social,
        author: "The Block List Project",
        home: "https://github.com/blocklistproject/Lists",
        license: "Unlicense",
        url: "https://raw.githubusercontent.com/blocklistproject/Lists/master/alt-version/facebook-nl.txt",
        format: BlocklistFormat::Domains,
        rules: 22_000,
    },
    DnsListPreset {
        key: "tiktok",
        name: "TikTok",
        category: DnsListCategory::Social,
        author: "The Block List Project",
        home: "https://github.com/blocklistproject/Lists",
        license: "Unlicense",
        url: "https://raw.githubusercontent.com/blocklistproject/Lists/master/alt-version/tiktok-nl.txt",
        format: BlocklistFormat::Domains,
        rules: 3_700,
    },
    DnsListPreset {
        key: "adult",
        name: "StevenBlack porn",
        category: DnsListCategory::Adult,
        author: "StevenBlack",
        home: "https://github.com/StevenBlack/hosts",
        license: "MIT",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
        format: BlocklistFormat::Hosts,
        rules: 77_000,
    },
    DnsListPreset {
        key: "adult-wide",
        name: "HaGeZi NSFW",
        category: DnsListCategory::Adult,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 318_000,
    },
    DnsListPreset {
        key: "gambling",
        name: "HaGeZi Gambling mini",
        category: DnsListCategory::Gambling,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.mini-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 73_000,
    },
    DnsListPreset {
        key: "bypass",
        name: "HaGeZi DoH, VPN and proxy bypass",
        category: DnsListCategory::Bypass,
        author: "HaGeZi",
        home: "https://github.com/hagezi/dns-blocklists",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
        format: BlocklistFormat::Domains,
        rules: 15_000,
    },
];

/// A name for a list known only by its URL: its preset's, or its host and
/// file.
#[must_use]
pub fn dns_list_name(url: &str) -> String {
    if let Some(preset) = DnsListPreset::of_url(url) {
        return preset.name.to_owned();
    }
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest.split(['?', '#']).next().unwrap_or(rest);
    let authority = path.split('/').next().unwrap_or(path);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let file = path
        .split('/')
        .skip(1)
        .filter(|part| !part.is_empty())
        .last();
    let name = file.map_or_else(|| host.to_owned(), |file| format!("{host}: {file}"));
    name.chars()
        .filter(|c| !c.is_control())
        .take(super::DNS_LIST_NAME_MAX)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn presets_are_distinct_https_and_offered() {
        let keys: BTreeSet<_> = DNS_LIST_PRESETS.iter().map(|preset| preset.key).collect();
        let urls: BTreeSet<_> = DNS_LIST_PRESETS.iter().map(|preset| preset.url).collect();
        assert_eq!(keys.len(), DNS_LIST_PRESETS.len());
        assert_eq!(urls.len(), DNS_LIST_PRESETS.len());
        for preset in DNS_LIST_PRESETS {
            assert!(preset.url.starts_with("https://"), "{}", preset.key);
            assert!(preset.name.chars().count() <= super::super::DNS_LIST_NAME_MAX);
            assert!(DnsListCategory::ALL.contains(&preset.category));
        }
    }

    #[test]
    fn lists_without_a_name_are_called_by_their_url_without_secrets() {
        assert_eq!(dns_list_name(DNS_LIST_PRESETS[0].url), "HaGeZi Light");
        assert_eq!(
            dns_list_name("https://user:pass@lists.example/a/ads.txt?token=x"),
            "lists.example: ads.txt"
        );
        assert_eq!(dns_list_name("https://lists.example/"), "lists.example");
        assert_eq!(
            dns_list_name(&format!("https://h/{}", "a".repeat(99))).len(),
            60
        );
    }
}
