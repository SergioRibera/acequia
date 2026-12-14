//! Line parsers for the [`BlocklistFormat`]s. Lines that are not valid rules
//! are counted and skipped, never fatal: public lists routinely carry
//! comments, cosmetic rules and the odd malformed entry.

use std::net::IpAddr;

use acequia_core::BlocklistFormat;

use super::set::{RuleSet, hash_name, normalize};

/// Names hosts files map to loopback for the local system, not to block.
const HOSTS_LOCAL_NAMES: &[&str] = &["localhost.localdomain", "ip6-localhost.localdomain"];

/// Rules read from one list.
#[derive(Debug, Default)]
pub(crate) struct Parsed {
    pub(crate) block: RuleSet,
    pub(crate) allow: RuleSet,
    pub(crate) skipped: usize,
}

/// One accepted rule.
enum Rule {
    BlockExact(String),
    BlockSubtree(String),
    AllowSubtree(String),
}

pub(crate) fn parse(format: BlocklistFormat, bytes: &[u8]) -> Parsed {
    let mut block_exact = Vec::new();
    let mut block_subtree = Vec::new();
    let mut allow_subtree = Vec::new();
    let mut skipped = 0;

    for line in bytes.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        // Non-ASCII lines are skipped: valid rule names are ASCII
        // (internationalized names appear in punycode).
        let Some(line) = std::str::from_utf8(line).ok().filter(|l| l.is_ascii()) else {
            skipped += 1;
            continue;
        };
        let line = line.trim();
        if line.is_empty() || is_comment(format, line) {
            continue;
        }
        let rules = match format {
            BlocklistFormat::Hosts => hosts_line(line),
            BlocklistFormat::Domains => domains_line(line).map(|rule| vec![rule]),
            BlocklistFormat::Adblock => adblock_line(line).map(|rule| vec![rule]),
        };
        let Some(rules) = rules else {
            skipped += 1;
            continue;
        };
        for rule in rules {
            match rule {
                Rule::BlockExact(name) => block_exact.push(hash_name(&name)),
                Rule::BlockSubtree(name) => block_subtree.push(hash_name(&name)),
                Rule::AllowSubtree(name) => allow_subtree.push(hash_name(&name)),
            }
        }
    }

    Parsed {
        block: RuleSet {
            exact: block_exact.into_iter().collect(),
            subtree: block_subtree.into_iter().collect(),
        },
        allow: RuleSet {
            exact: std::iter::empty().collect(),
            subtree: allow_subtree.into_iter().collect(),
        },
        skipped,
    }
}

fn is_comment(format: BlocklistFormat, line: &str) -> bool {
    match format {
        BlocklistFormat::Hosts | BlocklistFormat::Domains => line.starts_with('#'),
        // `!` comments and `[Adblock Plus 2.0]`-style headers.
        BlocklistFormat::Adblock => line.starts_with('!') || line.starts_with('['),
    }
}

/// `<address> <name> [<name>...] [# comment]`: every name is blocked
/// exactly, as hosts files list each host they mean.
fn hosts_line(line: &str) -> Option<Vec<Rule>> {
    let line = line.split('#').next().unwrap_or_default();
    let mut fields = line.split_whitespace();
    fields.next()?.parse::<IpAddr>().ok()?;
    let rules: Vec<Rule> = fields
        .filter(|name| name.parse::<IpAddr>().is_err())
        .filter_map(normalize)
        .filter(|name| !HOSTS_LOCAL_NAMES.contains(&name.as_str()))
        .map(Rule::BlockExact)
        .collect();
    (!rules.is_empty()).then_some(rules)
}

/// `<domain> [# comment]`, optionally written `*.domain` or `.domain`:
/// blocks the domain and its subdomains.
fn domains_line(line: &str) -> Option<Rule> {
    let line = line.split('#').next().unwrap_or_default().trim();
    let mut fields = line.split_whitespace();
    let name = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let name = name
        .strip_prefix("*.")
        .or_else(|| name.strip_prefix('.'))
        .unwrap_or(name);
    normalize(name).map(Rule::BlockSubtree)
}

/// `||domain^` blocks the domain and its subdomains; `@@||domain^` allows
/// them. A trailing `|` is accepted. Rules with modifiers (`$...`), paths,
/// wildcards or any other syntax only make sense in a browser and are
/// skipped.
fn adblock_line(line: &str) -> Option<Rule> {
    let (allow, rule) = match line.strip_prefix("@@") {
        Some(rule) => (true, rule),
        None => (false, line),
    };
    let rule = rule.strip_prefix("||")?;
    let (name, rest) = rule.split_once('^')?;
    if !(rest.is_empty() || rest == "|") {
        return None;
    }
    let name = normalize(name)?;
    Some(if allow {
        Rule::AllowSubtree(name)
    } else {
        Rule::BlockSubtree(name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::set::NameHashes;

    fn blocks(parsed: &Parsed, name: &str) -> bool {
        parsed.block.matches(&NameHashes::new(name))
    }

    #[test]
    fn hosts_lines() {
        let parsed = parse(
            BlocklistFormat::Hosts,
            b"# comment\r\n127.0.0.1 localhost\n0.0.0.0 ads.example tracker.example # x\n\
              ::1 ip6-localhost.localdomain\nnot-an-ip bad.example\n0.0.0.0\n",
        );
        assert!(blocks(&parsed, "ads.example"));
        assert!(blocks(&parsed, "tracker.example"));
        assert!(!blocks(&parsed, "sub.ads.example"));
        assert!(!blocks(&parsed, "bad.example"));
        assert_eq!(parsed.block.len(), 2);
        // localhost (single label), ip6-localhost.localdomain, not-an-ip and
        // the bare address.
        assert_eq!(parsed.skipped, 4);
    }

    #[test]
    fn domains_lines() {
        let parsed = parse(
            BlocklistFormat::Domains,
            b"# comment\nads.example\n*.wild.example\n.dot.example # trailing\n\
              two words.example\nbad_label*.example\n",
        );
        assert!(blocks(&parsed, "ads.example"));
        assert!(blocks(&parsed, "x.ads.example"));
        assert!(blocks(&parsed, "wild.example"));
        assert!(blocks(&parsed, "a.dot.example"));
        assert_eq!(parsed.block.len(), 3);
        assert_eq!(parsed.skipped, 2);
    }

    #[test]
    fn adblock_lines() {
        let parsed = parse(
            BlocklistFormat::Adblock,
            b"[Adblock Plus 2.0]\n! comment\n||ads.example^\n||pipe.example^|\n\
              @@||good.ads.example^\n||mod.example^$third-party\n||path.example/x^\n\
              ##.banner\n/regex/\n||wild*.example^\n",
        );
        assert!(blocks(&parsed, "ads.example"));
        assert!(blocks(&parsed, "x.pipe.example"));
        assert!(parsed.allow.matches(&NameHashes::new("good.ads.example")));
        assert!(!blocks(&parsed, "mod.example"));
        assert_eq!(parsed.block.len(), 2);
        assert_eq!(parsed.skipped, 5);
    }

    #[test]
    fn non_ascii_lines_are_skipped() {
        let parsed = parse(
            BlocklistFormat::Domains,
            "ads.example\nñ.example\n".as_bytes(),
        );
        assert_eq!(parsed.block.len(), 1);
        assert_eq!(parsed.skipped, 1);
    }
}
