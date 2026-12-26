//! Finds what an argument names. Names are compared ignoring case and in
//! full: a part of one must never pick something to change.

use app_actions::Error;

use super::Runner;
use crate::backend::{
    DnsList, DnsRule, ExitNodeAdmin, GroupId, GroupSummary, Peer, PickScope, Rule, RuleFilter,
    SavedNetwork, Selector, Target, TargetKind, Token, UserId, UserSummary, Webhook,
};

/// The one item called `wanted`; `names` gives what each one goes by.
pub(super) fn exact<'a, T: 'a>(
    kind: &str,
    wanted: &str,
    items: impl IntoIterator<Item = T>,
    names: impl Fn(&T) -> Vec<String>,
) -> Result<T, Error> {
    let wanted = wanted.trim();
    let folded = wanted.to_lowercase();
    let mut found = items
        .into_iter()
        .filter(|item| names(item).iter().any(|name| name.to_lowercase() == folded));
    let first = found
        .next()
        .ok_or_else(|| Error::NotFound(format!("no {kind} is called '{wanted}'")))?;
    if found.next().is_some() {
        return Err(Error::InvalidArguments(format!(
            "more than one {kind} is called '{wanted}'; choose it in the app"
        )));
    }
    Ok(first)
}

/// What a rule goes by: its name, or what it says when it has none.
pub(super) fn rule_label(rule: &Rule) -> String {
    if rule.name.is_empty() {
        super::view::rule_sentence(rule)
    } else {
        rule.name.clone()
    }
}

impl Runner {
    /// A device this one may see.
    pub(super) async fn peer_called(&self, name: &str) -> Result<Peer, Error> {
        let peers = self.backend.peers().await?;
        exact("device", name, peers, |peer| vec![peer.name.clone()])
    }

    /// Any device of the organization, for administrators.
    pub(super) async fn device_called(&self, name: &str) -> Result<Peer, Error> {
        let query = name.trim().to_owned();
        let devices = self.backend.access_devices(query, Vec::new()).await?;
        exact("device", name, devices, |device| vec![device.name.clone()])
    }

    pub(super) async fn network_called(&self, name: &str) -> Result<SavedNetwork, Error> {
        let networks = self.backend.networks().await?.list;
        // The domain tells apart two networks with the same label.
        let domain = |network: &SavedNetwork| network.domain.eq_ignore_ascii_case(name.trim());
        if networks.iter().filter(|network| domain(network)).count() == 1 {
            return exact("network", name, networks, |network| {
                vec![network.domain.clone()]
            });
        }
        exact("network", name, networks, |network| {
            vec![network.label.clone()]
        })
    }

    /// Someone, by name or email.
    pub(super) async fn person_called(&self, name: &str) -> Result<UserSummary, Error> {
        let mut people = Vec::new();
        let mut after: Option<UserId> = None;
        loop {
            let page = self
                .backend
                .users(name.trim().to_owned(), after.take())
                .await?;
            after = page.items.last().map(|person| person.id);
            people.extend(page.items);
            if !page.more || after.is_none() {
                break;
            }
        }
        exact("person", name, people, |person| {
            std::iter::once(person.name.clone())
                .chain(person.email.clone())
                .collect()
        })
    }

    pub(super) async fn group_called(&self, name: &str) -> Result<GroupSummary, Error> {
        let mut groups = Vec::new();
        let mut after: Option<GroupId> = None;
        loop {
            let page = self
                .backend
                .groups(name.trim().to_owned(), after.take())
                .await?;
            after = page.items.last().map(|group| group.id);
            groups.extend(page.items);
            if !page.more || after.is_none() {
                break;
            }
        }
        exact("group", name, groups, |group| vec![group.name.clone()])
    }

    pub(super) async fn rule_called(&self, name: &str) -> Result<Rule, Error> {
        let rules = self
            .backend
            .rules_list(RuleFilter::All, String::new())
            .await?
            .rules;
        exact("rule", name, rules, |rule| vec![rule_label(rule)])
    }

    pub(super) async fn exit_called(&self, name: &str) -> Result<ExitNodeAdmin, Error> {
        let exits = self.backend.exit_node_admin().await?;
        exact("exit node", name, exits, |exit| vec![exit.name.clone()])
    }

    pub(super) async fn dns_list_called(&self, name: &str) -> Result<DnsList, Error> {
        let lists = self.backend.dns_lists().await?;
        exact("block list", name, lists, |list| {
            vec![list.spec.name.clone()]
        })
    }

    pub(super) async fn dns_rule_called(&self, name: &str) -> Result<DnsRule, Error> {
        let rules = self.backend.dns_rules().await?;
        exact("DNS rule", name, rules, |rule| vec![rule.form.name.clone()])
    }

    pub(super) async fn token_called(&self, name: &str) -> Result<Token, Error> {
        let tokens = self.backend.tokens().await?.tokens;
        exact("API token", name, tokens, |token| vec![token.name.clone()])
    }

    pub(super) async fn webhook_called(&self, name: &str) -> Result<Webhook, Error> {
        let webhooks = self.backend.webhooks().await?;
        exact("webhook", name, webhooks, |webhook| {
            vec![webhook.name.clone()]
        })
    }

    /// Whom or what a rule names: `everyone`, `own-devices`, `group:devs`,
    /// `person:Ana`, `device:nas` or `internet:exit-ba`.
    pub(super) async fn target(&self, text: &str, scope: PickScope) -> Result<Target, Error> {
        let (kind, name) = text.split_once(':').unwrap_or((text, ""));
        let search_kind = match kind {
            "everyone" | "own-devices" | "internet" => TargetKind::All,
            "group" => TargetKind::Groups,
            "person" => TargetKind::People,
            "device" => TargetKind::Devices,
            _ => {
                return Err(Error::InvalidArguments(format!(
                    "'{text}' is not everyone, own-devices, group:, person:, device: or internet:"
                )));
            }
        };
        let query = name.trim().to_owned();
        let found = self
            .backend
            .directory_search(query, search_kind, scope)
            .await?;
        let hits = match kind {
            "everyone" | "own-devices" => found.shortcuts,
            "internet" => found.exits,
            _ => found.hits,
        };
        let targets = hits.into_iter().map(|hit| hit.target);
        match kind {
            "everyone" => targets
                .into_iter()
                .find(|target| matches!(target, Target::Org { .. })),
            "own-devices" => targets
                .into_iter()
                .find(|target| matches!(target, Target::OwnDevices)),
            _ => {
                return exact(kind, name, targets, |target| match target {
                    Target::Group { name, .. }
                    | Target::User { name, .. }
                    | Target::Device { name, .. }
                    | Target::Internet { name, .. } => vec![name.clone()],
                    Target::Org { .. }
                    | Target::OwnDevices
                    | Target::Shared { .. }
                    | Target::Missing { .. } => Vec::new(),
                });
            }
        }
        .ok_or_else(|| Error::InvalidArguments(format!("'{text}' cannot be used here")))
    }

    pub(super) async fn selector(
        &self,
        any_of: &[String],
        except: &[String],
        scope: PickScope,
    ) -> Result<Selector, Error> {
        let mut selector = Selector::default();
        for text in any_of {
            selector.any_of.push(self.target(text, scope).await?);
        }
        for text in except {
            selector.except.push(self.target(text, scope).await?);
        }
        Ok(selector)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_matched_in_full_and_only_when_one_thing_has_it() {
        let find = |wanted: &str| {
            exact("device", wanted, ["nas", "nas-casa", "TV", "tv"], |name| {
                vec![(*name).to_owned()]
            })
        };
        assert_eq!(find(" NAS ").unwrap(), "nas");
        assert!(matches!(find("na"), Err(Error::NotFound(_))));
        assert!(matches!(find("tv"), Err(Error::InvalidArguments(_))));
    }
}
