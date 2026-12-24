//! The organization's directory.

use std::collections::BTreeMap;

use acequia_core::control::admin::{PortRule, WithoutProvider};
use acequia_core::control::analytics::{DnsLevel, TrafficLevel};
use acequia_core::{GroupId, PortRange};
use acequia_policy::Policy;
use acequia_policy::rules::{RuleEntry, RuleSet};
use serde::Serialize;

use super::{
    DIRECTORY_FORMAT, DeviceEntry, EXPORT_VERSION, InviteEntry, Person, ProvisionedGroup,
    ProvisionedPerson, TokenEntry, WebhookEntry, direction, id, ids, list_format, time,
};
use crate::analytics::query::hex;
use crate::api::dns::DnsRuleBody;
use crate::error::Error;
use crate::model::{Clock, Timestamp};
use crate::service::Coordinator;
use crate::service::admin::Names;
use crate::store::{AnalyticsSettingsRow, Tx};

/// People, groups, devices, rules and settings of the organization, read in
/// one snapshot.
#[derive(Debug, Serialize)]
pub struct DirectoryExport {
    format: &'static str,
    version: u32,
    exported_at: String,
    organization: Organization,
    people: Vec<Person>,
    groups: Vec<Group>,
    devices: Vec<DeviceEntry>,
    invites: Vec<InviteEntry>,
    policy: Option<PolicyEntry>,
    dns: Dns,
    shares: Vec<Share>,
    tokens: Vec<TokenEntry>,
    webhooks: Vec<WebhookEntry>,
    /// People and groups of the identity provider.
    provisioned_people: Vec<ProvisionedPerson>,
    provisioned_groups: Vec<ProvisionedGroup>,
    settings: Settings,
}

#[derive(Debug, Serialize)]
struct Organization {
    id: String,
    domain: String,
    public_key: String,
    created_at: String,
}

#[derive(Debug, Serialize)]
struct Group {
    id: String,
    name: String,
    parents: Vec<String>,
    created_at: String,
}

/// The policy in force. Its text is the whole of it; `rules` is the same,
/// split and put in words.
#[derive(Debug, Serialize)]
struct PolicyEntry {
    version: u64,
    created_at: String,
    cedar: String,
    rules: Vec<Rule>,
}

#[derive(Debug, Serialize)]
struct Rule {
    id: Option<String>,
    name: Option<String>,
    description: Option<String>,
    enabled: bool,
    /// `null` for hand-written Cedar.
    sentence: Option<String>,
}

#[derive(Debug, Serialize)]
struct Dns {
    profiles: Vec<Profile>,
    /// What each group's own rules say, as the commands about groups edit
    /// it.
    groups: Vec<GroupDns>,
    lists: Vec<DnsList>,
    rules: Vec<DnsRule>,
}

#[derive(Debug, Serialize)]
struct DnsList {
    id: String,
    name: String,
    reason: String,
    /// `null` for an imported file.
    url: Option<String>,
    format: &'static str,
}

#[derive(Debug, Serialize)]
struct DnsRule {
    id: String,
    expired: bool,
    #[serde(flatten)]
    rule: DnsRuleBody,
}

#[derive(Debug, Serialize)]
struct Profile {
    id: String,
    name: String,
    builtin: bool,
    block_doh: bool,
    lists: Vec<List>,
}

#[derive(Debug, Serialize)]
struct List {
    url: String,
    format: &'static str,
}

#[derive(Debug, Default, Serialize)]
struct GroupDns {
    group: String,
    profile: Option<String>,
    blocklists: Vec<List>,
    allowed_domains: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Share {
    id: String,
    direction: &'static str,
    group: String,
    partner: String,
    partner_domain: String,
    ports: Vec<String>,
    enabled: bool,
    created_at: String,
}

#[derive(Debug, Serialize)]
struct Settings {
    posture_stale_secs: i64,
    request_expiry_secs: i64,
    people_admins_create_tokens: bool,
    connection_lock: Lock,
    reauthentication: Reauthentication,
    /// `null` while the organization never set them: nothing is collected.
    analytics: Option<Analytics>,
}

#[derive(Debug, Serialize)]
struct Lock {
    enabled: bool,
    exempt_roles: Vec<&'static str>,
    exempt_users: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Reauthentication {
    period_days: u16,
    warning_days: u16,
    without_provider: &'static str,
    exempt_groups: Vec<String>,
    exempt_devices: Vec<String>,
}

#[derive(Debug, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "what each domain collects, as owners set it"
)]
struct Analytics {
    dns: &'static str,
    traffic: &'static str,
    connectivity: bool,
    policy: bool,
    exit: bool,
    inventory: bool,
    per_device: bool,
    retention_days: u16,
    minimum_people: u8,
    purpose: String,
}

impl From<AnalyticsSettingsRow> for Analytics {
    fn from(row: AnalyticsSettingsRow) -> Self {
        Self {
            dns: match row.spec.dns {
                DnsLevel::Off => "off",
                DnsLevel::Counts => "counts",
                DnsLevel::CountsAndDomains => "counts_and_domains",
            },
            traffic: match row.domains.traffic {
                TrafficLevel::Off => "off",
                TrafficLevel::Counts => "counts",
                TrafficLevel::CountsAndGroupPairs => "counts_and_group_pairs",
            },
            connectivity: row.domains.connectivity,
            policy: row.domains.policy,
            exit: row.more.exit,
            inventory: row.more.inventory,
            per_device: row.spec.per_device,
            retention_days: row.spec.retention_days,
            minimum_people: row.spec.k,
            purpose: row.spec.purpose,
        }
    }
}

fn port(rule: PortRule) -> String {
    let ports = |range: PortRange| {
        let (first, last): (u16, u16) = range.into();
        if first == last {
            first.to_string()
        } else {
            format!("{first}-{last}")
        }
    };
    match rule {
        PortRule::Tcp(range) => format!("tcp {}", ports(range)),
        PortRule::Udp(range) => format!("udp {}", ports(range)),
        PortRule::Icmp => "icmp".to_owned(),
    }
}

impl<C: Clock> Coordinator<C> {
    /// The organization's directory, without secrets.
    ///
    /// # Errors
    ///
    /// [`Error::Store`]; [`Error::InvalidPolicy`] when the stored policy does not
    /// parse.
    pub async fn export_directory(&self) -> Result<DirectoryExport, Error> {
        let mut tx = self.store.read().await?;
        let export = self.directory(&mut tx, self.now()).await?;
        tx.commit().await?;
        Ok(export)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one entry per section of the document"
    )]
    async fn directory(&self, tx: &mut Tx, now: Timestamp) -> Result<DirectoryExport, Error> {
        let org = tx.org().await?.ok_or(Error::NotInitialized)?;
        let users = tx.users(self.org).await?;
        let groups = tx.groups(self.org).await?;
        let devices = tx.devices(self.org).await?;
        let mut held: BTreeMap<_, Vec<&'static str>> = BTreeMap::new();
        for (role, user, _) in tx.role_members(self.org).await? {
            held.entry(user).or_default().push(role.as_str());
        }
        let origins = tx.user_origins(self.org).await?;
        let invited = tx.invite_origins(self.org).await?;
        let exits = tx.exit_nodes(self.org).await?;

        let names = Names {
            users: users
                .iter()
                .map(|user| (user.id, user.name.to_string()))
                .collect(),
            groups: groups
                .iter()
                .map(|group| (group.id, group.name.to_string()))
                .collect(),
            devices: devices
                .iter()
                .map(|device| (device.id, device.name.to_string()))
                .collect(),
            domain: org.domain.to_string(),
        };
        let policy = tx
            .policy(self.org)
            .await?
            .map(|policy| {
                let rules = RuleSet::recognise(
                    &Policy::parse(&policy.source).map_err(Error::InvalidPolicy)?,
                    self.org,
                );
                Ok::<_, Error>(PolicyEntry {
                    version: policy.version,
                    created_at: time(policy.created_at),
                    rules: rules
                        .entries()
                        .iter()
                        .map(|entry| rule(entry, &names))
                        .collect(),
                    cedar: policy.source,
                })
            })
            .transpose()?;

        Ok(DirectoryExport {
            format: DIRECTORY_FORMAT,
            version: EXPORT_VERSION,
            exported_at: time(now),
            organization: Organization {
                id: org.id.to_string(),
                domain: org.domain.to_string(),
                public_key: hex(org.public_key.as_bytes()),
                created_at: time(org.created_at),
            },
            people: users
                .iter()
                .map(|user| {
                    Person::new(
                        user,
                        held.remove(&user.id).unwrap_or_default(),
                        origins.get(&user.id),
                    )
                })
                .collect(),
            devices: devices
                .iter()
                .map(|device| DeviceEntry::new(device, &exits))
                .collect(),
            groups: groups
                .iter()
                .map(|group| Group {
                    id: id(group.id),
                    name: group.name.to_string(),
                    parents: ids(group.parents.iter().copied()),
                    created_at: time(group.created_at),
                })
                .collect(),
            invites: tx
                .invites(self.org)
                .await?
                .iter()
                .map(|invite| InviteEntry::new(invite, invited.get(&invite.id)))
                .collect(),
            policy,
            dns: self.dns_entries(tx).await?,
            shares: tx
                .shares(self.org)
                .await?
                .into_iter()
                .map(|share| Share {
                    id: id(share.id),
                    direction: direction(share.direction),
                    group: share.group.to_string(),
                    partner: share.partner.to_string(),
                    partner_domain: share.partner_domain,
                    ports: share.ports.into_iter().map(port).collect(),
                    enabled: share.enabled,
                    created_at: time(share.created_at),
                })
                .collect(),
            tokens: tx
                .tokens(self.org)
                .await?
                .iter()
                .map(TokenEntry::new)
                .collect(),
            webhooks: tx
                .webhooks(self.org)
                .await?
                .iter()
                .map(WebhookEntry::new)
                .collect(),
            provisioned_people: tx
                .all_scim_users(self.org)
                .await?
                .into_iter()
                .map(ProvisionedPerson::from)
                .collect(),
            provisioned_groups: self
                .scim_groups_in(tx)
                .await?
                .into_iter()
                .map(ProvisionedGroup::from)
                .collect(),
            settings: self.settings_entry(tx).await?,
        })
    }

    async fn dns_entries(&self, tx: &mut Tx) -> Result<Dns, Error> {
        let profiles = tx
            .dns_profiles(self.org)
            .await?
            .into_iter()
            .map(|profile| Profile {
                id: id(profile.id),
                name: profile.name,
                builtin: profile.builtin,
                block_doh: profile.block_doh,
                lists: profile
                    .lists
                    .into_iter()
                    .map(|(url, format)| List {
                        url,
                        format: list_format(format),
                    })
                    .collect(),
            })
            .collect();
        let mut groups: BTreeMap<GroupId, GroupDns> = BTreeMap::new();
        for (group, profile) in tx.all_group_dns_profiles(self.org).await? {
            groups.entry(group).or_default().profile = Some(id(profile));
        }
        for list in tx.group_blocklists(self.org).await? {
            groups.entry(list.group).or_default().blocklists.push(List {
                url: list.url,
                format: list_format(list.format),
            });
        }
        for (group, domains) in tx.allowed_domains(self.org, None).await? {
            groups.entry(group).or_default().allowed_domains = domains.into_iter().collect();
        }
        let lists = tx
            .dns_lists(self.org)
            .await?
            .into_iter()
            .map(|list| DnsList {
                id: id(list.id),
                name: list.name,
                reason: list.reason,
                url: list.file_name.is_none().then_some(list.url),
                format: list_format(list.format),
            })
            .collect();
        let rules = tx
            .dns_rules(self.org)
            .await?
            .into_iter()
            .map(|row| DnsRule {
                id: id(row.id),
                expired: row.expired,
                rule: DnsRuleBody::of(row.rule, row.tell),
            })
            .collect();
        Ok(Dns {
            profiles,
            lists,
            rules,
            groups: groups
                .into_iter()
                .map(|(group, dns)| GroupDns {
                    group: id(group),
                    ..dns
                })
                .collect(),
        })
    }

    async fn settings_entry(&self, tx: &mut Tx) -> Result<Settings, Error> {
        let settings = tx.settings(self.org).await?;
        let reauthentication = tx.reauthentication(self.org).await?;
        Ok(Settings {
            posture_stale_secs: settings.posture_stale_secs,
            request_expiry_secs: settings.request_expiry_secs,
            people_admins_create_tokens: settings.people_admins_create_tokens,
            connection_lock: Lock {
                enabled: settings.lock.enabled,
                exempt_roles: settings
                    .lock
                    .exempt_roles
                    .iter()
                    .map(|role| role.as_str())
                    .collect(),
                exempt_users: ids(settings.lock.exempt_users),
            },
            reauthentication: Reauthentication {
                period_days: reauthentication.period_days,
                warning_days: reauthentication.warning_days,
                without_provider: match reauthentication.without_provider {
                    WithoutProvider::Exempt => "exempt",
                    WithoutProvider::AdminRenews => "admin_renews",
                },
                exempt_groups: ids(reauthentication.exempt_groups),
                exempt_devices: ids(reauthentication.exempt_devices),
            },
            analytics: tx.analytics_settings(self.org).await?.map(Analytics::from),
        })
    }
}

fn rule(entry: &RuleEntry, names: &Names) -> Rule {
    match entry {
        RuleEntry::Visual(rule) => Rule {
            id: Some(rule.id.to_string()),
            name: Some(rule.name.clone()),
            description: Some(rule.description.clone()),
            enabled: rule.enabled,
            sentence: Some(rule.sentence(|target| names.of(target))),
        },
        RuleEntry::Advanced(rule) => Rule {
            id: rule.id.map(|id| id.to_string()),
            name: rule.name.clone(),
            description: None,
            enabled: rule.enabled,
            sentence: None,
        },
    }
}
