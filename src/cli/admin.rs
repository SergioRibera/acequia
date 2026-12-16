//! `acequia admin …`: the coordinator's admin API through the service.
//!
//! Every command is one or a few [`AdminCall`]s relayed by the service
//! over the device's control session, so they act as the device's owner:
//! the service lets only administrators and the operator make them, and
//! the coordinator authorizes each by that person's roles. Devices, groups
//! and people are named by their name or their id.

use std::fmt::Write as _;

use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Change, ChangeRequestView, Effect, Explanation, Finding,
    PortRule, Preview, Problem, RequestBox, RequestStatus, RuleFilter, RuleKey, RuleSpec,
    RuleSummary, RuleView, SearchScope, Selector, Submitted, Target, Verdict,
};
use acequia_core::{
    ChangeRequestId, DeviceId, GroupId, PortRange, PostureCheck, Protocol, RuleId, UserId,
};
use acequia_ipc::{Client, ClientError, IpcError};
use clap::{Args, Subcommand, ValueEnum};

use super::CliError;

/// Admin commands.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Who this device's owner is, their roles and the policy version.
    Whoami,
    /// Access rules.
    Rules {
        /// Which rules.
        #[arg(long, value_enum, default_value_t = Filter::All)]
        filter: Filter,
        /// Only rules whose name contains this.
        #[arg(long, default_value = "")]
        query: String,
    },
    /// One rule.
    Rule {
        /// Rule id.
        id: RuleId,
    },
    /// What a change would do, without applying it.
    Preview {
        /// The change.
        #[command(subcommand)]
        change: ChangeCommand,
    },
    /// Applies a change, or sends it for approval when the acting role has
    /// more than one member.
    Submit {
        /// Why (shown to approvers and kept in the history).
        #[arg(long, default_value = "", global = true)]
        note: String,
        /// The change.
        #[command(subcommand)]
        change: ChangeCommand,
    },
    /// Change requests.
    Requests {
        /// Which requests.
        #[arg(long = "box", value_enum, default_value_t = Mailbox::ToApprove)]
        mailbox: Mailbox,
    },
    /// One change request with its impact now.
    Request {
        /// Request id.
        id: ChangeRequestId,
    },
    /// Approves and applies a request at the revision reviewed: refused
    /// when its author updated it since.
    Approve {
        /// Request id.
        id: ChangeRequestId,
        /// The revision reviewed (`admin request` shows it); default: the
        /// current one.
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Rejects a request at the revision reviewed, like `approve`.
    Reject {
        /// Request id.
        id: ChangeRequestId,
        /// Why (shown to the author).
        #[arg(long, default_value = "")]
        reason: String,
        /// The revision reviewed; default: the current one.
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Withdraws one's own pending request.
    Withdraw {
        /// Request id.
        id: ChangeRequestId,
    },
    /// Why one device may or may not reach another.
    Explain {
        /// Device opening the connection (name or id).
        from: String,
        /// Device it reaches (name or id).
        to: String,
        /// Only this port, as `tcp:22`, `udp:53` or `icmp`.
        #[arg(long)]
        port: Option<String>,
    },
    /// Who holds which role.
    Roles,
}

/// `--filter` of `admin rules`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Filter {
    /// Every rule.
    All,
    /// Block rules.
    Blocks,
    /// Rules naming something that no longer exists.
    Errors,
    /// Rules with a pending request.
    Pending,
}

/// `--box` of `admin requests`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Mailbox {
    /// Pending requests this person may approve.
    ToApprove,
    /// This person's own requests.
    Mine,
    /// Decided, withdrawn and expired requests.
    Closed,
}

/// A change to preview or submit.
#[derive(Debug, Subcommand)]
pub enum ChangeCommand {
    /// A new rule.
    Create(RuleArgs),
    /// Turns a rule on.
    Enable {
        /// Rule id.
        id: RuleId,
    },
    /// Turns a rule off.
    Disable {
        /// Rule id.
        id: RuleId,
    },
    /// Deletes a rule.
    Delete {
        /// Rule id.
        id: RuleId,
    },
}

/// A rule written on the command line.
#[derive(Debug, Args)]
pub struct RuleArgs {
    /// Rule name (unique, 1 to 80 characters).
    #[arg(long)]
    pub name: String,
    /// What it is for.
    #[arg(long, default_value = "")]
    pub description: String,
    /// Block instead of allow.
    #[arg(long)]
    pub block: bool,
    /// Who opens the connection: `org`, `group:<name|id>`,
    /// `user:<name|id>` or `device:<name|id>`; repeat for several.
    #[arg(long, required = true)]
    pub who: Vec<String>,
    /// Exceptions among `who`, same forms.
    #[arg(long)]
    pub except: Vec<String>,
    /// What they reach: the forms of `--who` plus `own-devices`; repeat
    /// for several.
    #[arg(long = "to", required = true)]
    pub reaches: Vec<String>,
    /// Ports, as `tcp:22`, `tcp:8000-8100`, `udp:53` or `icmp`; none
    /// means all traffic.
    #[arg(long = "port")]
    pub ports: Vec<String>,
    /// Posture the connecting device must meet: `os-current`,
    /// `disk-encrypted`, `screen-lock`, `firewall` or
    /// `client-version(1.2.0)`.
    #[arg(long = "requires")]
    pub requires: Vec<String>,
    /// Create it turned off.
    #[arg(long)]
    pub disabled: bool,
}

/// Talks to the coordinator through the service.
struct Admin<'a> {
    client: &'a Client,
}

impl Admin<'_> {
    fn call(&self, call: AdminCall) -> Result<AdminReply, CliError> {
        self.client.admin(call).map_err(refused)
    }

    /// `revision`, or the request's current revision when `None`.
    fn revision(&self, id: ChangeRequestId, revision: Option<u64>) -> Result<u64, CliError> {
        if let Some(revision) = revision {
            return Ok(revision);
        }
        match self.call(AdminCall::Request { id })? {
            AdminReply::Request(detail) => Ok(detail.request.revision),
            _ => Err(CliError::UnexpectedReply),
        }
    }

    /// A decision on request `id` at `revision`: a refusal naming another
    /// revision means its author updated it since.
    fn decide(
        &self,
        call: AdminCall,
        id: ChangeRequestId,
        revision: u64,
    ) -> Result<AdminReply, CliError> {
        self.client.admin(call).map_err(|error| match error {
            ClientError::Service(IpcError::Admin(AdminError::StaleBase { current })) => {
                CliError::Refused(format!(
                    "request {id} changed since revision {revision} (now {current}); \
                     review it again with `admin request {id}`"
                ))
            }
            other => refused(other),
        })
    }

    fn version(&self) -> Result<u64, CliError> {
        match self.call(AdminCall::WhoAmI)? {
            AdminReply::WhoAmI(me) => Ok(me.policy_version),
            _ => Err(CliError::UnexpectedReply),
        }
    }

    /// The target `text` names: `org`, `own-devices` or `<kind>:<name|id>`.
    fn target(&self, text: &str, scope: SearchScope) -> Result<Target, CliError> {
        let bad = |reason: &str| CliError::Argument {
            what: "target",
            reason: format!("`{text}`: {reason}"),
        };
        match text {
            "org" => return self.org_target(),
            "own-devices" => return Ok(Target::OwnDevices),
            _ => {}
        }
        let (kind, name) = text
            .split_once(':')
            .ok_or_else(|| bad("expected org, own-devices or <group|user|device>:<name>"))?;
        match kind {
            "group" => name
                .parse::<GroupId>()
                .map(Target::Group)
                .or_else(|_| self.search(name, scope, |t| matches!(t, Target::Group(_)))),
            "user" => name
                .parse::<UserId>()
                .map(Target::User)
                .or_else(|_| self.search(name, scope, |t| matches!(t, Target::User(_)))),
            "device" => self.device(name).map(Target::Device),
            _ => Err(bad("unknown kind")),
        }
    }

    fn org_target(&self) -> Result<Target, CliError> {
        match self.call(AdminCall::WhoAmI)? {
            AdminReply::WhoAmI(me) => Ok(Target::Org(me.device.org())),
            _ => Err(CliError::UnexpectedReply),
        }
    }

    /// The one search hit of `kind` named exactly `name`.
    fn search(
        &self,
        name: &str,
        scope: SearchScope,
        kind: impl Fn(&Target) -> bool,
    ) -> Result<Target, CliError> {
        let AdminReply::Search { hits, .. } = self.call(AdminCall::Search {
            query: name.to_owned(),
            scope,
            limit: 20,
        })?
        else {
            return Err(CliError::UnexpectedReply);
        };
        hits.into_iter()
            .find(|hit| kind(&hit.target) && hit.name.eq_ignore_ascii_case(name))
            .map(|hit| hit.target)
            .ok_or_else(|| CliError::Argument {
                what: "target",
                reason: format!("nothing named `{name}`"),
            })
    }

    /// The live device named `name`, or with that id.
    fn device(&self, name: &str) -> Result<DeviceId, CliError> {
        if let Ok(id) = name.parse::<DeviceId>() {
            return Ok(id);
        }
        let AdminReply::Devices(devices) = self.call(AdminCall::Devices {
            query: name.to_owned(),
            cursor: None,
        })?
        else {
            return Err(CliError::UnexpectedReply);
        };
        devices
            .into_iter()
            .find(|device| device.revoked_at.is_none() && device.name.as_str() == name)
            .map(|device| device.id)
            .ok_or_else(|| CliError::Argument {
                what: "device",
                reason: format!("no device named `{name}`"),
            })
    }

    fn change(&self, command: ChangeCommand) -> Result<Change, CliError> {
        Ok(match command {
            ChangeCommand::Create(args) => Change::RuleCreate(self.rule(args)?),
            ChangeCommand::Enable { id } => Change::RuleEnable { id, enabled: true },
            ChangeCommand::Disable { id } => Change::RuleEnable { id, enabled: false },
            ChangeCommand::Delete { id } => Change::RuleDelete { id },
        })
    }

    fn rule(&self, args: RuleArgs) -> Result<RuleSpec, CliError> {
        let targets = |texts: &[String], scope| {
            texts
                .iter()
                .map(|text| self.target(text, scope))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(RuleSpec {
            name: args.name,
            description: args.description,
            effect: if args.block {
                Effect::Block
            } else {
                Effect::Allow
            },
            enabled: !args.disabled,
            who: Selector {
                any_of: targets(&args.who, SearchScope::Who)?,
                except: targets(&args.except, SearchScope::Who)?,
            },
            reaches: Selector {
                any_of: targets(&args.reaches, SearchScope::Reaches)?,
                except: Vec::new(),
            },
            ports: args
                .ports
                .iter()
                .map(|text| port_rule(text))
                .collect::<Result<_, _>>()?,
            schedule: None,
            requires: args
                .requires
                .iter()
                .map(|text| {
                    text.parse::<PostureCheck>()
                        .map_err(|error| CliError::Argument {
                            what: "requirement",
                            reason: error.to_string(),
                        })
                })
                .collect::<Result<_, _>>()?,
        })
    }
}

/// Words a refusal for the terminal: validation problems one per line.
fn refused(error: ClientError) -> CliError {
    match error {
        ClientError::Service(IpcError::Admin(AdminError::Invalid(problems))) => {
            CliError::Refused(problems_text(&problems))
        }
        ClientError::Service(IpcError::Admin(error)) => CliError::Refused(error.to_string()),
        other => CliError::Client(other),
    }
}

fn problems_text(problems: &[Problem]) -> String {
    let mut text = String::from("the change is not valid");
    for problem in problems {
        let _ = write!(text, "\n  {:?}: {}", problem.field, problem.message);
    }
    text
}

/// `tcp:22`, `tcp:8000-8100`, `udp:53`, `icmp`.
fn port_rule(text: &str) -> Result<PortRule, CliError> {
    let bad = |reason: &str| CliError::Argument {
        what: "port",
        reason: format!("`{text}`: {reason}"),
    };
    if text == "icmp" {
        return Ok(PortRule::Icmp);
    }
    let (protocol, ports) = text
        .split_once(':')
        .ok_or_else(|| bad("expected tcp:<ports>, udp:<ports> or icmp"))?;
    let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
    let parse = |port: &str| {
        port.trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(|| bad("ports go from 1 to 65535"))
    };
    let range = PortRange::try_from((parse(first)?, parse(last)?))
        .map_err(|_| bad("a range goes from low to high"))?;
    match protocol {
        "tcp" => Ok(PortRule::Tcp(range)),
        "udp" => Ok(PortRule::Udp(range)),
        _ => Err(bad("unknown protocol")),
    }
}

/// `--port` of `admin explain`.
fn explain_port(text: &str) -> Result<(Protocol, u16), CliError> {
    match port_rule(text)? {
        PortRule::Icmp => Ok((Protocol::Icmp, 0)),
        PortRule::Tcp(range) => Ok((Protocol::Tcp, <(u16, u16)>::from(range).0)),
        PortRule::Udp(range) => Ok((Protocol::Udp, <(u16, u16)>::from(range).0)),
    }
}

/// Runs an admin command and returns what to print.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per command, each a call and its output"
)]
pub(crate) fn run(client: &Client, command: AdminCommand) -> Result<String, CliError> {
    let admin = Admin { client };
    match command {
        AdminCommand::Whoami => match admin.call(AdminCall::WhoAmI)? {
            AdminReply::WhoAmI(me) => {
                let roles: Vec<&str> = me.roles.iter().map(|role| role.as_str()).collect();
                Ok(format!(
                    "user:     {} ({})\nroles:    {}\ndevice:   {}\npolicy:   v{}\n",
                    me.name,
                    me.user,
                    if roles.is_empty() {
                        "member".to_owned()
                    } else {
                        roles.join(", ")
                    },
                    me.device,
                    me.policy_version
                ))
            }
            _ => Err(CliError::UnexpectedReply),
        },
        AdminCommand::Rules { filter, query } => {
            let filter = match filter {
                Filter::All => RuleFilter::All,
                Filter::Blocks => RuleFilter::Blocks,
                Filter::Errors => RuleFilter::Errors,
                Filter::Pending => RuleFilter::Pending,
            };
            let mut text = String::new();
            let mut cursor = 0;
            loop {
                let AdminReply::Rules { rules, version } = admin.call(AdminCall::Rules {
                    filter,
                    query: query.clone(),
                    cursor,
                })?
                else {
                    return Err(CliError::UnexpectedReply);
                };
                if cursor == 0 {
                    let _ = writeln!(text, "policy v{version}");
                }
                for rule in &rules {
                    text.push_str(&rule_line(rule));
                }
                if rules.len() < acequia_core::control::admin::PAGE_MAX {
                    return Ok(text);
                }
                cursor += u32::try_from(rules.len()).unwrap_or(u32::MAX);
            }
        }
        AdminCommand::Rule { id } => match admin.call(AdminCall::Rule { id })? {
            AdminReply::Rule(rule) => Ok(rule_detail(&rule)),
            _ => Err(CliError::UnexpectedReply),
        },
        AdminCommand::Preview { change } => {
            let change = admin.change(change)?;
            let base_version = admin.version()?;
            match admin.call(AdminCall::Preview {
                change,
                base_version,
            })? {
                AdminReply::Preview(preview) => Ok(preview_text(&preview)),
                _ => Err(CliError::UnexpectedReply),
            }
        }
        AdminCommand::Submit { note, change } => {
            let change = admin.change(change)?;
            let base_version = admin.version()?;
            match admin.call(AdminCall::Submit {
                change,
                base_version,
                note,
            })? {
                AdminReply::Submitted(Submitted::Applied { version }) => {
                    Ok(format!("applied as v{version}\n"))
                }
                AdminReply::Submitted(Submitted::Requested {
                    id,
                    pending_conflict,
                }) => {
                    let mut text = format!("sent for approval as request {id}\n");
                    if let Some(other) = pending_conflict {
                        let _ = writeln!(text, "note: request {other} also changes this rule");
                    }
                    Ok(text)
                }
                _ => Err(CliError::UnexpectedReply),
            }
        }
        AdminCommand::Requests { mailbox } => {
            let mailbox = match mailbox {
                Mailbox::ToApprove => RequestBox::ToApprove,
                Mailbox::Mine => RequestBox::Mine,
                Mailbox::Closed => RequestBox::Closed,
            };
            match admin.call(AdminCall::Requests { mailbox })? {
                AdminReply::Requests(requests) if requests.is_empty() => {
                    Ok("no requests\n".to_owned())
                }
                AdminReply::Requests(requests) => {
                    Ok(requests.iter().map(request_line).collect::<String>())
                }
                _ => Err(CliError::UnexpectedReply),
            }
        }
        AdminCommand::Request { id } => match admin.call(AdminCall::Request { id })? {
            AdminReply::Request(detail) => {
                let mut text = request_line(&detail.request);
                if !detail.request.note.is_empty() {
                    let _ = writeln!(text, "  note: {}", detail.request.note);
                }
                let _ = writeln!(text, "  revision: {}", detail.request.revision);
                let _ = writeln!(text, "  rebase: {:?}", detail.rebase);
                if let Some(impact) = &detail.impact_now {
                    let _ = writeln!(
                        text,
                        "  impact now: {} devices gain, {} lose",
                        impact.gain_devices, impact.lose_devices
                    );
                }
                Ok(text)
            }
            _ => Err(CliError::UnexpectedReply),
        },
        AdminCommand::Approve { id, revision } => {
            let revision = admin.revision(id, revision)?;
            match admin.decide(AdminCall::ApproveRevision { id, revision }, id, revision)? {
                AdminReply::Approved { version } => Ok(format!("applied as v{version}\n")),
                _ => Err(CliError::UnexpectedReply),
            }
        }
        AdminCommand::Reject {
            id,
            reason,
            revision,
        } => {
            let revision = admin.revision(id, revision)?;
            expect_done(&admin.decide(
                AdminCall::RejectRevision {
                    id,
                    reason,
                    revision,
                },
                id,
                revision,
            )?)?;
            Ok(format!("request {id} rejected\n"))
        }
        AdminCommand::Withdraw { id } => {
            expect_done(&admin.call(AdminCall::Withdraw { id })?)?;
            Ok(format!("request {id} withdrawn\n"))
        }
        AdminCommand::Explain { from, to, port } => {
            let port = port.as_deref().map(explain_port).transpose()?;
            let from = admin.device(&from)?;
            let to = admin.device(&to)?;
            match admin.call(AdminCall::Explain {
                from,
                to,
                port,
                at: None,
            })? {
                AdminReply::Explanation(explanation) => Ok(explanation_text(&explanation)),
                _ => Err(CliError::UnexpectedReply),
            }
        }
        AdminCommand::Roles => match admin.call(AdminCall::Roles)? {
            AdminReply::Roles(members) => {
                let mut text = String::new();
                for member in &members {
                    let _ = writeln!(text, "{:<14} {}", member.role.as_str(), member.user);
                }
                Ok(text)
            }
            _ => Err(CliError::UnexpectedReply),
        },
    }
}

const fn expect_done(reply: &AdminReply) -> Result<(), CliError> {
    match reply {
        AdminReply::Done => Ok(()),
        _ => Err(CliError::UnexpectedReply),
    }
}

fn rule_line(rule: &RuleSummary) -> String {
    let (id, name, kind, enabled) = match &rule.rule {
        RuleView::Visual { id, rule } => (Some(*id), rule.name.as_str(), "visual", rule.enabled),
        RuleView::Advanced {
            id, name, enabled, ..
        } => (*id, name.as_deref().unwrap_or("-"), "advanced", *enabled),
    };
    format!(
        "{} {name:<24} {kind:<8} {:<3} {}{}\n",
        id.map_or_else(|| "-".to_owned(), |id| id.to_string()),
        if enabled { "on" } else { "off" },
        rule.sentence,
        if rule.pending.is_some() {
            " (pending request)"
        } else {
            ""
        }
    )
}

fn rule_detail(rule: &RuleSummary) -> String {
    let mut text = rule_line(rule);
    let _ = writeln!(
        text,
        "  who: {} devices, reaches: {} devices, compliant: {}",
        rule.who_devices, rule.reaches_devices, rule.compliant
    );
    if let Some(version) = rule.version {
        let _ = writeln!(text, "  last changed in v{version}");
    }
    if rule.broken {
        text.push_str("  names something that no longer exists\n");
    }
    if let RuleView::Advanced { source, .. } = &rule.rule {
        let _ = writeln!(text, "{source}");
    }
    text
}

fn preview_text(preview: &Preview) -> String {
    let impact = &preview.impact;
    let mut text = format!("{}\n", preview.summary);
    let _ = writeln!(
        text,
        "  {} devices gain access, {} lose it ({} connected now), {} nodes updated",
        impact.gain_devices, impact.lose_devices, impact.connected_losing, impact.updated_nodes
    );
    for warning in &impact.warnings {
        let _ = writeln!(text, "  warning: {warning:?}");
    }
    if preview.needs_approval {
        text.push_str("  needs approval by another member of the role\n");
    }
    if let Some(other) = preview.pending_conflict {
        let _ = writeln!(text, "  request {other} also changes this rule");
    }
    text
}

fn request_line(request: &ChangeRequestView) -> String {
    let status = match request.status {
        RequestStatus::Pending => "pending",
        RequestStatus::Approved => "approved",
        RequestStatus::Rejected => "rejected",
        RequestStatus::Withdrawn => "withdrawn",
        RequestStatus::Expired => "expired",
        RequestStatus::Stale => "stale",
    };
    format!(
        "{} {status:<9} by {} ({}): {}\n",
        request.id,
        request.author,
        request.role.as_str(),
        request.summary
    )
}

fn explanation_text(explanation: &Explanation) -> String {
    let verdict = match explanation.verdict {
        Verdict::Allowed => "allowed",
        Verdict::BlockedByRule => "blocked by a rule",
        Verdict::NoRule => "no rule allows it",
        Verdict::NotNow => "not now (schedule or posture)",
    };
    let mut text = format!("{verdict}\n");
    let findings = [
        ("deciding", &explanation.deciding),
        ("overridden", &explanation.overridden),
        ("unmet", &explanation.unmet),
        ("other ports", &explanation.other_ports),
    ];
    for (label, list) in findings {
        for finding in list {
            let _ = writeln!(text, "  {label}: {}", finding_name(finding));
        }
    }
    text
}

fn finding_name(finding: &Finding) -> String {
    let key = match &finding.rule {
        RuleKey::Rule(id) => id.to_string(),
        RuleKey::Policy(id) => id.clone(),
    };
    match &finding.name {
        Some(name) => format!("{name} ({key})"),
        None => key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_parse_like_the_editor_field() {
        assert_eq!(
            port_rule("tcp:22").unwrap(),
            PortRule::Tcp(PortRange::single(22))
        );
        assert_eq!(
            port_rule("udp:8000-8100").unwrap(),
            PortRule::Udp(PortRange::try_from((8000, 8100)).unwrap())
        );
        assert_eq!(port_rule("icmp").unwrap(), PortRule::Icmp);
        for bad in ["tcp:0", "tcp:70000", "tcp:9-1", "sctp:1", "22"] {
            assert!(port_rule(bad).is_err(), "{bad}");
        }
        assert_eq!(explain_port("tcp:443").unwrap(), (Protocol::Tcp, 443));
    }

    #[test]
    fn validation_problems_are_listed() {
        let text = problems_text(&[Problem {
            field: acequia_core::control::admin::Field::Name,
            message: "the name is empty".to_owned(),
        }]);
        assert!(text.contains("Name: the name is empty"), "{text}");
    }
}
