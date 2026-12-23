//! Operator commands of the administration layer: roles (and the first
//! owner), exit nodes, posture, access checks, history and settings. They
//! act as the server operator: changes apply directly as one policy
//! version, without approval (the operator holds the database already).

use acequia_coordinator::Coordinator;
use acequia_coordinator::model::SystemClock;
use acequia_core::Protocol;
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Change, ExitState, OrgSettings, Role, Verdict,
};
use clap::{Subcommand, ValueEnum};

use super::CliError;

type Admin = Coordinator<SystemClock>;

/// A role as typed on the command line.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum RoleArg {
    /// Propietario.
    Owner,
    /// Admin de red.
    NetworkAdmin,
    /// Admin de personas.
    PeopleAdmin,
    /// Auditor.
    Auditor,
}

impl From<RoleArg> for Role {
    fn from(role: RoleArg) -> Self {
        match role {
            RoleArg::Owner => Self::Owner,
            RoleArg::NetworkAdmin => Self::NetworkAdmin,
            RoleArg::PeopleAdmin => Self::PeopleAdmin,
            RoleArg::Auditor => Self::Auditor,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(super) enum RoleCommand {
    /// Who holds which role.
    List,
    /// Grant a role (the first owner of an organization is granted here).
    Add {
        /// User name or id.
        user: String,
        /// The role.
        role: RoleArg,
    },
    /// Take a role away (the last owner cannot be removed).
    Remove {
        /// User name or id.
        user: String,
        /// The role.
        role: RoleArg,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum ExitCommand {
    /// Advertised and approved exit nodes.
    List,
    /// Approve a device's exit-node advertisement.
    Approve {
        /// Device name or id.
        device: String,
    },
    /// Reject a device's exit-node advertisement.
    Reject {
        /// Device name or id.
        device: String,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum SettingsCommand {
    /// Show the organization settings.
    Show,
    /// Change them.
    Set {
        /// Hours after which a posture report counts as failing.
        #[arg(long)]
        posture_stale_hours: Option<u32>,
        /// Days after which a change request expires.
        #[arg(long)]
        request_expiry_days: Option<u32>,
        /// Whether people admins may create API tokens of their own role.
        #[arg(long)]
        people_admins_create_tokens: Option<bool>,
        /// Whether members may not turn their connection off ("Conexión
        /// bloqueada"): their devices refuse to disconnect to anyone but
        /// the machine's administrators.
        #[arg(long)]
        lock_connection: Option<bool>,
        /// A role whose holders the connection lock exempts (repeat it;
        /// replaces the list).
        #[arg(long = "lock-exempt-role", value_name = "ROLE")]
        lock_exempt_roles: Vec<RoleArg>,
        /// A person the connection lock exempts, by name or id (repeat it;
        /// replaces the list).
        #[arg(long = "lock-exempt-user", value_name = "USER")]
        lock_exempt_users: Vec<String>,
        /// Exempt nobody from the connection lock.
        #[arg(long, conflicts_with_all = ["lock_exempt_roles", "lock_exempt_users"])]
        clear_lock_exemptions: bool,
    },
}

/// A failed admin call, as the operator reads it.
fn admin(error: AdminError) -> CliError {
    CliError::Admin(error)
}

fn unexpected() -> CliError {
    CliError::Admin(AdminError::Internal)
}

impl RoleCommand {
    pub(super) async fn run(self, admin_: &Admin) -> Result<(), CliError> {
        let adding = matches!(self, Self::Add { .. });
        match self {
            Self::List => {
                let AdminReply::Roles(members) = admin_
                    .operator_view(AdminCall::Roles)
                    .await
                    .map_err(admin)?
                else {
                    return Err(unexpected());
                };
                let users = admin_.users().await?;
                for member in members {
                    let name = users
                        .iter()
                        .find(|user| user.id == member.user)
                        .map_or_else(|| member.user.to_string(), |user| user.name.to_string());
                    println!("{:<14} {name}", member.role.as_str());
                }
            }
            Self::Add { user, role } | Self::Remove { user, role } => {
                let member = adding;
                let user = admin_.user(&user).await?.id;
                let version = admin_
                    .apply_as_operator(Change::RoleSet {
                        user,
                        role: role.into(),
                        member,
                    })
                    .await
                    .map_err(admin)?;
                println!("saved as policy version {version}");
            }
        }
        Ok(())
    }
}

impl ExitCommand {
    pub(super) async fn run(self, admin_: &Admin) -> Result<(), CliError> {
        let approve = matches!(self, Self::Approve { .. });
        match self {
            Self::List => {
                let AdminReply::ExitNodes(nodes) = admin_
                    .operator_view(AdminCall::ExitNodes)
                    .await
                    .map_err(admin)?
                else {
                    return Err(unexpected());
                };
                for node in nodes {
                    let state = match node.state {
                        ExitState::Pending => "pending",
                        ExitState::Approved => "approved",
                        ExitState::Rejected => "rejected",
                    };
                    println!("{:<24} {:<10} {state}", node.name.as_str(), node.region);
                }
            }
            Self::Approve { device } | Self::Reject { device } => {
                let device = admin_.device(&device).await?.id;
                let version = admin_
                    .apply_as_operator(Change::ExitNodeApprove { device, approve })
                    .await
                    .map_err(admin)?;
                println!("saved as policy version {version}");
            }
        }
        Ok(())
    }
}

impl SettingsCommand {
    pub(super) async fn run(self, admin_: &Admin) -> Result<(), CliError> {
        let AdminReply::Settings(current) = admin_
            .operator_view(AdminCall::Settings)
            .await
            .map_err(admin)?
        else {
            return Err(unexpected());
        };
        let shown = match self {
            Self::Show => current,
            Self::Set {
                posture_stale_hours,
                request_expiry_days,
                people_admins_create_tokens,
                lock_connection,
                lock_exempt_roles,
                lock_exempt_users,
                clear_lock_exemptions,
            } => {
                let mut connection_lock = current.connection_lock.clone();
                if let Some(enabled) = lock_connection {
                    connection_lock.enabled = enabled;
                }
                if clear_lock_exemptions {
                    connection_lock.exempt_roles.clear();
                    connection_lock.exempt_users.clear();
                }
                if !lock_exempt_roles.is_empty() {
                    connection_lock.exempt_roles =
                        lock_exempt_roles.into_iter().map(Role::from).collect();
                }
                if !lock_exempt_users.is_empty() {
                    let mut users = Vec::with_capacity(lock_exempt_users.len());
                    for user in &lock_exempt_users {
                        users.push(admin_.user(user).await?.id);
                    }
                    connection_lock.exempt_users = users;
                }
                let settings = OrgSettings {
                    posture_stale_secs: posture_stale_hours
                        .map_or(current.posture_stale_secs, |hours| {
                            hours.saturating_mul(3_600)
                        }),
                    request_expiry_secs: request_expiry_days
                        .map_or(current.request_expiry_secs, |days| {
                            days.saturating_mul(86_400)
                        }),
                    people_admins_create_tokens: people_admins_create_tokens
                        .unwrap_or(current.people_admins_create_tokens),
                    connection_lock,
                };
                let AdminReply::Settings(saved) = admin_
                    .operator_view(AdminCall::SettingsSet { settings })
                    .await
                    .map_err(admin)?
                else {
                    return Err(unexpected());
                };
                saved
            }
        };
        println!(
            "posture reports stale after {} h",
            shown.posture_stale_secs / 3_600
        );
        println!(
            "change requests expire after {} days",
            shown.request_expiry_secs / 86_400
        );
        println!(
            "people admins create API tokens: {}",
            if shown.people_admins_create_tokens {
                "yes"
            } else {
                "no"
            }
        );
        let lock = &shown.connection_lock;
        if lock.enabled {
            let mut exempt: Vec<String> = lock
                .exempt_roles
                .iter()
                .map(|role| format!("role {}", role.as_str()))
                .collect();
            exempt.extend(lock.exempt_users.iter().map(|user| format!("user {user}")));
            if exempt.is_empty() {
                println!("connection locked: yes, nobody exempt");
            } else {
                println!("connection locked: yes, except {}", exempt.join(", "));
            }
        } else {
            println!("connection locked: no");
        }
        Ok(())
    }
}

/// Prints a device's posture.
pub(super) async fn posture(admin_: &Admin, device: &str) -> Result<(), CliError> {
    let device = admin_.device(device).await?.id;
    let AdminReply::Posture(view) = admin_
        .operator_view(AdminCall::Posture { device })
        .await
        .map_err(admin)?
    else {
        return Err(unexpected());
    };
    match view.age {
        None => println!("no report"),
        Some(age) => println!(
            "reported by the device {age} s ago{}",
            if view.stale {
                " (stale: fails every check)"
            } else {
                ""
            }
        ),
    }
    for value in &view.values {
        println!("  {value:?}");
    }
    let satisfied: Vec<String> = view.satisfied.iter().map(ToString::to_string).collect();
    println!("satisfies: {}", satisfied.join(", "));
    Ok(())
}

/// Prints why `from` may or may not reach `to` (now).
pub(super) async fn explain(
    admin_: &Admin,
    from: &str,
    to: &str,
    port: Option<&str>,
) -> Result<(), CliError> {
    let from = admin_.device(from).await?.id;
    let to = admin_.device(to).await?.id;
    let port = port
        .map(|text| {
            let (protocol, number) = text.split_once('/').ok_or(CliError::Missing("tcp/PORT"))?;
            let protocol = match protocol {
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                "icmp" => Protocol::Icmp,
                _ => return Err(CliError::Missing("tcp, udp or icmp")),
            };
            let number = number
                .parse()
                .map_err(|_| CliError::Missing("a port number"))?;
            Ok((protocol, number))
        })
        .transpose()?;
    let AdminReply::Explanation(explanation) = admin_
        .operator_view(AdminCall::Explain {
            from,
            to,
            port,
            at: None,
        })
        .await
        .map_err(admin)?
    else {
        return Err(unexpected());
    };
    let verdict = match explanation.verdict {
        Verdict::Allowed => "allowed",
        Verdict::BlockedByRule => "blocked by a rule",
        Verdict::NoRule => "no rule allows it",
        Verdict::NotNow => "not now (schedule or posture)",
    };
    println!("{verdict}");
    for finding in explanation
        .deciding
        .iter()
        .chain(&explanation.overridden)
        .chain(&explanation.unmet)
    {
        println!(
            "  {} {}",
            if finding.block { "block" } else { "allow" },
            finding.name.as_deref().unwrap_or("(hand-written)")
        );
    }
    Ok(())
}

/// Prints the latest admin actions that are not policy versions.
pub(super) async fn audit(admin_: &Admin) -> Result<(), CliError> {
    let users = admin_.users().await?;
    for (at, actor, action, subject) in admin_.audit_log(100).await? {
        let name = if actor == admin_.operator() {
            "(operator)".to_owned()
        } else {
            users
                .iter()
                .find(|user| user.id == actor)
                .map_or_else(|| actor.to_string(), |user| user.name.to_string())
        };
        println!("{at} {name:<20} {action:<18} {subject}");
    }
    Ok(())
}

/// Prints policy versions, newest first.
pub(super) async fn history(admin_: &Admin) -> Result<(), CliError> {
    let AdminReply::History(versions) = admin_
        .operator_view(AdminCall::History {
            before: None,
            rule: None,
            author: None,
        })
        .await
        .map_err(admin)?
    else {
        return Err(unexpected());
    };
    for version in versions {
        println!("v{:<6} {}", version.version, version.summary);
    }
    Ok(())
}
