//! What a change did, in the app's words. The coordinator writes an
//! English summary next to every version and request; the app tells the
//! same change from its typed form, with the names it knows.

use std::collections::HashMap;

use acequia_core::RuleId;
use acequia_core::control::admin::{self as core, Change, Member};

use super::state::Directory;

/// Names of rules by id, for changes that only carry the id.
pub(super) type RuleNames = HashMap<RuleId, String>;

/// The Spanish summary of `change`; `fallback` (the coordinator's) when
/// none fits.
pub(super) fn describe(
    change: Option<&Change>,
    dir: &Directory,
    rules: &RuleNames,
    fallback: &str,
) -> String {
    let rule_named = |id: &RuleId| {
        rules
            .get(id)
            .map_or_else(|| "una regla".to_owned(), |name| format!("la regla {name}"))
    };
    let Some(change) = change else {
        return fallback.to_owned();
    };
    match change {
        Change::RuleCreate(spec) => format!("Creó la regla {}.", spec.name),
        // The coordinator stores a creation as an update of the id drawn
        // at submission; only its own summary tells them apart.
        Change::RuleUpdate { rule, .. } if fallback.starts_with("Created ") => {
            format!("Creó la regla {}.", rule.name)
        }
        Change::RuleUpdate { rule, .. } => format!("Editó la regla {}.", rule.name),
        Change::RuleDelete { id } => format!("Borró {}.", rule_named(id)),
        Change::RuleEnable { id, enabled: true } => format!("Activó {}.", rule_named(id)),
        Change::RuleEnable { id, enabled: false } => format!("Desactivó {}.", rule_named(id)),
        Change::DnsProfileAssign { group, profile } => match profile {
            Some(_) => format!("Cambió el perfil DNS de {}.", dir.group_name(*group)),
            None => format!("Quitó el filtro DNS de {}.", dir.group_name(*group)),
        },
        Change::DnsAllowedDomains { group, domains } => format!(
            "Dejó {} permitidos en {}.",
            crate::ui::kit::count(
                u64::try_from(domains.len()).unwrap_or(u64::MAX),
                "dominio",
                "dominios"
            ),
            dir.group_name(*group)
        ),
        Change::ExitNodeApprove {
            device,
            approve: true,
        } => format!("Aprobó el exit node {}.", dir.device_name(*device)),
        Change::ExitNodeApprove {
            device,
            approve: false,
        } => format!("Rechazó el exit node {}.", dir.device_name(*device)),
        Change::ShareCreate(share) => format!(
            "Compartió {} con {}.",
            dir.group_name(share.group),
            share.partner_domain
        ),
        Change::ShareUpdate { share, .. } => {
            format!("Editó lo compartido con {}.", share.partner_domain)
        }
        Change::ShareEnable { enabled: true, .. } => "Activó un compartido.".to_owned(),
        Change::ShareEnable { enabled: false, .. } => "Pausó un compartido.".to_owned(),
        Change::ShareDelete { .. } => "Dejó de compartir un grupo.".to_owned(),
        Change::Restore { version } => format!("Volvió las reglas a v{version}."),
        Change::Undo { version } => format!("Deshizo v{version}."),
        Change::RoleSet { user, role, member } => {
            let role = super::admin::app_role(*role).label();
            let user = dir.user_name(*user);
            if *member {
                format!("Le dio a {user} el rol {role}.")
            } else {
                format!("Le quitó a {user} el rol {role}.")
            }
        }
        Change::Membership {
            group,
            member,
            join,
        } => {
            let who = match member {
                Member::User(user) => dir.user_name(*user),
                Member::Device(device) => dir.device_name(*device),
                Member::Group(nested) => format!("el grupo {}", dir.group_name(*nested)),
            };
            let group = dir.group_name(*group);
            if *join {
                format!("Sumó a {who} a {group}.")
            } else {
                format!("Sacó a {who} de {group}.")
            }
        }
        Change::TokenCreate(spec) => format!("Creó el token {}.", spec.name),
        Change::WebhookCreate(spec) => format!("Creó el webhook {}.", spec.name),
        Change::WebhookUpdate { changes, .. } => changes.name.as_ref().map_or_else(
            || "Editó un webhook.".to_owned(),
            |name| format!("Editó el webhook {name}."),
        ),
    }
}

/// The note of a version, unless it is the coordinator's own label for
/// changes made with its command line.
pub(super) fn note(note: &str) -> Option<String> {
    (!note.is_empty() && note != OPERATOR_NOTE).then(|| note.to_owned())
}

/// What the coordinator writes as the note of changes applied with its
/// command line.
const OPERATOR_NOTE: &str = "applied with the coordinator CLI";

/// Rule names of a rule list, by id.
pub(super) fn rule_names(rules: &[core::RuleSummary]) -> RuleNames {
    rules
        .iter()
        .filter_map(|summary| match &summary.rule {
            core::RuleView::Visual { id, rule } => Some((*id, rule.name.clone())),
            core::RuleView::Advanced { id, name, .. } => id.zip(name.clone()),
        })
        .collect()
}
