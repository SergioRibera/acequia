//! Conditions the compiler evaluates itself instead of asking Cedar: the
//! exact clauses the rule editor emits.
//!
//! - `unless { principal in E1 || principal in E2 }`: exceptions, a
//!   membership test on the principal against the index.
//! - `when { principal has owner && resource has owner && resource.owner ==
//!   principal.owner }`: "own devices", a relation between the two devices
//!   read from the owners in the index.
//!
//! Anything else (other clauses, these written differently, more clauses)
//! goes to Cedar. Recognition works on Cedar's JSON form of the policy, so
//! spacing and comments in the text do not matter.

use std::str::FromStr as _;
use std::sync::LazyLock;

use cedar_policy::{EntityId, EntityTypeName, EntityUid};
use serde_json::Value;

/// The emitted "own devices" condition, in Cedar's JSON form.
static OWN_DEVICES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(
        r#"{"&&":{"left":{"&&":{"left":{"has":{"left":{"Var":"principal"},"attr":"owner"}},
            "right":{"has":{"left":{"Var":"resource"},"attr":"owner"}}}},
            "right":{"==":{"left":{".":{"left":{"Var":"resource"},"attr":"owner"}},
            "right":{".":{"left":{"Var":"principal"},"attr":"owner"}}}}}}"#,
    )
    .expect("invariant: the own-devices pattern is valid JSON")
});

/// How a policy's `when` / `unless` clauses are evaluated.
#[derive(Debug, Default)]
pub(crate) struct Form {
    /// Cedar must evaluate the clauses: they are not (only) the native ones.
    pub(crate) conditional: bool,
    /// Native exceptions: the principal must be in none of these.
    pub(crate) exceptions: Vec<EntityUid>,
    /// Native "own devices": both devices have the same owner.
    pub(crate) same_owner: bool,
    /// A Cedar-evaluated clause reads the `owner` attribute, so its answer
    /// may depend on the devices' owners, not only on their memberships.
    pub(crate) reads_owner: bool,
}

impl Form {
    pub(crate) fn of(policy: &cedar_policy::Policy) -> Self {
        let json = match policy.to_json() {
            Ok(json) => json,
            // Without its JSON form the policy is left entirely to Cedar.
            Err(error) => {
                tracing::warn!(policy = %policy.id(), %error, "cannot read the policy's JSON form");
                return Self {
                    conditional: policy.has_non_scope_constraint(),
                    reads_owner: policy.has_non_scope_constraint(),
                    ..Self::default()
                };
            }
        };
        let conditions = json
            .get("conditions")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut form = Self::default();
        let mut exceptions = None;
        for condition in conditions {
            let body = condition.get("body");
            match (condition.get("kind").and_then(Value::as_str), body) {
                (Some("when"), Some(body)) if !form.same_owner && *body == *OWN_DEVICES => {
                    form.same_owner = true;
                }
                (Some("unless"), Some(body)) if exceptions.is_none() => {
                    let mut uids = Vec::new();
                    if principal_in_any(body, &mut uids) {
                        exceptions = Some(uids);
                    } else {
                        form.conditional = true;
                    }
                }
                _ => form.conditional = true,
            }
        }
        if form.conditional {
            // Cedar evaluates every clause, including recognised ones.
            form.same_owner = false;
            form.reads_owner = conditions
                .iter()
                .any(|condition| condition.to_string().contains(r#""attr":"owner""#));
        } else {
            form.exceptions = exceptions.unwrap_or_default();
        }
        form
    }
}

/// Whether `body` is `principal in E1 || principal in E2 || ...` over
/// entity literals; collects the literals into `uids` in order.
fn principal_in_any(body: &Value, uids: &mut Vec<EntityUid>) -> bool {
    if let Some(or) = body.get("||") {
        return match (or.get("left"), or.get("right")) {
            (Some(left), Some(right)) => {
                principal_in_any(left, uids) && principal_in_any(right, uids)
            }
            _ => false,
        };
    }
    let Some(test) = body.get("in") else {
        return false;
    };
    let is_principal = test
        .get("left")
        .and_then(|left| left.get("Var"))
        .and_then(Value::as_str)
        == Some("principal");
    let entity = test
        .get("right")
        .and_then(|right| right.get("Value"))
        .and_then(|value| value.get("__entity"));
    let Some(uid) = entity.and_then(entity_uid) else {
        return false;
    };
    if is_principal {
        uids.push(uid);
    }
    is_principal
}

fn entity_uid(entity: &Value) -> Option<EntityUid> {
    let kind = entity.get("type").and_then(Value::as_str)?;
    let id = entity.get("id").and_then(Value::as_str)?;
    let kind = EntityTypeName::from_str(kind).ok()?;
    Some(EntityUid::from_type_name_and_id(kind, EntityId::new(id)))
}

#[cfg(test)]
mod tests {
    use cedar_policy::PolicySet;

    use super::*;

    fn form(src: &str) -> Form {
        let set = PolicySet::from_str(src).unwrap();
        Form::of(set.policies().next().unwrap())
    }

    #[test]
    fn emitted_clauses_are_native() {
        let plain = form("permit (principal, action, resource);");
        assert!(!plain.conditional && !plain.same_owner && plain.exceptions.is_empty());

        let own = form(
            "permit (principal, action, resource) \
             when { principal has owner && resource has owner && resource.owner == principal.owner } \
             unless { principal in Acequia::Group::\"a\" || principal in Acequia::Device::\"b\" \
             || principal in Acequia::User::\"c\" };",
        );
        assert!(!own.conditional && own.same_owner);
        let ids: Vec<String> = own
            .exceptions
            .iter()
            .map(|uid| uid.id().unescaped().to_owned())
            .collect();
        assert_eq!(ids, ["a", "b", "c"]);
    }

    #[test]
    fn other_clauses_go_to_cedar() {
        for src in [
            "permit (principal, action, resource) when { principal in Acequia::Group::\"a\" };",
            "permit (principal, action, resource) unless { resource in Acequia::Group::\"a\" };",
            "permit (principal, action, resource) unless { principal in Acequia::Group::\"a\" \
             && principal in Acequia::Group::\"b\" };",
            "permit (principal, action, resource) \
             when { principal has owner && resource has owner && principal.owner == resource.owner };",
            "permit (principal, action, resource) \
             when { principal has owner && resource has owner && resource.owner == principal.owner } \
             when { principal in Acequia::Group::\"a\" };",
        ] {
            let form = form(src);
            assert!(form.conditional, "{src}");
            assert!(!form.same_owner && form.exceptions.is_empty(), "{src}");
        }
        assert!(form(
            "permit (principal, action, resource) \
             when { principal has owner && resource has owner && principal.owner == resource.owner };"
        )
        .reads_owner);
        assert!(
            !form("permit (principal, action, resource) when { principal in Acequia::Group::\"owner\" };")
                .reads_owner
        );
    }
}
