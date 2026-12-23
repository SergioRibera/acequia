//! Users and groups as SCIM writes them, and the changes clients ask for.
//!
//! Attributes are matched without regard to case, those not kept here are
//! ignored, and booleans may be text, as Microsoft Entra ID sends them.

use std::collections::BTreeSet;

use acequia_core::LocalId;
use serde_json::{Map, Value, json};

use super::filter::{attribute, equality};
use super::members;
use crate::service::{ScimError, ScimGroup, ScimPerson, ScimUser};

pub(super) const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";

pub(super) fn user(user: &ScimUser, base: &str) -> Value {
    let ScimPerson {
        external_id,
        user_name,
        display_name,
        given_name,
        family_name,
        email,
        active,
    } = &user.person;
    let mut out = json!({
        "schemas": [USER_SCHEMA],
        "id": user.id.to_string(),
        "userName": user_name,
        "active": active,
        "meta": {
            "resourceType": "User",
            "created": user.created_at.to_string(),
            "lastModified": user.updated_at.to_string(),
            "location": format!("{base}/Users/{}", user.id),
        },
    });
    if let Some(external_id) = external_id {
        out["externalId"] = external_id.as_str().into();
    }
    if let Some(name) = display_name {
        out["displayName"] = name.as_str().into();
    }
    for (part, value) in [("givenName", given_name), ("familyName", family_name)] {
        if let Some(value) = value {
            out["name"][part] = value.as_str().into();
        }
    }
    if let Some(email) = email {
        out["emails"] = json!([{ "value": email, "type": "work", "primary": true }]);
    }
    out
}

pub(super) fn group(group: &ScimGroup, base: &str, with_members: bool) -> Value {
    let mut out = json!({
        "schemas": [GROUP_SCHEMA],
        "id": group.id.to_string(),
        "displayName": group.display_name,
        "meta": {
            "resourceType": "Group",
            "created": group.created_at.to_string(),
            "lastModified": group.updated_at.to_string(),
            "location": format!("{base}/Groups/{}", group.id),
        },
    });
    if let Some(external_id) = &group.external_id {
        out["externalId"] = external_id.as_str().into();
    }
    if with_members {
        out["members"] = group
            .members
            .iter()
            .map(|member| {
                json!({
                    "value": member.to_string(),
                    "type": "User",
                    "$ref": format!("{base}/Users/{member}"),
                })
            })
            .collect();
    }
    out
}

/// What a PATCH operation does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Op {
    Add,
    Replace,
    Remove,
}

/// Where a PATCH operation applies: `attribute`, `attribute.part`,
/// `attribute[part eq "value"]` or `attribute[part eq "value"].part`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Path {
    attribute: String,
    chosen: Option<(String, String)>,
    part: Option<String>,
}

impl Path {
    fn parse(text: &str) -> Result<Self, ScimError> {
        let invalid = || ScimError::InvalidPath(format!("`{text}` is not a supported path"));
        if let Some((name, rest)) = text.split_once('[') {
            // The value may hold a bracket; the last one closes it.
            let (condition, rest) = rest.rsplit_once(']').ok_or_else(invalid)?;
            return Ok(Self {
                attribute: attribute(name),
                chosen: Some(equality(condition).ok_or_else(invalid)?),
                part: match rest {
                    "" => None,
                    rest => Some(rest.strip_prefix('.').ok_or_else(invalid)?.to_lowercase()),
                },
            });
        }
        let name = attribute(text);
        // A schema's name has dots of its own (`2.0`).
        let split = if name.starts_with("urn:") {
            None
        } else {
            name.split_once('.')
        };
        Ok(match split {
            Some((attribute, part)) => Self {
                attribute: attribute.to_owned(),
                chosen: None,
                part: Some(part.to_owned()),
            },
            None => Self {
                attribute: name,
                chosen: None,
                part: None,
            },
        })
    }
}

/// Something PATCH and PUT change.
pub(super) trait Edit {
    /// Applies one operation; `value` is null when removing without one.
    fn apply(&mut self, op: Op, path: &Path, value: &Value) -> Result<(), ScimError>;

    /// Takes every attribute of `body`, as POST and PUT send them.
    fn replace(&mut self, body: &Value) -> Result<(), ScimError> {
        self.apply_all(Op::Replace, object(body)?)
    }

    /// Applies the operations of a PATCH in order.
    fn patch(&mut self, body: &Value) -> Result<(), ScimError> {
        let operations = member(object(body)?, "operations")
            .and_then(Value::as_array)
            .ok_or_else(|| ScimError::InvalidSyntax("a PATCH has `Operations`".to_owned()))?;
        for operation in operations {
            let operation = object(operation)?;
            let op = member(operation, "op").and_then(Value::as_str);
            let op = match op.map(str::to_lowercase).as_deref() {
                Some("add") => Op::Add,
                Some("replace") => Op::Replace,
                Some("remove") => Op::Remove,
                _ => {
                    return Err(ScimError::InvalidSyntax(
                        "`op` is add, replace or remove".to_owned(),
                    ));
                }
            };
            let value = member(operation, "value").unwrap_or(&Value::Null);
            match member(operation, "path").and_then(Value::as_str) {
                Some(path) => self.apply(op, &Path::parse(path)?, value)?,
                None if op == Op::Remove => {
                    return Err(ScimError::InvalidPath("`remove` needs a path".to_owned()));
                }
                None => self.apply_all(op, object(value)?)?,
            }
        }
        Ok(())
    }

    fn apply_all(&mut self, op: Op, attributes: &Map<String, Value>) -> Result<(), ScimError> {
        for (name, value) in attributes {
            // Attributes of an extension are none of those kept.
            if name.starts_with("urn:") && value.is_object() {
                continue;
            }
            self.apply(op, &Path::parse(name)?, value)?;
        }
        Ok(())
    }
}

fn object(value: &Value) -> Result<&Map<String, Value>, ScimError> {
    value
        .as_object()
        .ok_or_else(|| ScimError::InvalidSyntax("an object was expected".to_owned()))
}

/// The member of `object` called `name` (lower case), whatever its case.
fn member<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(key, _)| key.to_lowercase() == name)
        .map(|(_, value)| value)
}

/// Text; `None` when it is null or empty.
fn text(name: &str, value: &Value) -> Result<Option<String>, ScimError> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text.trim().to_owned()).filter(|text| !text.is_empty())),
        _ => Err(ScimError::InvalidValue(format!("{name} is text"))),
    }
}

fn required(name: &str, value: &Value) -> Result<String, ScimError> {
    text(name, value)?.ok_or_else(|| ScimError::InvalidValue(format!("{name} is required")))
}

fn boolean(name: &str, value: &Value) -> Result<bool, ScimError> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Some(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
    .ok_or_else(|| ScimError::InvalidValue(format!("{name} is true or false")))
}

/// Refuses another id than the resource's.
fn same_id(own: Option<LocalId>, value: &Value) -> Result<(), ScimError> {
    // A client's own idea of an id in a creation is ignored (RFC 7643, 3.1).
    let Some(own) = own else { return Ok(()) };
    if value.as_str() == Some(own.to_string().as_str()) {
        Ok(())
    } else {
        Err(ScimError::Mutability("id"))
    }
}

/// The address to keep of `emails`: the primary one, else the work one,
/// else the first.
fn chosen_email(value: &Value) -> Result<Option<String>, ScimError> {
    let list = match value {
        Value::Array(list) => list.as_slice(),
        Value::Null => return Ok(None),
        one => std::slice::from_ref(one),
    };
    let primary = |email: &&Value| boolean("primary", &email["primary"]).unwrap_or(false);
    let work = |email: &&Value| {
        email["type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("work"))
    };
    let chosen = list
        .iter()
        .find(primary)
        .or_else(|| list.iter().find(work))
        .or_else(|| list.first());
    match chosen {
        None => Ok(None),
        Some(email @ Value::String(_)) => text("emails", email),
        Some(email) => text("emails.value", &email["value"]),
    }
}

/// Changes to a person.
pub(super) struct PersonEdit<'a> {
    person: &'a mut ScimPerson,
    /// The person's id; `None` while creating them.
    id: Option<LocalId>,
}

impl<'a> PersonEdit<'a> {
    pub(super) const fn new(person: &'a mut ScimPerson, id: Option<LocalId>) -> Self {
        Self { person, id }
    }

    fn name(&mut self, part: &str, value: &Value) -> Result<(), ScimError> {
        match part {
            "givenname" => self.person.given_name = text("name.givenName", value)?,
            "familyname" => self.person.family_name = text("name.familyName", value)?,
            _ => {}
        }
        Ok(())
    }
}

impl Edit for PersonEdit<'_> {
    fn apply(&mut self, op: Op, path: &Path, value: &Value) -> Result<(), ScimError> {
        let value = if op == Op::Remove {
            &Value::Null
        } else {
            value
        };
        match (path.attribute.as_str(), path.part.as_deref()) {
            ("id", None) => same_id(self.id, value)?,
            ("username", None) => self.person.user_name = required("userName", value)?,
            ("externalid", None) => self.person.external_id = text("externalId", value)?,
            ("displayname", None) => self.person.display_name = text("displayName", value)?,
            // Removing it is no order to let in or keep out.
            ("active", None) => self.person.active = boolean("active", value)?,
            ("name", Some(part)) => self.name(part, value)?,
            ("name", None) if value.is_null() => {
                self.person.given_name = None;
                self.person.family_name = None;
            }
            ("name", None) => {
                for (part, value) in object(value)? {
                    self.name(&part.to_lowercase(), value)?;
                }
            }
            ("emails", part) => {
                let kept = path.chosen.as_ref().is_none_or(|(name, value)| {
                    (name == "type" && value.eq_ignore_ascii_case("work")) || name == "primary"
                });
                match part {
                    _ if !kept => {}
                    None => self.person.email = chosen_email(value)?,
                    Some("value") => self.person.email = text("emails.value", value)?,
                    Some(_) => {}
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A group while a change is applied to it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct GroupEdit {
    /// The group's id; `None` while creating it.
    pub(super) id: Option<LocalId>,
    pub(super) external_id: Option<String>,
    pub(super) display_name: String,
    pub(super) members: BTreeSet<LocalId>,
}

impl Edit for GroupEdit {
    fn apply(&mut self, op: Op, path: &Path, value: &Value) -> Result<(), ScimError> {
        let kept = if op == Op::Remove {
            &Value::Null
        } else {
            value
        };
        match path.attribute.as_str() {
            "id" => same_id(self.id, kept)?,
            "externalid" => self.external_id = text("externalId", kept)?,
            "displayname" => self.display_name = required("displayName", kept)?,
            "members" => match (&path.chosen, op) {
                (Some((name, id)), Op::Remove) if name == "value" => {
                    // One who is no longer a member is gone already.
                    if let Ok(id) = id.parse() {
                        self.members.remove(&id);
                    }
                }
                (Some(_), _) => {
                    return Err(ScimError::InvalidPath(
                        "members are chosen by value, to remove them".to_owned(),
                    ));
                }
                (None, Op::Add) => self.members.extend(members(value)?),
                (None, Op::Replace) => self.members = members(value)?,
                (None, Op::Remove) if value.is_null() => self.members.clear(),
                (None, Op::Remove) => {
                    for member in members(value)? {
                        self.members.remove(&member);
                    }
                }
            },
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> LocalId {
        LocalId::from([9; 16])
    }

    fn patched(mut person: ScimPerson, body: &Value) -> Result<ScimPerson, ScimError> {
        PersonEdit::new(&mut person, Some(id())).patch(body)?;
        Ok(person)
    }

    fn ana() -> ScimPerson {
        ScimPerson {
            user_name: "ana@acme.example".to_owned(),
            active: true,
            ..ScimPerson::default()
        }
    }

    #[test]
    fn okta_and_entra_turn_people_off() {
        for body in [
            json!({ "Operations": [{ "op": "replace", "value": { "active": false } }] }),
            json!({ "Operations": [{ "op": "Replace", "path": "active", "value": "False" }] }),
            json!({ "operations": [{ "op": "replace", "path": "active", "value": false }] }),
            json!({ "Operations": [{ "op": "Add", "value": { "Active": "false" } }] }),
        ] {
            assert!(!patched(ana(), &body).unwrap().active, "{body}");
        }
    }

    #[test]
    fn entra_paths_reach_names_and_the_work_address() {
        let person = patched(
            ana(),
            &json!({ "Operations": [
                { "op": "Add", "path": "emails[type eq \"work\"].value", "value": "a@x.example" },
                { "op": "Add", "path": "emails[type eq \"home\"].value", "value": "b@x.example" },
                { "op": "Replace", "path": "name.givenName", "value": "Ana" },
                { "op": "Replace", "value": { "name.familyName": "Paz", "title": "Dr" } },
                { "op": "Add",
                  "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
                  "value": "Ops" },
                { "op": "Replace",
                  "path": "urn:ietf:params:scim:schemas:core:2.0:User:displayName",
                  "value": "Ana Paz" },
            ] }),
        )
        .unwrap();
        assert_eq!(person.email.as_deref(), Some("a@x.example"));
        assert_eq!(person.given_name.as_deref(), Some("Ana"));
        assert_eq!(person.family_name.as_deref(), Some("Paz"));
        assert_eq!(person.display_name.as_deref(), Some("Ana Paz"));
        let person = patched(
            person,
            &json!({ "Operations": [{ "op": "remove", "path": "displayName" }] }),
        )
        .unwrap();
        assert_eq!(person.display_name, None);
    }

    #[test]
    fn what_makes_no_sense_is_refused() {
        let refuse =
            |operation: Value| patched(ana(), &json!({ "Operations": [operation] })).unwrap_err();
        assert!(matches!(
            refuse(json!({ "op": "replace", "path": "id", "value": "other" })),
            ScimError::Mutability("id")
        ));
        assert!(matches!(
            refuse(json!({ "op": "replace", "path": "active", "value": "maybe" })),
            ScimError::InvalidValue(_)
        ));
        assert!(matches!(
            refuse(json!({ "op": "remove", "path": "active" })),
            ScimError::InvalidValue(_)
        ));
        assert!(matches!(
            refuse(json!({ "op": "remove", "path": "userName" })),
            ScimError::InvalidValue(_)
        ));
        assert!(matches!(
            refuse(json!({ "op": "remove" })),
            ScimError::InvalidPath(_)
        ));
        assert!(matches!(
            refuse(json!({ "op": "move", "path": "active" })),
            ScimError::InvalidSyntax(_)
        ));
        assert!(matches!(
            refuse(json!({ "op": "replace", "path": "emails[type", "value": "x" })),
            ScimError::InvalidPath(_)
        ));
    }

    #[test]
    fn a_whole_user_is_read() {
        let mut person = ana();
        PersonEdit::new(&mut person, None)
            .replace(&json!({
                "schemas": [USER_SCHEMA],
                "id": "the client's",
                "userName": "bea@acme.example",
                "externalId": "00u1",
                "name": { "givenName": "Bea", "familyName": "Sol", "formatted": "Bea Sol" },
                "emails": [
                    { "value": "home@x.example", "type": "home" },
                    { "value": "bea@acme.example", "type": "work", "primary": true },
                ],
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": { "department": "x" },
                "groups": [],
                "active": true,
            }))
            .unwrap();
        assert_eq!(person.user_name, "bea@acme.example");
        assert_eq!(person.external_id.as_deref(), Some("00u1"));
        assert_eq!(person.email.as_deref(), Some("bea@acme.example"));
        assert_eq!(person.given_name.as_deref(), Some("Bea"));
    }

    #[test]
    fn members_join_and_leave() {
        let ids: Vec<LocalId> = (1..=4).map(|n| LocalId::from([n; 16])).collect();
        let value = |n: usize| json!({ "value": ids[n].to_string() });
        let mut group = GroupEdit {
            id: Some(id()),
            display_name: "Eng".to_owned(),
            ..GroupEdit::default()
        };
        let mut patch = |operation: Value| {
            group.patch(&json!({ "Operations": [operation] })).unwrap();
            group.members.iter().copied().collect::<Vec<_>>()
        };
        assert_eq!(
            patch(
                json!({ "op": "Add", "path": "members", "value": [value(0), value(1), value(2)] })
            ),
            ids[..3]
        );
        let first = format!("members[value eq \"{}\"]", ids[0]);
        assert_eq!(patch(json!({ "op": "remove", "path": first })), ids[1..3]);
        assert_eq!(
            patch(json!({ "op": "Remove", "path": "members", "value": [value(1)] })),
            ids[2..3]
        );
        assert_eq!(
            patch(json!({ "op": "replace", "value": {
                "id": id().to_string(), "members": [value(3)] } })),
            ids[3..]
        );
        assert_eq!(patch(json!({ "op": "remove", "path": "members" })), []);
        assert!(matches!(
            group.replace(&json!({ "members": [{ "value": "nobody" }] })),
            Err(ScimError::InvalidValue(_))
        ));
    }
}
