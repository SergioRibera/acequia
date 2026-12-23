//! Filters: `attribute eq "value"`, which is what identity providers look
//! people and groups up with.

use acequia_core::LocalId;

use crate::service::ScimError;

/// What a list is narrowed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Filter {
    All,
    /// `None`: text that is no id, so nothing has it.
    Id(Option<LocalId>),
    ExternalId(String),
    UserName(String),
    DisplayName(String),
}

/// An attribute's name in lower case, without the schema it may be written
/// with.
pub(super) fn attribute(text: &str) -> String {
    let lower = text.trim().to_lowercase();
    ["user:", "group:"]
        .into_iter()
        .find_map(|kind| {
            lower
                .strip_prefix("urn:ietf:params:scim:schemas:core:2.0:")
                .and_then(|rest| rest.strip_prefix(kind))
                .map(str::to_owned)
        })
        .unwrap_or(lower)
}

/// `attribute eq value`: the attribute and the value, quoted or `true`.
pub(super) fn equality(text: &str) -> Option<(String, String)> {
    let (name, rest) = text.trim().split_once(char::is_whitespace)?;
    let (operator, value) = rest.trim_start().split_once(char::is_whitespace)?;
    if !operator.eq_ignore_ascii_case("eq") {
        return None;
    }
    let value = match serde_json::from_str(value.trim()).ok()? {
        serde_json::Value::String(value) => value,
        serde_json::Value::Bool(value) => value.to_string(),
        _ => return None,
    };
    Some((attribute(name), value))
}

impl Filter {
    pub(super) fn parse(text: Option<&str>) -> Result<Self, ScimError> {
        let Some(text) = text.filter(|text| !text.trim().is_empty()) else {
            return Ok(Self::All);
        };
        let (name, value) = equality(text).ok_or_else(Self::unsupported)?;
        match name.as_str() {
            "id" => Ok(Self::Id(value.parse().ok())),
            "externalid" => Ok(Self::ExternalId(value)),
            "username" => Ok(Self::UserName(value)),
            "displayname" => Ok(Self::DisplayName(value)),
            _ => Err(Self::unsupported()),
        }
    }

    pub(super) fn unsupported() -> ScimError {
        ScimError::InvalidFilter(
            "filters are `attribute eq \"value\"`: users by id, externalId or userName, \
             groups by id, externalId or displayName"
                .to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equalities_parse() {
        let parse = |text| Filter::parse(Some(text));
        assert_eq!(Filter::parse(None).unwrap(), Filter::All);
        assert_eq!(
            parse("userName eq \"ana@acme.example\"").unwrap(),
            Filter::UserName("ana@acme.example".to_owned())
        );
        assert_eq!(
            parse("EXTERNALID Eq \"a \\\" b\"").unwrap(),
            Filter::ExternalId("a \" b".to_owned())
        );
        assert_eq!(
            parse("urn:ietf:params:scim:schemas:core:2.0:User:userName eq \"x\"").unwrap(),
            Filter::UserName("x".to_owned())
        );
        assert_eq!(parse("id eq \"nope\"").unwrap(), Filter::Id(None));
        for refused in [
            "userName",
            "userName eq",
            "userName eq ana",
            "userName co \"ana\"",
            "userName eq \"a\" or userName eq \"b\"",
            "title eq \"x\"",
        ] {
            assert!(
                matches!(parse(refused), Err(ScimError::InvalidFilter(_))),
                "{refused}"
            );
        }
    }
}
