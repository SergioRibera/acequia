//! What the server says about itself.

use serde_json::{Value, json};

use super::resource::{GROUP_SCHEMA, USER_SCHEMA};
use crate::service::SCIM_PAGE_MAX;

const SCHEMA_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";

pub(super) fn config(base: &str) -> Value {
    let no = json!({ "supported": false });
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": SCIM_PAGE_MAX },
        "changePassword": no,
        "sort": no,
        "etag": no,
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "The directory's token, shown once when it is connected",
            "primary": true,
        }],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": format!("{base}/ServiceProviderConfig"),
        },
    })
}

pub(super) fn resource_types(base: &str) -> Vec<Value> {
    [
        ("User", "/Users", USER_SCHEMA),
        ("Group", "/Groups", GROUP_SCHEMA),
    ]
    .into_iter()
    .map(|(name, endpoint, schema)| {
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": name,
            "name": name,
            "endpoint": endpoint,
            "schema": schema,
            "meta": {
                "resourceType": "ResourceType",
                "location": format!("{base}/ResourceTypes/{name}"),
            },
        })
    })
    .collect()
}

/// An attribute as schemas describe it.
#[derive(Clone, Copy)]
struct Attribute {
    name: &'static str,
    kind: &'static str,
    required: bool,
    unique: bool,
}

const fn text(name: &'static str) -> Attribute {
    Attribute {
        name,
        kind: "string",
        required: false,
        unique: false,
    }
}

impl Attribute {
    fn describe(self) -> Value {
        json!({
            "name": self.name,
            "type": self.kind,
            "multiValued": false,
            "required": self.required,
            "caseExact": false,
            "mutability": "readWrite",
            "returned": "default",
            "uniqueness": if self.unique { "server" } else { "none" },
        })
    }

    fn with(self, multiple: bool, parts: &[Self]) -> Value {
        let mut described = self.describe();
        described["type"] = "complex".into();
        described["multiValued"] = multiple.into();
        described["subAttributes"] = parts.iter().map(|part| part.describe()).collect();
        described
    }
}

pub(super) fn schemas(base: &str) -> Vec<Value> {
    let flag = |name| Attribute {
        kind: "boolean",
        ..text(name)
    };
    let user = [
        Attribute {
            required: true,
            unique: true,
            ..text("userName")
        }
        .describe(),
        text("displayName").describe(),
        flag("active").describe(),
        text("name").with(false, &[text("givenName"), text("familyName")]),
        text("emails").with(true, &[text("value"), text("type"), flag("primary")]),
    ];
    let group = [
        Attribute {
            required: true,
            ..text("displayName")
        }
        .describe(),
        text("members").with(true, &[text("value"), text("type")]),
    ];
    [
        (USER_SCHEMA, "User", Value::from(user.to_vec())),
        (GROUP_SCHEMA, "Group", Value::from(group.to_vec())),
    ]
    .into_iter()
    .map(|(id, name, attributes)| {
        json!({
            "schemas": [SCHEMA_SCHEMA],
            "id": id,
            "name": name,
            "attributes": attributes,
            "meta": {
                "resourceType": "Schema",
                "location": format!("{base}/Schemas/{id}"),
            },
        })
    })
    .collect()
}
