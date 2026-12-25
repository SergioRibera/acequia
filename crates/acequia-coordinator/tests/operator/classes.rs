//! What an erasure does with every column that is not a number. A new
//! column fails the test until someone decides where a person may be in it.

use std::collections::BTreeSet;

use crate::analytics_url;
use crate::scan::text_columns;
use crate::support::Harness;

/// Ids, keys, hashes, names of fixed sets and the organization's own
/// addresses: they say nothing about who someone is without the rows that
/// go.
const NOBODY: &str = "
    admin_audit: actor action token
    analytics_activity: device
    analytics_alerts: id dataset metric group_id
    analytics_blocklist_pins: group_id source label hash
    analytics_control_daily: replica
    analytics_cursor: device
    analytics_dns_daily: group_id
    analytics_dns_device_daily: device
    analytics_dns_hourly: group_id
    analytics_dns_list_daily: group_id source
    analytics_dns_list_hourly: group_id source
    analytics_metric_daily: group_id dataset k1 k2
    analytics_metric_hourly: group_id dataset k1 k2
    analytics_metric_sensitive_daily: group_id dataset k1 k2
    analytics_owners_daily: group_id dimension key
    analytics_reads: actor subject
    analytics_schedule_windows: rule
    api_idempotency: token key route body object
    api_token_activity: token method route error_code object request_id
    api_tokens: id role scopes ip_allow created_by request approved_by verifier revoked_by
    asks: id author device kind target state decided_by
    change_requests: id author role subject status impact decided_by author_token
    device_groups: device_id group_id
    device_posture: device_id class
    devices: id public_key owner invite next_key
    directory_changes: kind id
    dns_filter_lock_who: group_id user_id device_id
    dns_list_contents: blake3
    dns_list_parts: blake3
    dns_lists: id format blake3 problem
    dns_rule_lists: rule list
    dns_rule_names: rule
    dns_rule_who: rule kind target
    dns_rules: id effect hours_zone group_id created_by
    dns_profile_lists: profile format
    dns_profiles: id
    enrolled_devices: device_id
    exit_nodes: device_id state approved_by
    group_dns_profile: group_id profile
    group_parents: child parent
    groups: id
    invite_groups: invite_id group_id
    invites: id verifier user_id created_by created_by_token
    lock_exempt_users: user_id
    logins: id provider nonce verifier device_key redirect app_state app_challenge code issuer failure
    netmap_state: device_id acked_digest sent_digest
    orgs: id domain public_key integrations_key_check lock_exempt_roles
    policies: author approver request subject rule impact author_token
    reauth_exempt_devices: device_id
    reauth_exempt_groups: group_id
    replicas: id address public_address
    role_members: role user_id
    scim_connections: id provider verifier previous_verifier on_deactivate
    scim_events: id kind
    scim_group_members: group_id member
    scim_groups: id external_id target
    scim_users: id user_id candidate
    shares: id direction group_org group_id partner partner_domain ports
    user_groups: user_id group_id
    users: id provider created_by_token
    webhook_deliveries: id webhook event state lease error
    webhook_events: id type
    webhook_runtime: subject type
    webhooks: id events content paused secret previous_secret created_by request approved_by
";

/// Rows that leave with the person, their devices or their tokens.
const LEAVES: &str = "
    api_token_activity: client
    api_tokens: last_used_from
    device_posture: report
    devices: name
    logins: subject display
    netmap_state: acked sent
    scim_users: external_id user_name user_name_key display_name given_name family_name email
    users: name subject contact_email
";

/// Text of records, where the names are replaced.
const REWRITTEN: &str = "
    admin_audit: subject
    asks: note reason
    change_requests: change summary note reason
    api_tokens: reason
    invites: external_ref
    policies: source note summary change inverse
    scim_events: subject detail
    webhook_deliveries: excerpt
    webhook_events: data
";

/// Text in use: naming the person stops the erasure until it is edited.
const IN_USE: &str = "
    analytics_alerts: name
    analytics_settings: purpose
    api_tokens: name
    dns_lists: name reason file_name
    dns_profiles: name
    dns_rules: name
    exit_nodes: region
    groups: name
    scim_groups: display_name
    webhooks: name url
";

/// Domains and list addresses, which are not searched
/// (docs/ops/operations.md says so).
const NOT_SEARCHED: &str = "
    analytics_dns_domain_daily: group_id domain source
    analytics_dns_override_daily: group_id entry
    analytics_dns_override_hourly: group_id entry
    asks: domain
    dns_list_parts: data
    dns_lists: url
    dns_profile_lists: url
    dns_rule_names: name
";

#[tokio::test]
async fn every_column_has_a_decided_treatment() {
    let h = Harness::sqlite_file().await;
    let analytics = acequia_coordinator::analytics::AnalyticsStore::connect(&analytics_url(&h), 1)
        .await
        .unwrap();
    analytics.migrate().await.unwrap();
    let mut stored = text_columns(&crate::url(&h)).await;
    stored.extend(text_columns(&analytics_url(&h)).await);

    let mut decided = BTreeSet::new();
    for class in [NOBODY, LEAVES, REWRITTEN, IN_USE, NOT_SEARCHED] {
        for line in class.lines().filter(|line| !line.trim().is_empty()) {
            let (table, columns) = line.split_once(':').unwrap();
            for column in columns.split_whitespace() {
                let column = format!("{}.{column}", table.trim());
                assert!(decided.insert(column.clone()), "{column} is listed twice");
            }
        }
    }
    let undecided: Vec<_> = stored.difference(&decided).collect();
    assert_eq!(undecided, [] as [&String; 0], "no treatment decided");
    let gone: Vec<_> = decided.difference(&stored).collect();
    assert_eq!(gone, [] as [&String; 0], "no longer in the schema");
}
