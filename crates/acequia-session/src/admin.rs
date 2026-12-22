//! Typed admin calls over [`Session::admin`]: one method per
//! [`AdminCall`], each returning the reply its call gives. Authorisation
//! happens on the coordinator; a call the user's roles do not allow fails
//! with [`AdminError::Forbidden`](acequia_core::control::admin::AdminError).

use acequia_core::control::admin::{
    AdminCall, AdminReply, Change, ChangeRequestView, DeviceView, DirectoryCounts,
    DirectoryEntries, DirectoryRefs, DnsGroupView, DnsProfileSpec, DnsProfileView, ExitNodeView,
    Explanation, GroupView, InviteTargetSpec, InviteView, MemberView, MyAccount, OrgSettings,
    PendingDeviceView, PostureView, Preview, RequestBox, RequestDetail, RoleMember, RuleFilter,
    RuleSummary, SearchHit, SearchScope, SelfAccess, SelfTarget, ShareView, Submitted, UserView,
    VersionView, WhoAmI,
};
use acequia_core::{
    ChangeRequestId, DeviceId, DeviceName, GroupId, InviteCode, InviteId, InviteLink, PostureCheck,
    Protocol, RuleId, UserId,
};

use crate::{AdminCallError, Session};

/// Defines a typed method per call: the call it sends and the reply it
/// expects.
macro_rules! calls {
    ($(
        $(#[$doc:meta])*
        fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty {
            $call:expr, $reply:pat => $out:expr
        }
    )*) => {
        impl Session {$(
            $(#[$doc])*
            ///
            /// # Errors
            ///
            /// [`AdminCallError`].
            pub async fn $name(&self, $($arg: $ty),*) -> Result<$ret, AdminCallError> {
                match self.admin($call).await? {
                    $reply => Ok($out),
                    _ => Err(AdminCallError::UnexpectedReply),
                }
            }
        )*}
    };
}

calls! {
    /// Who the session's user is, their roles and the policy version.
    fn who_am_i() -> WhoAmI { AdminCall::WhoAmI, AdminReply::WhoAmI(me) => me }
    /// The session's user's account and devices.
    fn my_account() -> MyAccount { AdminCall::MyAccount, AdminReply::MyAccount(me) => me }
    /// This device's posture as the coordinator holds it.
    fn my_posture() -> PostureView {
        AdminCall::MyPosture, AdminReply::Posture(view) => *view
    }
    /// The posture checks the organization's rules require of this device.
    fn my_requirements() -> Vec<PostureCheck> {
        AdminCall::MyRequirements, AdminReply::MyRequirements(checks) => checks
    }
    /// What this device lacks to reach `target` (member view).
    fn explain_self(target: SelfTarget) -> SelfAccess {
        AdminCall::ExplainSelf { target }, AdminReply::SelfAccess(access) => access
    }
    /// Offers this device as an exit node; a network admin approves it.
    fn advertise_exit(region: String) -> () {
        AdminCall::ExitAdvertise { region }, AdminReply::Done => ()
    }
    /// Withdraws this device as an exit node.
    fn withdraw_exit() -> () { AdminCall::ExitWithdraw, AdminReply::Done => () }

    /// A page of users matching `query`.
    fn users(query: String, cursor: Option<UserId>) -> Vec<UserView> {
        AdminCall::Users { query, cursor }, AdminReply::Users(users) => users
    }
    /// Creates a user.
    fn create_user(name: String) -> UserView {
        AdminCall::UserCreate { name }, AdminReply::User(user) => user
    }
    /// Renames a user.
    fn rename_user(user: UserId, name: String) -> UserView {
        AdminCall::UserRename { user, name }, AdminReply::User(user) => user
    }
    /// Deletes a user without live devices.
    fn delete_user(user: UserId) -> () { AdminCall::UserDelete { user }, AdminReply::Done => () }
    /// A page of groups matching `query`.
    fn groups(query: String, cursor: Option<GroupId>) -> Vec<GroupView> {
        AdminCall::Groups { query, cursor }, AdminReply::Groups(groups) => groups
    }
    /// Creates a group.
    fn create_group(name: String) -> GroupView {
        AdminCall::GroupCreate { name }, AdminReply::Group(group) => group
    }
    /// Renames a group.
    fn rename_group(group: GroupId, name: String) -> GroupView {
        AdminCall::GroupRename { group, name }, AdminReply::Group(group) => group
    }
    /// Deletes a group.
    fn delete_group(group: GroupId) -> () {
        AdminCall::GroupDelete { group }, AdminReply::Done => ()
    }
    /// A page of devices matching `query`.
    fn devices(query: String, cursor: Option<DeviceId>) -> Vec<DeviceView> {
        AdminCall::Devices { query, cursor }, AdminReply::Devices(devices) => devices
    }
    /// The entries behind ids, at most `RESOLVE_MAX`.
    fn resolve(refs: DirectoryRefs) -> DirectoryEntries {
        AdminCall::Resolve(refs), AdminReply::Resolved(entries) => *entries
    }
    /// How large the directory is.
    fn directory_counts() -> DirectoryCounts {
        AdminCall::DirectoryCounts, AdminReply::DirectoryCounts(counts) => counts
    }
    /// A page of a group's direct members and how many there are.
    fn group_members(group: GroupId, skip: u32) -> (Vec<MemberView>, u32) {
        AdminCall::GroupMembers { group, skip }, AdminReply::GroupMembers { members, total } => (members, total)
    }
    /// A page of the devices a person holds.
    fn user_devices(user: UserId, skip: u32) -> Vec<DeviceView> {
        AdminCall::UserDevices { user, skip }, AdminReply::Devices(devices) => devices
    }
    /// A page of the groups whose DNS is filtered.
    fn dns_groups(skip: u32) -> Vec<DnsGroupView> {
        AdminCall::DnsGroups { skip }, AdminReply::DnsGroups(groups) => groups
    }
    /// Renames a device.
    fn rename_device(device: DeviceId, name: DeviceName) -> DeviceView {
        AdminCall::DeviceRename { device, name }, AdminReply::Device(device) => device
    }
    /// Revokes a device.
    fn revoke_device(device: DeviceId) -> DeviceView {
        AdminCall::DeviceRevoke { device }, AdminReply::Device(device) => device
    }
    /// A device's posture.
    fn posture(device: DeviceId) -> PostureView {
        AdminCall::Posture { device }, AdminReply::Posture(view) => *view
    }
    /// Picker results and the total count of matches.
    fn search(query: String, scope: SearchScope, limit: u8) -> (Vec<SearchHit>, u32) {
        AdminCall::Search { query, scope, limit }, AdminReply::Search { hits, total } => (hits, total)
    }

    /// Invitations.
    fn invites() -> Vec<InviteView> { AdminCall::Invites, AdminReply::Invites(invites) => invites }
    /// Issues an invitation; the code (and link, when the coordinator
    /// has public endpoints) is shown once.
    fn create_invite(target: InviteTargetSpec, max_uses: Option<u32>, ttl_secs: u32, groups: Vec<GroupId>, approval: bool) -> (InviteView, InviteCode, Option<InviteLink>) {
        AdminCall::InviteCreate { target, max_uses, ttl_secs, groups, approval },
        AdminReply::Invite { invite, code, link, .. } => (invite, code, link.map(|link| *link))
    }
    /// Devices waiting for approval.
    fn pending_devices() -> Vec<PendingDeviceView> {
        AdminCall::PendingDevices, AdminReply::PendingDevices(devices) => devices
    }
    /// Admits a device waiting for approval.
    fn approve_device(device: DeviceId) -> DeviceView {
        AdminCall::DeviceApprove { device }, AdminReply::Device(device) => device
    }
    /// Turns a device waiting for approval away.
    fn reject_device(device: DeviceId) -> DeviceView {
        AdminCall::DeviceReject { device }, AdminReply::Device(device) => device
    }
    /// Revokes an invitation.
    fn revoke_invite(invite: InviteId) -> () {
        AdminCall::InviteRevoke { invite }, AdminReply::Done => ()
    }

    /// A page of rules and the current policy version.
    fn rules(filter: RuleFilter, query: String, cursor: u32) -> (Vec<RuleSummary>, u64) {
        AdminCall::Rules { filter, query, cursor }, AdminReply::Rules { rules, version } => (rules, version)
    }
    /// One rule with its counts.
    fn rule(id: RuleId) -> RuleSummary { AdminCall::Rule { id }, AdminReply::Rule(rule) => *rule }
    /// What a change would do.
    fn preview(change: Change, base_version: u64) -> Preview {
        AdminCall::Preview { change, base_version }, AdminReply::Preview(preview) => *preview
    }
    /// Applies a change or sends it for approval.
    fn submit(change: Change, base_version: u64, note: String) -> Submitted {
        AdminCall::Submit { change, base_version, note }, AdminReply::Submitted(submitted) => submitted
    }

    /// Requests in a box.
    fn requests(mailbox: RequestBox) -> Vec<ChangeRequestView> {
        AdminCall::Requests { mailbox }, AdminReply::Requests(requests) => requests
    }
    /// One request with its impact now.
    fn request(id: ChangeRequestId) -> RequestDetail {
        AdminCall::Request { id }, AdminReply::Request(detail) => *detail
    }
    /// Approves and applies a request as submitted (never updated); the
    /// version it applied as.
    fn approve(id: ChangeRequestId) -> u64 {
        AdminCall::Approve { id }, AdminReply::Approved { version } => version
    }
    /// Approves and applies a request at the revision seen; the version it
    /// applied as.
    fn approve_revision(id: ChangeRequestId, revision: u64) -> u64 {
        AdminCall::ApproveRevision { id, revision }, AdminReply::Approved { version } => version
    }
    /// Rejects a request as submitted (never updated).
    fn reject(id: ChangeRequestId, reason: String) -> () {
        AdminCall::Reject { id, reason }, AdminReply::Done => ()
    }
    /// Rejects a request at the revision seen.
    fn reject_revision(id: ChangeRequestId, reason: String, revision: u64) -> () {
        AdminCall::RejectRevision { id, reason, revision }, AdminReply::Done => ()
    }
    /// Withdraws one's own pending request.
    fn withdraw(id: ChangeRequestId) -> () { AdminCall::Withdraw { id }, AdminReply::Done => () }
    /// Replaces the change of one's own request.
    fn update_request(id: ChangeRequestId, change: Change, base_version: u64) -> () {
        AdminCall::RequestUpdate { id, change, base_version }, AdminReply::Done => ()
    }

    /// Why `from` may or may not reach `to`.
    fn explain(from: DeviceId, to: DeviceId, port: Option<(Protocol, u16)>, at: Option<i64>) -> Explanation {
        AdminCall::Explain { from, to, port, at }, AdminReply::Explanation(explanation) => *explanation
    }
    /// Why `from` may or may not use `exit`.
    fn explain_exit(from: DeviceId, exit: DeviceId, at: Option<i64>) -> Explanation {
        AdminCall::ExplainExit { from, exit, at }, AdminReply::Explanation(explanation) => *explanation
    }

    /// Policy versions, newest first.
    fn history(before: Option<u64>, rule: Option<RuleId>, author: Option<UserId>) -> Vec<VersionView> {
        AdminCall::History { before, rule, author }, AdminReply::History(versions) => versions
    }
    /// One version and its Cedar text.
    fn version(version: u64) -> (VersionView, String) {
        AdminCall::Version { version }, AdminReply::Version { version, source } => (*version, source)
    }
    /// Who holds which role.
    fn roles() -> Vec<RoleMember> { AdminCall::Roles, AdminReply::Roles(roles) => roles }
    /// Exit nodes.
    fn exit_nodes() -> Vec<ExitNodeView> {
        AdminCall::ExitNodes, AdminReply::ExitNodes(nodes) => nodes
    }
    /// DNS profiles.
    fn dns_profiles() -> Vec<DnsProfileView> {
        AdminCall::DnsProfiles, AdminReply::DnsProfiles(profiles) => profiles
    }
    /// Creates a custom DNS profile.
    fn create_dns_profile(profile: DnsProfileSpec) -> DnsProfileView {
        AdminCall::DnsProfileCreate { profile }, AdminReply::DnsProfile(profile) => profile
    }
    /// A group's DNS filtering.
    fn dns_group(group: GroupId) -> DnsGroupView {
        AdminCall::DnsGroup { group }, AdminReply::DnsGroup(view) => *view
    }
    /// Shares.
    fn shares() -> Vec<ShareView> { AdminCall::Shares, AdminReply::Shares(shares) => shares }
    /// Organization settings.
    fn settings() -> OrgSettings { AdminCall::Settings, AdminReply::Settings(settings) => settings }
    /// Changes organization settings.
    fn set_settings(settings: OrgSettings) -> OrgSettings {
        AdminCall::SettingsSet { settings }, AdminReply::Settings(settings) => settings
    }
}
