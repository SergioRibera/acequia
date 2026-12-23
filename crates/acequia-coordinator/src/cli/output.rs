//! Human-readable output of the admin commands.

use acequia_coordinator::config::Settings;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use acequia_coordinator::model::{
    Device, Group, GroupBlocklist, Invite, InviteTarget, Org, SystemClock, User, UserKind,
};
use acequia_coordinator::{
    Coordinator, Error, GroupMembers, PolicyReport, RefreshOutcome, RefreshReport,
};
use acequia_core::{
    BlocklistFormat, CoordinatorKey, DeviceId, GroupId, HostName, Id, IdKind, InviteCode,
    InviteLink, Netmap, OrgPrefix, PortRange, Protocol, Subject, UserId,
};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

/// Names of every user, group and device, to print ids readably.
pub(super) struct Names {
    users: BTreeMap<UserId, String>,
    groups: BTreeMap<GroupId, String>,
    devices: BTreeMap<DeviceId, String>,
    now: acequia_coordinator::model::Timestamp,
}

impl Names {
    pub(super) async fn load(admin: &Coordinator<SystemClock>) -> Result<Self, Error> {
        use acequia_coordinator::model::Clock as _;
        Ok(Self {
            users: admin
                .users()
                .await?
                .into_iter()
                .map(|user| (user.id, user.name.to_string()))
                .collect(),
            groups: admin
                .groups()
                .await?
                .into_iter()
                .map(|group| (group.id, group.name.to_string()))
                .collect(),
            devices: admin
                .devices()
                .await?
                .into_iter()
                .map(|device| (device.id, device.name.to_string()))
                .collect(),
            now: SystemClock.now(),
        })
    }

    fn user(&self, id: UserId) -> String {
        name_or_id(&self.users, id)
    }

    fn group(&self, id: GroupId) -> String {
        name_or_id(&self.groups, id)
    }

    fn device(&self, id: DeviceId) -> String {
        name_or_id(&self.devices, id)
    }

    pub(super) fn group_list<'a>(&self, groups: impl IntoIterator<Item = &'a GroupId>) -> String {
        let names: Vec<String> = groups.into_iter().map(|&id| self.group(id)).collect();
        if names.is_empty() {
            "-".to_owned()
        } else {
            names.join(", ")
        }
    }
}

fn name_or_id<K: IdKind>(names: &BTreeMap<Id<K>, String>, id: Id<K>) -> String {
    names.get(&id).cloned().unwrap_or_else(|| id.to_string())
}

pub(super) fn org(org: &Org, settings: &Settings) {
    println!("organization {}", org.domain);
    println!("  id          {}", org.id);
    println!("  prefix      {}", OrgPrefix::from(org.id));
    println!("  revision    {}", org.revision);
    println!("  created     {}", org.created_at);
    println!("  key file    {}", settings.key_file.path().display());
    match settings.transport_key_file.load() {
        Ok(key) => println!("  coordinator {}", key.coordinator_key()),
        Err(error) => println!("  coordinator ({error})"),
    }
    println!("  listen      {}", settings.serve.listen);
}

pub(super) fn coordinator_key(key: CoordinatorKey) {
    println!("{key}");
}

pub(super) fn changed(changed: bool, state: &str) {
    if changed {
        println!("{state}");
    } else {
        println!("{state} (unchanged)");
    }
}

/// Prints the code, then the link and its https form when there are any
/// (standard output, one per line, for scripts); the rest goes to
/// standard error.
pub(super) fn invite_created(
    invite: &Invite,
    code: &InviteCode,
    link: Option<&(InviteLink, Option<HostName>)>,
    qr: bool,
    names: &Names,
) {
    println!("{code}");
    if let Some((link, web_host)) = link {
        println!("{link}");
        let web = web_host.as_ref().map(|host| link.web_uri(host));
        if let Some(web) = &web {
            println!("{web}");
        }
        if qr {
            // The https spelling when there is one: any camera app opens it
            // (design/invites.md, section 3), at error correction M.
            let text = web.unwrap_or_else(|| link.to_string());
            match QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M) {
                // Light modules drawn dark: terminals are usually dark.
                Ok(code) => eprintln!(
                    "{}",
                    code.render::<Dense1x2>()
                        .dark_color(Dense1x2::Light)
                        .light_color(Dense1x2::Dark)
                        .build()
                ),
                Err(error) => eprintln!("cannot draw the link as a QR code: {error}"),
            }
        }
    } else {
        eprintln!(
            "no invite link: list the coordinator's public endpoints in invite.endpoints to get one"
        );
    }
    eprintln!(
        "invite {} for {}, {} use(s), expires {}; the code is not stored and cannot be shown again",
        invite.id.local(),
        target(invite.target, names),
        uses(invite.max_uses),
        invite.expires_at
    );
    if !invite.groups.is_empty() {
        eprintln!("owners join {}", names.group_list(&invite.groups));
    }
    if invite.approval.required() {
        eprintln!("devices wait for approval: `acequia-coordinator device approve <device>`");
    }
}

pub(super) fn invites(invites: &[Invite], names: &Names) {
    if invites.is_empty() {
        println!("no invites");
        return;
    }
    println!(
        "{:<32}  {:<9}  {:<9}  {:<20}  OWNER",
        "ID", "STATUS", "USES", "EXPIRES"
    );
    for invite in invites {
        println!(
            "{:<32}  {:<9}  {:<9}  {:<20}  {}",
            invite.id.local(),
            invite.status(names.now).to_string(),
            format!("{}/{}", invite.uses, uses(invite.max_uses)),
            invite.expires_at.to_string(),
            target(invite.target, names)
        );
    }
}

fn target(target: InviteTarget, names: &Names) -> String {
    match target {
        InviteTarget::User(user) => names.user(user),
        InviteTarget::RandomPlaceholder => "new placeholder per device".to_owned(),
    }
}

fn uses(max: Option<u32>) -> String {
    max.map_or_else(|| "unlimited".to_owned(), |max| max.to_string())
}

fn kind(user: &User) -> String {
    match &user.kind {
        UserKind::Placeholder => "placeholder".to_owned(),
        UserKind::Member { identity: None } => "member".to_owned(),
        UserKind::Member {
            identity: Some(identity),
        } => format!("member ({}:{})", identity.provider, identity.subject),
    }
}

pub(super) fn users(users: &[User], names: &Names) {
    if users.is_empty() {
        println!("no users");
        return;
    }
    println!("{:<24}  {:<12}  {:<5}  GROUPS", "NAME", "KIND", "ADMIN");
    for user in users {
        let kind = match user.kind {
            _ if user.suspended.is_some() => "suspended",
            UserKind::Placeholder => "placeholder",
            UserKind::Member { .. } => "member",
        };
        println!(
            "{:<24}  {:<12}  {:<5}  {}",
            user.name.as_str(),
            kind,
            if user.admin { "yes" } else { "no" },
            names.group_list(&user.groups)
        );
    }
}

pub(super) fn user(user: &User, devices: &[Device], names: &Names) {
    println!("user {}", user.name);
    println!("  id       {}", user.id);
    println!("  kind     {}", kind(user));
    println!("  admin    {}", if user.admin { "yes" } else { "no" });
    println!("  groups   {}", names.group_list(&user.groups));
    println!("  created  {}", user.created_at);
    if let Some(held) = user.suspended {
        println!(
            "  suspended since {}{}",
            held.since,
            if held.by_directory {
                " by the directory"
            } else {
                ""
            }
        );
    }
    let owned: Vec<&Device> = devices.iter().filter(|d| d.owner == user.id).collect();
    if owned.is_empty() {
        println!("  devices  -");
    }
    for device in owned {
        println!("  device   {} ({})", device.name, state(device));
    }
}

pub(super) fn groups(groups: &[Group], names: &Names) {
    if groups.is_empty() {
        println!("no groups");
        return;
    }
    println!("{:<24}  {:<97}  PARENTS", "NAME", "ID");
    for group in groups {
        println!(
            "{:<24}  {:<97}  {}",
            group.name.as_str(),
            group.id.to_string(),
            names.group_list(&group.parents)
        );
    }
}

pub(super) fn group(
    group: &Group,
    members: &GroupMembers,
    blocklists: &[GroupBlocklist],
    names: &Names,
) {
    let list = |items: Vec<String>| {
        if items.is_empty() {
            "-".to_owned()
        } else {
            items.join(", ")
        }
    };
    println!("group {}", group.name);
    println!("  id          {}", group.id);
    println!("  parents     {}", names.group_list(&group.parents));
    println!("  subgroups   {}", names.group_list(&members.groups));
    println!(
        "  users       {}",
        list(members.users.iter().map(|&u| names.user(u)).collect())
    );
    println!(
        "  devices     {}",
        list(members.devices.iter().map(|&d| names.device(d)).collect())
    );
    let lists: Vec<String> = blocklists
        .iter()
        .filter(|assignment| assignment.group == group.id)
        .map(|assignment| assignment.url.clone())
        .collect();
    println!("  blocklists  {}", list(lists));
}

fn state(device: &Device) -> String {
    match (device.revoked_at, device.pending) {
        (Some(at), true) => format!("rejected {at}"),
        (Some(at), false) => format!("revoked {at}"),
        (None, true) => "waiting for approval".to_owned(),
        (None, false) if device.suspended => "suspended".to_owned(),
        (None, false) if device.expired => "expired".to_owned(),
        (None, false) => "live".to_owned(),
    }
}

pub(super) fn devices(devices: &[Device], names: &Names) {
    if devices.is_empty() {
        println!("no devices");
        return;
    }
    println!(
        "{:<20}  {:<39}  {:<20}  {:<30}  GROUPS",
        "NAME", "ADDRESS", "OWNER", "STATE"
    );
    for device in devices {
        println!(
            "{:<20}  {:<39}  {:<20}  {:<30}  {}",
            device.name.as_str(),
            OrgPrefix::device_address(device.id).to_string(),
            names.user(device.owner),
            state(device),
            names.group_list(&device.groups)
        );
    }
}

pub(super) fn device(device: &Device, names: &Names) {
    println!("device {}", device.name);
    println!("  id          {}", device.id);
    println!("  address     {}", OrgPrefix::device_address(device.id));
    println!("  public key  {}", hex(device.public_key.as_bytes()));
    println!("  owner       {}", names.user(device.owner));
    println!("  groups      {}", names.group_list(&device.groups));
    println!("  registered  {}", device.created_at);
    println!("  state       {}", state(device));
}

pub(super) fn blocklists(assignments: &[GroupBlocklist], names: &Names) {
    if assignments.is_empty() {
        println!("no blocklists");
        return;
    }
    println!(
        "{:<20}  {:<8}  {:<64}  {:<20}  URL",
        "GROUP", "FORMAT", "PINNED BLAKE3", "CHECKED"
    );
    for assignment in assignments {
        println!(
            "{:<20}  {:<8}  {:<64}  {:<20}  {}",
            names.group(assignment.group),
            format_name(assignment.format),
            assignment
                .pin
                .map_or_else(|| "(not fetched yet)".to_owned(), |pin| hex(&pin.blake3)),
            assignment
                .checked_at
                .map_or_else(|| "never".to_owned(), |at| at.to_string()),
            assignment.url
        );
    }
}

pub(super) fn refresh(report: &RefreshReport) {
    if report.sources.is_empty() {
        println!("no blocklist sources to fetch");
    }
    for source in &report.sources {
        let outcome = match &source.outcome {
            RefreshOutcome::Unchanged => "unchanged".to_owned(),
            RefreshOutcome::Pinned {
                blake3,
                assignments,
            } => format!("pinned {} on {assignments} group(s)", hex(blake3)),
            RefreshOutcome::Empty => format!(
                "no {} rules found; previous pin kept",
                format_name(source.format)
            ),
            RefreshOutcome::Failed(error) => {
                let mut text = format!("failed: {error}");
                let mut cause = std::error::Error::source(error);
                while let Some(inner) = cause {
                    let _ = write!(text, ": {inner}");
                    cause = inner.source();
                }
                text
            }
        };
        println!("{}  {outcome}", source.url);
    }
}

const fn format_name(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Hosts => "hosts",
        BlocklistFormat::Domains => "domains",
        BlocklistFormat::Adblock => "adblock",
    }
}

pub(super) fn policy_report(report: &PolicyReport) {
    println!("policy is valid");
    println!("  devices             {}", report.devices);
    println!("  devices with peers  {}", report.connected);
    println!("  peer entries        {}", report.peer_entries);
    println!("  inbound rules       {}", report.rules);
}

pub(super) fn netmap(netmap: &Netmap, names: &Names) {
    println!(
        "netmap of {} at version {}",
        names.device(netmap.node),
        netmap.version.0
    );
    println!("  address  {}", OrgPrefix::device_address(netmap.node));
    if netmap.peers.is_empty() {
        println!("  peers    -");
    }
    for (id, peer) in &netmap.peers {
        let record = peer.record.unverified();
        println!(
            "  peer     {} {} owner={} groups={}",
            record.name,
            OrgPrefix::device_address(*id),
            peer.owner
                .map_or_else(|| "-".to_owned(), |owner| names.user(owner)),
            names.group_list(&peer.groups)
        );
    }
    if netmap.rules.is_empty() {
        println!("  inbound  - (nothing admitted)");
    }
    for rule in &netmap.rules {
        let from = match rule.from {
            Subject::Org(org) => format!("org {org}"),
            Subject::Group(group) => format!("group {}", names.group(group)),
            Subject::User(user) => format!("user {}", names.user(user)),
            Subject::Device(device) => format!("device {}", names.device(device)),
        };
        println!(
            "  inbound  from {from} {}",
            transport(rule.protocol, rule.ports)
        );
    }
    if netmap.dns.blocklists.is_empty() {
        println!("  dns      no blocklists");
    }
    for list in &netmap.dns.blocklists {
        println!(
            "  dns      block {} ({})",
            list.url,
            format_name(list.format)
        );
    }
}

fn transport(protocol: Protocol, ports: PortRange) -> String {
    let (first, last) = <(u16, u16)>::from(ports);
    let ports = if ports == PortRange::ALL {
        "any port".to_owned()
    } else if first == last {
        format!("port {first}")
    } else {
        format!("ports {first}-{last}")
    };
    match protocol {
        Protocol::Any => "any protocol".to_owned(),
        Protocol::Icmp => "icmp".to_owned(),
        Protocol::Tcp => format!("tcp {ports}"),
        Protocol::Udp => format!("udp {ports}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Prints an open join link, its https spelling and, with `qr`, a QR code
/// of the latter (else of the custom spelling).
pub(super) fn join_link(link: &acequia_core::OpenLink, web_host: Option<&HostName>, qr: bool) {
    println!("{link}");
    let web = web_host.map(|host| link.web_uri(host));
    if let Some(web) = &web {
        println!("{web}");
    }
    if qr {
        let text = web.unwrap_or_else(|| link.to_string());
        match QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M) {
            Ok(code) => eprintln!(
                "{}",
                code.render::<Dense1x2>()
                    .dark_color(Dense1x2::Light)
                    .light_color(Dense1x2::Dark)
                    .build()
            ),
            Err(error) => eprintln!("cannot draw the link as a QR code: {error}"),
        }
    }
}
