//! The admin API end to end: coordinator `Server`s and node `Session`s
//! over loopback UDP, every call authorised by the roles of the session's
//! user. Every test runs on SQLite and on Postgres when
//! `ACEQUIA_TEST_POSTGRES` names a server (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]
#![expect(
    clippy::too_many_lines,
    reason = "each scenario reads top to bottom as the contract describes it"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::model::UserName;
use acequia_coordinator::server::{Router, Server, ServerConfig};
use acequia_coordinator::{InviteLinks, NewInvite, NewInviteTarget};
use acequia_core::DevicePublicKey;
use acequia_core::control::admin::{
    ASKS_PER_DAY, AccessEvent, AdminCall, AdminError, AdminEvent, AdminReply, AskBox, AskState,
    AskSubject, AskView, Change, ChangeRequestView, ConnectionLock, Effect, ExitState, Field,
    Member, Notice, OrgSettings, Rebase, RequestBox, RequestStatus, Role, RuleFilter, RuleSpec,
    RuleView, ScheduleSpec, ScimCredentials, ScimLeaver, ScimMapping, ScimPerson, ScimProvider,
    ScimState, ScimView, SearchScope, Selector, SelfAccess, SelfTarget, Submitted, Target, Verdict,
};
use acequia_core::control::admin::{InviteTargetSpec, Problem};
use acequia_core::control::{Approval, AuthRejection, AuthResult};
use acequia_core::{
    CheckKind, CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, GroupId, HostName,
    InviteLink, LocalId, Netmap, OrgId, PostureCheck, PostureReport, PostureValue, Protocol,
    RuleId, StaticKeypair, UserId,
};
use acequia_session::{AdminCallError, Credentials, Event, Session, SessionConfig, Stop};
use support::{Db, Harness};
use tokio::sync::{broadcast, mpsc, oneshot};

macro_rules! on_every_backend {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    let harness = super::Harness::new(super::Db::Sqlite).await.unwrap();
                    super::$name(harness).await;
                }
            )*
        }
        mod postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    if let Some(harness) = super::Harness::new(super::Db::Postgres).await {
                        super::$name(harness).await;
                    }
                }
            )*
        }
    };
}

on_every_backend!(
    permissions_follow_the_contract,
    a_single_member_applies_directly,
    requests_need_another_member_of_the_role,
    stale_requests_cannot_be_approved_and_others_rebase,
    rejection_withdrawal_and_expiry,
    a_request_whose_author_lost_the_role_is_not_approved,
    roles_keep_an_owner_and_need_approval_between_owners,
    membership_changes_follow_the_people_admins,
    scheduled_boundaries_bump_once_across_replicas,
    posture_reports_move_compliance_and_go_stale,
    exit_nodes_are_advertised_approved_and_used,
    explain_and_impact_describe_access,
    notices_reach_sessions_on_other_replicas,
    foreign_ids_and_member_views_reveal_nothing,
    history_undo_and_restore,
    invite_links_carry_what_a_device_needs_to_join,
    invites_name_groups_and_wait_for_approval,
    approval_needs_reach_and_a_second_person,
    the_connection_lock_reaches_netmaps,
    members_ask_and_network_admins_answer,
    owners_run_the_directory_from_the_app,
);

/// How long a test waits for something that should happen.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long an exit node is gone before network admins hear it.
const EXIT_DOWN_AFTER: Duration = Duration::from_secs(1);

/// A running control server.
struct Control {
    addr: SocketAddr,
    key: CoordinatorKey,
    router: Arc<Router>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(h: &Harness) -> Self {
        Self::start_with(h, "127.0.0.1:0".parse().unwrap(), None).await
    }

    /// A replica listening at `listen` that writes `links` into new
    /// invitations.
    async fn start_with(h: &Harness, listen: SocketAddr, links: Option<InviteLinks>) -> Self {
        let replica = h.replica().await;
        let coordinator = Arc::new(match links {
            Some(links) => replica.with_invite_links(links),
            None => replica,
        });
        let key = Self::transport_key();
        let config = ServerConfig {
            listen,
            session_timeout: Duration::from_secs(2),
            revision_poll: Duration::from_millis(50),
            linger: Duration::from_millis(300),
            replica_heartbeat: Duration::from_millis(100),
            peer_timeout: Duration::from_millis(1_500),
            sweep_interval: Duration::from_millis(100),
            exit_down_after: EXIT_DOWN_AFTER,
            ..ServerConfig::default()
        };
        let server = Server::bind(coordinator, &key, config).await.unwrap();
        let addr = server.local_addr().unwrap();
        let router = server.router();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .run(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        Self {
            addr,
            key: key.coordinator_key(),
            router,
            stop: Some(stop),
            task,
        }
    }

    fn transport_key() -> StaticKeypair {
        StaticKeypair::from_secret(&[0x42; 32])
    }

    fn config(&self, keypair: StaticKeypair) -> SessionConfig {
        SessionConfig {
            keepalive: Duration::from_millis(500),
            timeout: Duration::from_secs(5),
            backoff_initial: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            ..SessionConfig::new(self.addr, self.key, keypair)
        }
    }

    async fn links_reach(&self, count: usize) {
        tokio::time::timeout(PATIENCE, async {
            while self.router.links() != count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the replica links never settled");
    }

    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        tokio::time::timeout(PATIENCE, &mut self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

/// A person with one device connected.
struct Person {
    user: UserId,
    device: DeviceId,
    keypair: StaticKeypair,
    org_key: acequia_core::OrgPublicKey,
    session: Session,
    events: mpsc::Receiver<Event>,
    notices: broadcast::Receiver<Notice>,
    netmap: Arc<Netmap>,
}

impl Person {
    /// Creates the user `name` with `roles` and registers a device of theirs
    /// named `name` at `control`.
    async fn join(h: &Harness, control: &Control, name: &str, roles: &[Role]) -> Self {
        let user = h
            .admin
            .create_user(UserName::try_from(name).unwrap(), false, None)
            .await
            .unwrap()
            .id;
        for &role in roles {
            h.admin
                .apply_as_operator(Change::RoleSet {
                    user,
                    role,
                    member: true,
                })
                .await
                .unwrap();
        }
        let (_, code) = h
            .admin
            .create_invite(NewInvite {
                target: NewInviteTarget::User(user),
                max_uses: Some(1),
                ttl: Duration::from_hours(1),
                groups: Vec::new(),
                approval: acequia_coordinator::model::InviteApproval::None,
            })
            .await
            .unwrap();
        let keypair = StaticKeypair::generate().unwrap();
        let credentials = Credentials::Invite {
            code,
            name: DeviceName::try_from(name).unwrap(),
            org_key: None,
        };
        let (session, mut events) =
            Session::start(control.config(keypair.clone()), credentials, None);
        let notices = session.notices();
        let (device, org_key) = until(&mut events, |event| match event {
            Event::Registered(registration) => {
                Some((registration.record.id(), registration.org_key))
            }
            _ => None,
        })
        .await;
        let netmap = next_netmap(&mut events).await;
        Self {
            user,
            device,
            keypair,
            org_key,
            session,
            events,
            notices,
            netmap,
        }
    }

    async fn call(&self, call: AdminCall) -> Result<AdminReply, AdminError> {
        match self.session.admin(call).await {
            Ok(reply) => Ok(reply),
            Err(AdminCallError::Refused(error)) => Err(error),
            Err(other) => panic!("admin call failed: {other}"),
        }
    }

    async fn version(&self) -> u64 {
        self.session.who_am_i().await.unwrap().policy_version
    }

    async fn submit(&self, change: Change) -> Result<Submitted, AdminError> {
        let base = self.version().await;
        match self
            .call(AdminCall::Submit {
                change,
                base_version: base,
                note: "please".to_owned(),
            })
            .await?
        {
            AdminReply::Submitted(submitted) => Ok(submitted),
            other => panic!("unexpected reply {other:?}"),
        }
    }

    async fn netmap_until(&mut self, done: impl Fn(&Netmap) -> bool) -> Arc<Netmap> {
        while !done(&self.netmap) {
            self.netmap = next_netmap(&mut self.events).await;
        }
        Arc::clone(&self.netmap)
    }

    /// The next notice `pick` accepts.
    async fn notice<T>(&mut self, mut pick: impl FnMut(Notice) -> Option<T>) -> T {
        tokio::time::timeout(PATIENCE, async {
            loop {
                match self.notices.recv().await {
                    Ok(notice) => {
                        if let Some(found) = pick(notice) {
                            return found;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => panic!("notices closed"),
                }
            }
        })
        .await
        .expect("timed out waiting for a notice")
    }
}

async fn until<T>(
    events: &mut mpsc::Receiver<Event>,
    mut pick: impl FnMut(Event) -> Option<T>,
) -> T {
    tokio::time::timeout(PATIENCE, async {
        loop {
            let event = events.recv().await.expect("the session ended");
            if let Some(found) = pick(event) {
                return found;
            }
        }
    })
    .await
    .expect("timed out waiting for a session event")
}

async fn next_netmap(events: &mut mpsc::Receiver<Event>) -> Arc<Netmap> {
    until(events, |event| match event {
        Event::Netmap { netmap, .. } => Some(netmap),
        _ => None,
    })
    .await
}

/// "`who` can access `to`, all traffic".
fn allow(name: &str, who: Target, to: Target) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        description: String::new(),
        effect: Effect::Allow,
        enabled: true,
        who: Selector {
            any_of: vec![who],
            except: Vec::new(),
        },
        reaches: Selector {
            any_of: vec![to],
            except: Vec::new(),
        },
        ports: Vec::new(),
        schedule: None,
        requires: Vec::new(),
    }
}

/// The id of the rule named `name`.
async fn rule_id(person: &Person, name: &str) -> RuleId {
    let (rules, _) = person
        .session
        .rules(RuleFilter::All, name.to_owned(), 0)
        .await
        .unwrap();
    rules
        .iter()
        .find_map(|rule| match &rule.rule {
            RuleView::Visual { id, rule } if rule.name == name => Some(*id),
            _ => None,
        })
        .expect("no such rule")
}

fn requested(submitted: &Submitted) -> acequia_core::ChangeRequestId {
    match submitted {
        Submitted::Requested { id, .. } => *id,
        Submitted::Applied { version } => panic!("applied as {version}, expected a request"),
    }
}

fn foreign_device() -> DeviceId {
    DeviceId::new(OrgId::from([7; 32]), LocalId::from([7; 16]))
}

async fn permissions_follow_the_contract(h: Harness) {
    let control = Control::start(&h).await;
    let owner = Person::join(&h, &control, "olga", &[Role::Owner]).await;
    let network = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let people = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let auditor = Person::join(&h, &control, "aldo", &[Role::Auditor]).await;
    let member = Person::join(&h, &control, "mia", &[]).await;
    let everyone = [&owner, &network, &people, &auditor, &member];

    // See rules, history, check access: every role, never a member.
    for (person, allowed) in everyone.iter().zip([true, true, true, true, false]) {
        let rules = person
            .call(AdminCall::Rules {
                filter: RuleFilter::All,
                query: String::new(),
                cursor: 0,
            })
            .await;
        let history = person
            .call(AdminCall::History {
                before: None,
                rule: None,
                author: None,
            })
            .await;
        let explain = person
            .call(AdminCall::Explain {
                from: owner.device,
                to: network.device,
                port: None,
                at: None,
            })
            .await;
        for result in [rules, history, explain] {
            assert_eq!(result.is_ok(), allowed, "read by {}", person.user);
            if !allowed {
                assert_eq!(result.unwrap_err(), AdminError::Forbidden);
            }
        }
    }

    // Change rules: owner and network admin only.
    for (n, (person, allowed)) in everyone
        .iter()
        .zip([true, true, false, false, false])
        .enumerate()
    {
        let rule = allow(
            &format!("rule {n}"),
            Target::Device(member.device),
            Target::Device(auditor.device),
        );
        let result = person.submit(Change::RuleCreate(rule)).await;
        if allowed {
            assert!(
                matches!(result, Ok(Submitted::Applied { .. })),
                "{result:?}"
            );
        } else {
            assert_eq!(result.unwrap_err(), AdminError::Forbidden);
        }
    }

    // Change users, groups and invitations: owner and people admin only.
    for (n, (person, allowed)) in everyone
        .iter()
        .zip([true, false, true, false, false])
        .enumerate()
    {
        let user = person
            .call(AdminCall::UserCreate {
                name: format!("new {n}"),
            })
            .await;
        let group = person
            .call(AdminCall::GroupCreate {
                name: format!("group {n}"),
            })
            .await;
        let invites = person
            .call(AdminCall::InviteCreate {
                target: acequia_core::control::admin::InviteTargetSpec::Guest,
                max_uses: Some(1),
                ttl_secs: 3_600,
                groups: Vec::new(),
                approval: false,
            })
            .await;
        for result in [user, group, invites] {
            assert_eq!(result.is_ok(), allowed, "people change by {}", person.user);
        }
    }

    // Assign roles: owners only.
    for (person, allowed) in everyone.iter().zip([true, false, false, false, false]) {
        let result = person
            .submit(Change::RoleSet {
                user: member.user,
                role: Role::Auditor,
                member: true,
            })
            .await;
        if allowed {
            assert!(matches!(result, Ok(Submitted::Applied { .. })));
        } else {
            assert_eq!(result.unwrap_err(), AdminError::Forbidden);
        }
    }
    // Settings: owners only.
    let settings = OrgSettings {
        posture_stale_secs: 7_200,
        request_expiry_secs: 86_400,
        people_admins_create_tokens: false,
        connection_lock: ConnectionLock::default(),
    };
    assert_eq!(
        network
            .call(AdminCall::SettingsSet {
                settings: settings.clone()
            })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    assert!(
        owner
            .call(AdminCall::SettingsSet { settings })
            .await
            .is_ok()
    );
    // Direct changes outside policy versions are audited with their actor.
    let audit = h.admin.audit_log(100).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|(_, actor, action, _)| *actor == people.user && action == "user.create")
    );
    assert!(
        audit
            .iter()
            .any(|(_, actor, action, _)| *actor == owner.user && action == "settings.set")
    );
    assert!(!audit.iter().any(|(_, actor, _, _)| *actor == member.user));

    // Explain own access: everyone, members included.
    for person in everyone {
        let access = person
            .session
            .explain_self(SelfTarget::Device(owner.device))
            .await
            .unwrap();
        assert!(matches!(access, SelfAccess::NoAccess | SelfAccess::Allowed));
    }
    control.stop().await;
}

async fn invite_links_carry_what_a_device_needs_to_join(h: Harness) {
    // A port picked before the server binds, so the links can name it.
    let listen = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let links = InviteLinks {
        name: Some(acequia_core::OrgName::try_from("Acme").unwrap()),
        endpoints: vec![CoordinatorEndpoint::try_from(listen).unwrap()],
        coordinator_key: Control::transport_key().coordinator_key(),
        web_host: Some(HostName::try_from("join.example").unwrap()),
    };
    let control = Control::start_with(&h, listen, Some(links)).await;
    let admin = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let reply = admin
        .call(AdminCall::InviteCreate {
            target: acequia_core::control::admin::InviteTargetSpec::Guest,
            max_uses: Some(1),
            ttl_secs: 3_600,
            groups: Vec::new(),
            approval: false,
        })
        .await
        .unwrap();
    let AdminReply::Invite {
        code,
        link: Some(link),
        web_host: Some(host),
        ..
    } = reply
    else {
        panic!("expected an invitation with a link, got {reply:?}");
    };
    assert_eq!(link.code(), &code);
    assert_eq!(link.org_key(), admin.org_key);
    assert_eq!(link.coordinator_key(), control.key);
    assert_eq!(link.domain(), h.admin.domain());
    assert_eq!(link.name().unwrap().as_str(), "Acme");
    assert_eq!(link.web_uri(&host).parse::<InviteLink>().unwrap(), *link);

    // The link's text alone registers a device: address and both pins
    // come from it.
    let link: InviteLink = link.to_string().parse().unwrap();
    let address = link.coordinators()[0].socket_addr().unwrap();
    assert_eq!(address, control.addr);
    let config = SessionConfig {
        coordinator_key: link.coordinator_key(),
        ..control.config(StaticKeypair::generate().unwrap())
    };
    let credentials = Credentials::Invite {
        code: link.code().clone(),
        name: DeviceName::try_from("guest-phone").unwrap(),
        org_key: Some(link.org_key()),
    };
    let (session, mut events) = Session::start(config, credentials, None);
    let org_key = until(&mut events, |event| match event {
        Event::Registered(registration) => Some(registration.org_key),
        _ => None,
    })
    .await;
    assert_eq!(org_key, link.org_key());
    session.shutdown().await;
    control.stop().await;
}

async fn a_single_member_applies_directly(h: Harness) {
    let control = Control::start(&h).await;
    let mut admin = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let target = Person::join(&h, &control, "server", &[]).await;
    let submitted = admin
        .submit(Change::RuleCreate(allow(
            "admin to server",
            Target::Device(admin.device),
            Target::Device(target.device),
        )))
        .await
        .unwrap();
    let Submitted::Applied { version } = submitted else {
        panic!("expected a direct apply, got {submitted:?}");
    };
    admin
        .notice(|notice| match notice {
            Notice::PolicyChanged { version: seen } if seen == version => Some(()),
            _ => None,
        })
        .await;
    let device = target.device;
    admin
        .netmap_until(|netmap| netmap.peers.contains_key(&device))
        .await;
    let history = admin.session.history(None, None, None).await.unwrap();
    let newest = &history[0];
    assert_eq!(newest.version, version);
    assert_eq!(newest.author, Some(admin.user));
    assert_eq!(newest.approver, None);
    assert_eq!(newest.summary, "Created rule admin to server.");
    assert!(newest.impact.as_ref().unwrap().gain_devices >= 1);
    control.stop().await;
}

async fn requests_need_another_member_of_the_role(h: Harness) {
    let control = Control::start(&h).await;
    let author = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let mut other = Person::join(&h, &control, "nora", &[Role::NetworkAdmin]).await;
    let mut owner = Person::join(&h, &control, "olga", &[Role::Owner]).await;
    let people = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let auditor = Person::join(&h, &control, "aldo", &[Role::Auditor]).await;
    let target = Person::join(&h, &control, "server", &[]).await;

    let rule = allow(
        "author to server",
        Target::Device(author.device),
        Target::Device(target.device),
    );
    let preview = author
        .session
        .preview(Change::RuleCreate(rule.clone()), author.version().await)
        .await
        .unwrap();
    assert!(preview.needs_approval);
    assert_eq!(preview.impact.gain_devices, 1);
    let id = requested(&author.submit(Change::RuleCreate(rule)).await.unwrap());

    // The other network admin and the owner hear of it; the author does not.
    for approver in [&mut other, &mut owner] {
        approver
            .notice(|notice| match notice {
                Notice::Admin(AdminEvent::RequestCreated { id: seen, .. }) if seen == id => {
                    Some(())
                }
                _ => None,
            })
            .await;
    }
    let to_approve = other.session.requests(RequestBox::ToApprove).await.unwrap();
    assert_eq!(to_approve.len(), 1);
    assert_eq!(
        author
            .session
            .requests(RequestBox::ToApprove)
            .await
            .unwrap(),
        []
    );
    let mine: Vec<ChangeRequestView> = author.session.requests(RequestBox::Mine).await.unwrap();
    assert_eq!(mine[0].status, RequestStatus::Pending);
    assert_eq!(mine[0].note, "please");

    // Nobody approves their own; people admins and auditors approve nothing.
    assert_eq!(
        approve(&author, id).await.unwrap_err(),
        AdminError::SelfApproval
    );
    assert_eq!(
        approve(&people, id).await.unwrap_err(),
        AdminError::Forbidden
    );
    assert_eq!(
        approve(&auditor, id).await.unwrap_err(),
        AdminError::Forbidden
    );
    let detail = other.session.request(id).await.unwrap();
    assert_eq!(detail.rebase, Rebase::Current);
    assert!(detail.impact_now.is_some());

    let mut author = author;
    let version = other.session.approve(id).await.unwrap();
    author
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::RequestDecided {
                id: seen,
                approved: true,
                version: Some(applied),
                ..
            }) if seen == id => Some(applied),
            _ => None,
        })
        .await;
    let device = target.device;
    author
        .netmap_until(|netmap| netmap.peers.contains_key(&device))
        .await;
    let history = other.session.version(version).await.unwrap().0;
    assert_eq!(history.author, Some(author.user));
    assert_eq!(history.approver, Some(other.user));
    assert_eq!(history.request, Some(id));
    // Approving twice is refused.
    assert_eq!(
        approve(&other, id).await.unwrap_err(),
        AdminError::NotPending(RequestStatus::Approved)
    );
    // Two approvers at once: exactly one applies it.
    let racing = requested(
        &author
            .submit(Change::RuleCreate(allow(
                "raced",
                Target::Device(author.device),
                Target::Device(target.device),
            )))
            .await
            .unwrap(),
    );
    let before = h.admin.policy().await.unwrap().unwrap().version;
    let (first, second) = tokio::join!(approve(&other, racing), approve(&owner, racing));
    assert_eq!(
        [first.is_ok(), second.is_ok()]
            .iter()
            .filter(|ok| **ok)
            .count(),
        1,
        "{first:?} {second:?}"
    );
    assert_eq!(h.admin.policy().await.unwrap().unwrap().version, before + 1);
    control.stop().await;
}

async fn stale_requests_cannot_be_approved_and_others_rebase(h: Harness) {
    let control = Control::start(&h).await;
    let mut author = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let other = Person::join(&h, &control, "nora", &[Role::NetworkAdmin]).await;
    let x = Person::join(&h, &control, "x", &[]).await;
    let y = Person::join(&h, &control, "y", &[]).await;
    for name in ["rule x", "rule y", "rule z"] {
        h.admin
            .apply_as_operator(Change::RuleCreate(allow(
                name,
                Target::Device(x.device),
                Target::Device(y.device),
            )))
            .await
            .unwrap();
    }
    let (rx, ry, rz) = (
        rule_id(&author, "rule x").await,
        rule_id(&author, "rule y").await,
        rule_id(&author, "rule z").await,
    );
    let on_x = requested(
        &author
            .submit(Change::RuleEnable {
                id: rx,
                enabled: false,
            })
            .await
            .unwrap(),
    );
    let on_y = requested(
        &author
            .submit(Change::RuleEnable {
                id: ry,
                enabled: false,
            })
            .await
            .unwrap(),
    );
    // A second request on the same rule warns about the first.
    let duplicate = author.submit(Change::RuleDelete { id: rx }).await.unwrap();
    assert!(matches!(
        duplicate,
        Submitted::Requested { pending_conflict: Some(first), .. } if first == on_x
    ));

    // The operator changes rule x (same subject) and rule z (another one).
    let changed_x = h
        .admin
        .apply_as_operator(Change::RuleEnable {
            id: rx,
            enabled: false,
        })
        .await
        .unwrap();
    h.admin
        .apply_as_operator(Change::RuleEnable {
            id: rz,
            enabled: false,
        })
        .await
        .unwrap();

    let detail = other.session.request(on_x).await.unwrap();
    assert_eq!(
        detail.rebase,
        Rebase::Stale {
            changed_in: changed_x
        }
    );
    assert_eq!(detail.request.status, RequestStatus::Stale);
    assert_eq!(
        other
            .call(AdminCall::Approve { id: on_x })
            .await
            .unwrap_err(),
        AdminError::Stale {
            changed_in: changed_x
        }
    );
    // Submitting against the old base is a stale base for rule x only.
    assert!(matches!(
        author
            .call(AdminCall::Submit {
                change: Change::RuleDelete { id: rx },
                base_version: changed_x - 1,
                note: String::new(),
            })
            .await
            .unwrap_err(),
        AdminError::StaleBase { .. }
    ));

    let detail = other.session.request(on_y).await.unwrap();
    assert_eq!(detail.rebase, Rebase::Rebased);
    other.session.approve(on_y).await.unwrap();
    // The author can update the stale one on the current rule.
    let version = author.version().await;
    author
        .session
        .update_request(on_x, Change::RuleDelete { id: rx }, version)
        .await
        .unwrap();
    assert_eq!(
        other.session.request(on_x).await.unwrap().rebase,
        Rebase::Current
    );
    author
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::RequestDecided { id, .. }) if id == on_y => Some(()),
            _ => None,
        })
        .await;
    control.stop().await;
}

async fn a_request_whose_author_lost_the_role_is_not_approved(h: Harness) {
    let control = Control::start(&h).await;
    let author = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let other = Person::join(&h, &control, "nora", &[Role::NetworkAdmin]).await;
    let target = Person::join(&h, &control, "server", &[]).await;
    let id = requested(
        &author
            .submit(Change::RuleCreate(allow(
                "a",
                Target::Device(author.device),
                Target::Device(target.device),
            )))
            .await
            .unwrap(),
    );
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: author.user,
            role: Role::NetworkAdmin,
            member: false,
        })
        .await
        .unwrap();
    assert_eq!(
        approve(&other, id).await.unwrap_err(),
        AdminError::Forbidden
    );
    control.stop().await;
}

async fn rejection_withdrawal_and_expiry(h: Harness) {
    let control = Control::start(&h).await;
    let mut author = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let other = Person::join(&h, &control, "nora", &[Role::NetworkAdmin]).await;
    let target = Person::join(&h, &control, "server", &[]).await;
    let change = |name: &str| {
        Change::RuleCreate(allow(
            name,
            Target::Device(author.device),
            Target::Device(target.device),
        ))
    };
    let rejected = requested(&author.submit(change("a")).await.unwrap());
    let withdrawn = requested(&author.submit(change("b")).await.unwrap());
    let expiring = requested(&author.submit(change("c")).await.unwrap());

    other
        .session
        .reject(rejected, "Prefiero abrir solo 8080.".to_owned())
        .await
        .unwrap();
    let reason = author
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::RequestDecided {
                id,
                approved: false,
                reason,
                ..
            }) if id == rejected => Some(reason),
            _ => None,
        })
        .await;
    assert_eq!(reason, "Prefiero abrir solo 8080.");
    // Reasons are bounded.
    assert!(matches!(
        other
            .call(AdminCall::Reject {
                id: withdrawn,
                reason: "x".repeat(281),
            })
            .await
            .unwrap_err(),
        AdminError::Invalid(problems) if problems[0].field == Field::Note
    ));
    // Only the author withdraws.
    assert_eq!(
        other
            .call(AdminCall::Withdraw { id: withdrawn })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    author.session.withdraw(withdrawn).await.unwrap();

    // Seven days later the last one expires; the author is told.
    h.clock.advance(7 * 86_400 + 1);
    assert_eq!(
        other
            .session
            .request(expiring)
            .await
            .unwrap()
            .request
            .status,
        RequestStatus::Expired
    );
    let expired = author
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::RequestExpired { id }) => Some(id),
            _ => None,
        })
        .await;
    assert_eq!(expired, expiring);
    let closed = author.session.requests(RequestBox::Closed).await.unwrap();
    let status = |id| {
        closed
            .iter()
            .find(|request| request.id == id)
            .unwrap()
            .status
    };
    assert_eq!(status(rejected), RequestStatus::Rejected);
    assert_eq!(status(withdrawn), RequestStatus::Withdrawn);
    assert_eq!(status(expiring), RequestStatus::Expired);
    // Closed network requests are not listed to a people admin, who may
    // not open them either.
    let people = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let listed = people.session.requests(RequestBox::Closed).await.unwrap();
    assert!(
        listed.iter().all(|request| request.id != rejected),
        "{listed:?}"
    );
    assert_eq!(
        people
            .call(AdminCall::Request { id: rejected })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    assert_eq!(
        other
            .call(AdminCall::Approve { id: expiring })
            .await
            .unwrap_err(),
        AdminError::NotPending(RequestStatus::Expired)
    );
    control.stop().await;
}

async fn roles_keep_an_owner_and_need_approval_between_owners(h: Harness) {
    let control = Control::start(&h).await;
    let owner = Person::join(&h, &control, "olga", &[Role::Owner]).await;
    let member = Person::join(&h, &control, "mia", &[]).await;
    assert_eq!(
        owner
            .submit(Change::RoleSet {
                user: owner.user,
                role: Role::Owner,
                member: false,
            })
            .await
            .unwrap_err(),
        AdminError::LastOwner
    );
    // One owner applies directly; with two, role changes are requests.
    assert!(matches!(
        owner
            .submit(Change::RoleSet {
                user: member.user,
                role: Role::Owner,
                member: true,
            })
            .await
            .unwrap(),
        Submitted::Applied { .. }
    ));
    let id = requested(
        &owner
            .submit(Change::RoleSet {
                user: member.user,
                role: Role::Auditor,
                member: true,
            })
            .await
            .unwrap(),
    );
    member.session.approve(id).await.unwrap();
    let roles = member.session.roles().await.unwrap();
    assert!(
        roles
            .iter()
            .any(|held| held.user == member.user && held.role == Role::Auditor)
    );
    control.stop().await;
}

async fn membership_changes_follow_the_people_admins(h: Harness) {
    let control = Control::start(&h).await;
    let network = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let first = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let mut laptop = Person::join(&h, &control, "laptop", &[]).await;
    let server = Person::join(&h, &control, "server", &[]).await;
    let AdminReply::Group(group) = first
        .call(AdminCall::GroupCreate {
            name: "devs".to_owned(),
        })
        .await
        .unwrap()
    else {
        panic!("expected a group");
    };
    network
        .submit(Change::RuleCreate(allow(
            "devs to server",
            Target::Group(group.id),
            Target::Device(server.device),
        )))
        .await
        .unwrap();
    let join = Change::Membership {
        group: group.id,
        member: Member::User(laptop.user),
        join: true,
    };
    assert_eq!(
        network.submit(join.clone()).await.unwrap_err(),
        AdminError::Forbidden
    );
    // One people admin applies directly.
    assert!(matches!(
        first.submit(join).await.unwrap(),
        Submitted::Applied { .. }
    ));
    let target = server.device;
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&target))
        .await;
    // With two, leaving needs the other.
    let second = Person::join(&h, &control, "paz", &[Role::PeopleAdmin]).await;
    let id = requested(
        &first
            .submit(Change::Membership {
                group: group.id,
                member: Member::User(laptop.user),
                join: false,
            })
            .await
            .unwrap(),
    );
    second.session.approve(id).await.unwrap();
    laptop
        .netmap_until(|netmap| !netmap.peers.contains_key(&target))
        .await;
    control.stop().await;
}

async fn scheduled_boundaries_bump_once_across_replicas(h: Harness) {
    let laptop = h.device("laptop", "ana").await;
    let server = h.device("server", "srv").await;
    // 2026-12-14T09:30:00Z: the 10:00-11:00 window opens in 30 minutes.
    let mut rule = allow(
        "office hours",
        Target::Device(laptop.id),
        Target::Device(server.id),
    );
    rule.schedule = Some(ScheduleSpec {
        days: 0x7f,
        from: 600,
        to: 660,
        zone: "UTC".to_owned(),
    });
    h.admin
        .apply_as_operator(Change::RuleCreate(rule))
        .await
        .unwrap();
    let a = h.replica().await;
    let b = h.replica().await;
    assert!(
        !h.admin
            .netmap(laptop.id)
            .await
            .unwrap()
            .peers
            .contains_key(&server.id)
    );
    assert_eq!(a.advance_schedule().await.unwrap(), None);

    h.clock.advance(31 * 60);
    let before = h.admin.org().await.unwrap().revision;
    let (won_a, won_b) = tokio::join!(a.advance_schedule(), b.advance_schedule());
    let winners = [won_a.unwrap(), won_b.unwrap()];
    assert_eq!(winners.iter().flatten().count(), 1, "{winners:?}");
    assert_eq!(h.admin.org().await.unwrap().revision, before + 1);
    assert_eq!(a.advance_schedule().await.unwrap(), None);
    for replica in [&a, &b, &h.admin] {
        assert!(
            replica
                .netmap(laptop.id)
                .await
                .unwrap()
                .peers
                .contains_key(&server.id)
        );
    }

    // The window closes at 11:00.
    h.clock.advance(60 * 60);
    let (won_a, won_b) = tokio::join!(a.advance_schedule(), b.advance_schedule());
    assert_eq!([won_a.unwrap(), won_b.unwrap()].iter().flatten().count(), 1);
    assert!(
        !b.netmap(laptop.id)
            .await
            .unwrap()
            .peers
            .contains_key(&server.id)
    );
}

async fn posture_reports_move_compliance_and_go_stale(h: Harness) {
    let control = Control::start(&h).await;
    let admin = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let mut laptop = Person::join(&h, &control, "laptop", &[]).await;
    let server = Person::join(&h, &control, "server", &[]).await;
    let mut rule = allow(
        "encrypted laptops",
        Target::Device(laptop.device),
        Target::Device(server.device),
    );
    rule.requires = vec![PostureCheck::DiskEncrypted];
    admin.submit(Change::RuleCreate(rule)).await.unwrap();

    // The node is asked for exactly that check.
    let mut required = laptop.session.posture_required();
    tokio::time::timeout(
        PATIENCE,
        required.wait_for(|required| required.checks == [CheckKind::DiskEncrypted]),
    )
    .await
    .unwrap()
    .unwrap();
    let target = server.device;
    let access = laptop
        .session
        .explain_self(SelfTarget::Device(target))
        .await
        .unwrap();
    assert_eq!(
        access,
        SelfAccess::Unmet {
            checks: vec![PostureCheck::DiskEncrypted],
            schedule: None,
        }
    );

    assert_eq!(
        laptop.session.my_requirements().await.unwrap(),
        vec![PostureCheck::DiskEncrypted]
    );
    assert_eq!(server.session.my_requirements().await.unwrap(), vec![]);

    let report = |encrypted| PostureReport {
        values: vec![
            PostureValue::DiskEncrypted(encrypted),
            PostureValue::Firewall(true),
        ],
        collected_at: 1_797_240_600,
    };
    let revision = h.admin.org().await.unwrap().revision;
    laptop.session.report_posture(report(true)).await.unwrap();
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&target))
        .await;
    assert_eq!(
        laptop.netmap.access.own_posture,
        vec![PostureCheck::DiskEncrypted, PostureCheck::Firewall]
    );
    laptop
        .notice(|notice| matches!(notice, Notice::Access(AccessEvent::PostureOk)).then_some(()))
        .await;
    let moved = h.admin.org().await.unwrap().revision;
    assert_eq!(moved, revision + 1);
    // The same class again moves nothing.
    laptop.session.report_posture(report(true)).await.unwrap();
    let posture = laptop.session.my_posture().await.unwrap();
    assert!(!posture.stale);
    assert_eq!(h.admin.org().await.unwrap().revision, moved);
    // Only admins and the device's owner see a device's posture.
    assert_eq!(
        server
            .call(AdminCall::Posture {
                device: laptop.device
            })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    assert!(admin.session.posture(laptop.device).await.is_ok());
    // Reports are bounded.
    let flooded = PostureReport {
        values: vec![PostureValue::Firewall(true); 6],
        collected_at: 0,
    };
    assert!(matches!(
        h.admin.report_posture(laptop.device, &flooded).await,
        Err(acequia_coordinator::Error::InvalidPosture(_))
    ));
    assert_eq!(
        laptop.session.report_posture(flooded).await.unwrap_err(),
        acequia_session::PostureReportError::TooManyValues
    );

    // A day without reports: the sweep fails every check.
    h.clock.advance(24 * 3_600 + 1);
    let failing = laptop
        .notice(|notice| match notice {
            Notice::Access(AccessEvent::PostureFailing { checks, .. }) => Some(checks),
            _ => None,
        })
        .await;
    assert_eq!(failing, vec![PostureCheck::DiskEncrypted]);
    laptop
        .netmap_until(|netmap| !netmap.peers.contains_key(&target))
        .await;
    assert_eq!(laptop.netmap.access.own_posture, []);
    control.stop().await;
}

async fn exit_nodes_are_advertised_approved_and_used(h: Harness) {
    let control = Control::start(&h).await;
    let mut admin = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let mut exit = Person::join(&h, &control, "exit-fra", &[]).await;
    let mut laptop = Person::join(&h, &control, "laptop", &[]).await;
    exit.session.advertise_exit("fra".to_owned()).await.unwrap();
    let advertised = admin
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::ExitNodeAdvertised { device, region }) => {
                Some((device, region))
            }
            _ => None,
        })
        .await;
    assert_eq!(advertised, (exit.device, "fra".to_owned()));
    // Rules cannot name it before approval.
    let internet = allow(
        "laptop out through fra",
        Target::Device(laptop.device),
        Target::Internet { exit: exit.device },
    );
    assert!(matches!(
        admin
            .submit(Change::RuleCreate(internet.clone()))
            .await
            .unwrap_err(),
        AdminError::Invalid(_)
    ));
    // Members cannot approve.
    assert_eq!(
        laptop
            .submit(Change::ExitNodeApprove {
                device: exit.device,
                approve: true,
            })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    admin
        .submit(Change::ExitNodeApprove {
            device: exit.device,
            approve: true,
        })
        .await
        .unwrap();
    let nodes = admin.session.exit_nodes().await.unwrap();
    assert_eq!(nodes[0].state, ExitState::Approved);
    assert!(nodes[0].online);
    admin.submit(Change::RuleCreate(internet)).await.unwrap();

    let exit_device = exit.device;
    let netmap = laptop
        .netmap_until(|netmap| netmap.access.exits.contains(&exit_device))
        .await;
    assert!(
        netmap.peers.contains_key(&exit_device),
        "exit nodes travel as peers"
    );
    let user = laptop.device;
    exit.netmap_until(|netmap| netmap.access.exit_users.contains(&user))
        .await;
    let explanation = admin
        .session
        .explain_exit(laptop.device, exit.device, None)
        .await
        .unwrap();
    assert_eq!(explanation.verdict, Verdict::Allowed);
    assert_eq!(
        explanation.deciding[0].name.as_deref(),
        Some("laptop out through fra")
    );
    assert_eq!(
        laptop
            .session
            .explain_self(SelfTarget::Exit(exit.device))
            .await
            .unwrap(),
        SelfAccess::Allowed
    );
    // The exit node holds its users as peers (it admits their sessions).
    exit.netmap_until(|netmap| netmap.peers.contains_key(&user))
        .await;
    // The exit node's session ends: network admins hear it once it has
    // been gone for the grace period, and again when it comes back.
    let keypair = exit.keypair.clone();
    let credentials = Credentials::Device {
        device: exit.device,
        org_key: exit.org_key,
    };
    let gone = std::time::Instant::now();
    exit.session.shutdown().await;
    let down = admin
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::ExitNodeDown { device }) => Some(device),
            Notice::Admin(AdminEvent::ExitNodeUp { .. }) => panic!("up before down"),
            _ => None,
        })
        .await;
    assert_eq!(down, exit.device);
    assert!(
        gone.elapsed() >= EXIT_DOWN_AFTER,
        "told before the grace period"
    );
    let (back, _events) = Session::start(control.config(keypair), credentials, None);
    let up = admin
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::ExitNodeUp { device }) => Some(device),
            _ => None,
        })
        .await;
    assert_eq!(up, exit.device);
    back.shutdown().await;
    control.stop().await;
}

async fn explain_and_impact_describe_access(h: Harness) {
    let control = Control::start(&h).await;
    let admin = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let laptop = Person::join(&h, &control, "laptop", &[]).await;
    let server = Person::join(&h, &control, "server", &[]).await;
    let mut rule = allow(
        "ssh",
        Target::Device(laptop.device),
        Target::Device(server.device),
    );
    rule.ports = vec![acequia_core::control::admin::PortRule::Tcp(
        acequia_core::PortRange::single(22),
    )];
    let preview = admin
        .session
        .preview(Change::RuleCreate(rule.clone()), admin.version().await)
        .await
        .unwrap();
    assert_eq!(preview.impact.gain_devices, 1);
    assert_eq!(preview.impact.gained_pairs, 1);
    assert_eq!(preview.impact.connected_losing, 0);
    assert_eq!(preview.summary, "Created rule ssh.");
    assert_eq!(preview.impact.examples.len(), 1);
    assert_eq!(preview.impact.examples[0].from, laptop.device);
    admin
        .submit(Change::RuleCreate(rule.clone()))
        .await
        .unwrap();

    // Validation errors come back per field.
    let mut broken = rule.clone();
    broken.name = String::new();
    broken.who.any_of.clear();
    let AdminError::Invalid(problems) = admin
        .session
        .preview(Change::RuleCreate(broken), admin.version().await)
        .await
        .unwrap_err()
        .refused()
    else {
        panic!("expected problems");
    };
    let fields: Vec<Field> = problems.iter().map(|problem| problem.field).collect();
    assert!(
        fields.contains(&Field::Name) && fields.contains(&Field::Who),
        "{fields:?}"
    );
    // A duplicate name is refused.
    assert!(matches!(
        admin.submit(Change::RuleCreate(rule)).await.unwrap_err(),
        AdminError::Invalid(problems) if problems[0].field == Field::Name
    ));

    let allowed = admin
        .session
        .explain(
            laptop.device,
            server.device,
            Some((Protocol::Tcp, 22)),
            None,
        )
        .await
        .unwrap();
    assert_eq!(allowed.verdict, Verdict::Allowed);
    assert_eq!(allowed.deciding[0].name.as_deref(), Some("ssh"));
    let other_port = admin
        .session
        .explain(
            laptop.device,
            server.device,
            Some((Protocol::Tcp, 80)),
            None,
        )
        .await
        .unwrap();
    assert_eq!(other_port.verdict, Verdict::NoRule);
    assert_eq!(other_port.other_ports.len(), 1);
    let reverse = admin
        .session
        .explain(server.device, laptop.device, None, None)
        .await
        .unwrap();
    assert_eq!(reverse.verdict, Verdict::NoRule);

    // Pickers search the directory.
    let (hits, total) = admin
        .session
        .search("lap".to_owned(), SearchScope::Reaches, 20)
        .await
        .unwrap();
    assert!(total >= 1);
    assert!(
        hits.iter()
            .any(|hit| hit.target == Target::Device(laptop.device))
    );
    let rule = admin
        .session
        .rule(rule_id(&admin, "ssh").await)
        .await
        .unwrap();
    assert_eq!(rule.who_devices, 1);
    assert_eq!(rule.reaches_devices, 1);
    assert_eq!(rule.sentence, "laptop can access server on TCP 22.");
    control.stop().await;
}

async fn notices_reach_sessions_on_other_replicas(h: Harness) {
    let a = Control::start(&h).await;
    let b = Control::start(&h).await;
    a.links_reach(1).await;
    b.links_reach(1).await;
    let author = Person::join(&h, &a, "nico", &[Role::NetworkAdmin]).await;
    let mut other = Person::join(&h, &b, "nora", &[Role::NetworkAdmin]).await;
    let target = Person::join(&h, &a, "server", &[]).await;
    let id = requested(
        &author
            .submit(Change::RuleCreate(allow(
                "cross",
                Target::Device(author.device),
                Target::Device(target.device),
            )))
            .await
            .unwrap(),
    );
    other
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::RequestCreated { id: seen, .. }) if seen == id => Some(()),
            _ => None,
        })
        .await;
    let mut author = author;
    other.session.approve(id).await.unwrap();
    author
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::RequestDecided { id: seen, .. }) if seen == id => Some(()),
            _ => None,
        })
        .await;
    a.stop().await;
    b.stop().await;
}

async fn foreign_ids_and_member_views_reveal_nothing(h: Harness) {
    let control = Control::start(&h).await;
    let owner = Person::join(&h, &control, "olga", &[Role::Owner]).await;
    let member = Person::join(&h, &control, "mia", &[]).await;
    let foreign = foreign_device();
    assert_eq!(
        owner
            .call(AdminCall::Explain {
                from: foreign,
                to: owner.device,
                port: None,
                at: None,
            })
            .await
            .unwrap_err(),
        AdminError::NotFound
    );
    assert_eq!(
        owner
            .call(AdminCall::Posture { device: foreign })
            .await
            .unwrap_err(),
        AdminError::NotFound
    );
    assert_eq!(
        owner
            .submit(Change::ExitNodeApprove {
                device: foreign,
                approve: true,
            })
            .await
            .unwrap_err(),
        AdminError::NotFound
    );
    let foreign_group = GroupId::new(OrgId::from([7; 32]), LocalId::from([1; 16]));
    assert!(matches!(
        owner
            .submit(Change::RuleCreate(allow(
                "foreign",
                Target::Group(foreign_group),
                Target::Device(member.device),
            )))
            .await
            .unwrap_err(),
        AdminError::Invalid(_)
    ));
    // A member asking about a device they cannot reach learns nothing but
    // "no access", whether it exists or not.
    for target in [owner.device, foreign] {
        assert_eq!(
            member
                .session
                .explain_self(SelfTarget::Device(target))
                .await
                .unwrap(),
            SelfAccess::NoAccess
        );
    }
    for call in [
        AdminCall::Users {
            query: String::new(),
            cursor: None,
        },
        AdminCall::Invites,
        AdminCall::ExitNodes,
        AdminCall::Requests {
            mailbox: RequestBox::Mine,
        },
    ] {
        assert_eq!(member.call(call).await.unwrap_err(), AdminError::Forbidden);
    }
    // Queries are bounded.
    assert!(matches!(
        owner
            .call(AdminCall::Users {
                query: "q".repeat(81),
                cursor: None,
            })
            .await
            .unwrap_err(),
        AdminError::Invalid(_)
    ));
    control.stop().await;
}

async fn history_undo_and_restore(h: Harness) {
    let control = Control::start(&h).await;
    let mut admin = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let server = Person::join(&h, &control, "server", &[]).await;
    let Submitted::Applied { version: created } = admin
        .submit(Change::RuleCreate(allow(
            "to server",
            Target::Device(admin.device),
            Target::Device(server.device),
        )))
        .await
        .unwrap()
    else {
        panic!("expected a direct apply");
    };
    let target = server.device;
    admin
        .netmap_until(|netmap| netmap.peers.contains_key(&target))
        .await;
    let Submitted::Applied { version: undone } = admin
        .submit(Change::Undo { version: created })
        .await
        .unwrap()
    else {
        panic!("expected a direct apply");
    };
    admin
        .netmap_until(|netmap| !netmap.peers.contains_key(&target))
        .await;
    let (version, _) = admin.session.version(undone).await.unwrap();
    assert!(
        version.summary.starts_with("Undid version"),
        "{}",
        version.summary
    );
    admin
        .submit(Change::Restore { version: created })
        .await
        .unwrap();
    admin
        .netmap_until(|netmap| netmap.peers.contains_key(&target))
        .await;
    let history = admin
        .session
        .history(None, None, Some(admin.user))
        .await
        .unwrap();
    assert_eq!(history.len(), 3);
    assert!(
        admin
            .session
            .history(None, Some(rule_id(&admin, "to server").await), None)
            .await
            .unwrap()
            .len()
            >= 2
    );
    control.stop().await;
}

async fn approve(
    person: &Person,
    id: acequia_core::ChangeRequestId,
) -> Result<AdminReply, AdminError> {
    person.call(AdminCall::Approve { id }).await
}

/// The refusal inside an admin call error.
trait Refused {
    fn refused(self) -> AdminError;
}

impl Refused for AdminCallError {
    fn refused(self) -> AdminError {
        match self {
            Self::Refused(error) => error,
            other => panic!("not a refusal: {other}"),
        }
    }
}

/// A device redeeming `code` at `control` as `name`: its session, events,
/// id and owner, once it registered.
async fn register(
    control: &Control,
    code: acequia_core::InviteCode,
    name: &str,
) -> (Session, mpsc::Receiver<Event>, DeviceId, UserId) {
    let credentials = Credentials::Invite {
        code,
        name: DeviceName::try_from(name).unwrap(),
        org_key: None,
    };
    let (session, mut events) = Session::start(
        control.config(StaticKeypair::generate().unwrap()),
        credentials,
        None,
    );
    let (device, owner) = until(&mut events, |event| match event {
        Event::Registered(registration) => Some((registration.record.id(), registration.owner)),
        _ => None,
    })
    .await;
    (session, events, device, owner)
}

/// Waits for `approval`; a netmap before it fails the test.
async fn approval(events: &mut mpsc::Receiver<Event>, approval: Approval) {
    until(events, |event| match event {
        Event::Approval(seen) if seen == approval => Some(()),
        Event::Netmap { .. } => panic!("a netmap before {approval:?}"),
        _ => None,
    })
    .await;
}

/// The invitation's code, groups and approval flag.
fn created(reply: AdminReply) -> (acequia_core::InviteCode, Vec<GroupId>, bool) {
    match reply {
        AdminReply::Invite { code, invite, .. } => (code, invite.groups, invite.approval),
        other => panic!("expected an invitation, got {other:?}"),
    }
}

async fn group(person: &Person, name: &str) -> GroupId {
    match person
        .call(AdminCall::GroupCreate {
            name: name.to_owned(),
        })
        .await
        .unwrap()
    {
        AdminReply::Group(group) => group.id,
        other => panic!("expected a group, got {other:?}"),
    }
}

async fn groups_of(person: &Person, user: UserId) -> Vec<GroupId> {
    let AdminReply::Users(users) = person
        .call(AdminCall::Users {
            query: String::new(),
            cursor: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected users");
    };
    users
        .into_iter()
        .find(|found| found.id == user)
        .map(|found| found.groups)
        .unwrap_or_default()
}

fn guest_invite(groups: Vec<GroupId>, approval: bool) -> AdminCall {
    AdminCall::InviteCreate {
        target: InviteTargetSpec::Guest,
        max_uses: Some(1),
        ttl_secs: 3_600,
        groups,
        approval,
    }
}

fn foreign_group() -> GroupId {
    GroupId::new(OrgId::from([7; 32]), LocalId::from([8; 16]))
}

/// An invitation naming groups registers a device that waits: no netmap,
/// no peer anywhere, approvers told; once a people admin approves it, its
/// owner joins the groups and access flows. Groups that hold a role holder
/// are refused to people admins, and the list shows what was named.
async fn invites_name_groups_and_wait_for_approval(h: Harness) {
    let control = Control::start(&h).await;
    let boss = Person::join(&h, &control, "boss", &[Role::Owner]).await;
    let network = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let mut people = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let server = Person::join(&h, &control, "server", &[]).await;
    let devs = group(&people, "devs").await;
    let staff = group(&boss, "staff").await;
    h.admin
        .apply_as_operator(Change::Membership {
            group: staff,
            member: Member::User(boss.user),
            join: true,
        })
        .await
        .unwrap();
    network
        .submit(Change::RuleCreate(allow(
            "devs to server",
            Target::Group(devs),
            Target::Device(server.device),
        )))
        .await
        .unwrap();

    // A people admin hands out only groups without role holders.
    let AdminReply::Groups(listed) = people
        .call(AdminCall::Groups {
            query: String::new(),
            cursor: None,
        })
        .await
        .unwrap()
    else {
        panic!("expected groups");
    };
    let owner_only: Vec<_> = listed
        .iter()
        .filter(|group| group.owner_only)
        .map(|group| group.id)
        .collect();
    assert_eq!(owner_only, vec![staff]);
    assert_eq!(
        people
            .call(guest_invite(vec![staff], true))
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    assert_eq!(
        people
            .call(guest_invite(vec![foreign_group()], true))
            .await
            .unwrap_err(),
        AdminError::NotFound
    );

    let (code, groups, approval_required) =
        created(people.call(guest_invite(vec![devs], true)).await.unwrap());
    assert_eq!(groups, vec![devs]);
    assert!(approval_required);
    let AdminReply::Invites(invites) = people.call(AdminCall::Invites).await.unwrap() else {
        panic!("expected invitations");
    };
    assert!(
        invites
            .iter()
            .any(|listed| listed.groups == vec![devs] && listed.approval),
        "{invites:?}"
    );

    let (_tablet, mut events, device, owner) = register(&control, code, "tablet").await;
    approval(&mut events, Approval::Pending).await;
    let (waiting, name) = people
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::DeviceAwaitingApproval { device, name, .. }) => {
                Some((device, name))
            }
            _ => None,
        })
        .await;
    assert_eq!((waiting, name.as_str()), (device, "tablet"));
    let AdminReply::PendingDevices(pending) = people.call(AdminCall::PendingDevices).await.unwrap()
    else {
        panic!("expected pending devices");
    };
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].device, device);
    assert_eq!(pending[0].groups, vec![devs]);
    assert!(!pending[0].other_approver);
    // Outside the network: no peer, no netmap, no group yet.
    assert!(!server.netmap.peers.contains_key(&device));
    assert!(h.admin.netmap(device).await.is_err());
    assert_eq!(groups_of(&people, owner).await, Vec::<GroupId>::new());
    assert_eq!(
        network
            .call(AdminCall::DeviceApprove { device })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );

    let AdminReply::Device(view) = people
        .call(AdminCall::DeviceApprove { device })
        .await
        .unwrap()
    else {
        panic!("expected the device");
    };
    assert!(!view.pending);
    approval(&mut events, Approval::Approved).await;
    let target = server.device;
    until(&mut events, |event| match event {
        Event::Netmap { netmap, .. } if netmap.peers.contains_key(&target) => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(groups_of(&people, owner).await, vec![devs]);
    assert_eq!(
        people
            .call(AdminCall::DeviceApprove { device })
            .await
            .unwrap_err(),
        AdminError::Invalid(vec![Problem {
            field: Field::Request,
            message: "the device is not waiting for approval".to_owned(),
        }])
    );
    control.stop().await;
}

/// A device of a role holder waits for an owner; an invitation naming
/// groups by a people admin who is not alone in the role needs another
/// approver; a rejected device is revoked and told; groups deleted or no
/// longer the author's to hand out are left out at approval.
async fn approval_needs_reach_and_a_second_person(h: Harness) {
    let control = Control::start(&h).await;
    let boss = Person::join(&h, &control, "boss", &[Role::Owner]).await;
    let network = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let pia = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let devs = group(&pia, "devs").await;
    let temp = group(&pia, "temp").await;
    let later = group(&pia, "later").await;

    // A role holder's device: only an owner approves it.
    let (code, ..) = created(
        boss.call(AdminCall::InviteCreate {
            target: InviteTargetSpec::User(network.user),
            max_uses: Some(1),
            ttl_secs: 3_600,
            groups: Vec::new(),
            approval: true,
        })
        .await
        .unwrap(),
    );
    let (_second, mut events, device, _) = register(&control, code, "nico-2").await;
    approval(&mut events, Approval::Pending).await;
    assert_eq!(
        pia.call(AdminCall::DeviceApprove { device })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    boss.call(AdminCall::DeviceApprove { device })
        .await
        .unwrap();
    approval(&mut events, Approval::Approved).await;
    next_netmap(&mut events).await;

    // A rejected device is revoked and stops for good.
    let (code, ..) = created(pia.call(guest_invite(Vec::new(), true)).await.unwrap());
    let (_rejected, mut events, device, _) = register(&control, code, "intruder").await;
    approval(&mut events, Approval::Pending).await;
    let AdminReply::Device(view) = pia.call(AdminCall::DeviceReject { device }).await.unwrap()
    else {
        panic!("expected the device");
    };
    assert!(view.revoked_at.is_some());
    until(&mut events, |event| match event {
        Event::Stopped(Stop::Rejected(AuthRejection::NotApproved)) => Some(()),
        Event::Netmap { .. } => panic!("a rejected device got a netmap"),
        _ => None,
    })
    .await;
    assert_eq!(
        h.admin
            .authenticate(device, &DevicePublicKey::from([0; 32]))
            .await
            .unwrap(),
        AuthResult::Rejected(AuthRejection::NotApproved)
    );

    // With two people admins, an invitation naming groups needs the other
    // one (or an owner), whatever its author asked for.
    let paz = Person::join(&h, &control, "paz", &[Role::PeopleAdmin]).await;
    let (code, _, approval_required) = created(
        pia.call(guest_invite(vec![devs, temp, later], false))
            .await
            .unwrap(),
    );
    assert!(approval_required);
    let (_guest, mut events, device, owner) = register(&control, code, "guest-laptop").await;
    approval(&mut events, Approval::Pending).await;
    let AdminReply::PendingDevices(pending) = paz.call(AdminCall::PendingDevices).await.unwrap()
    else {
        panic!("expected pending devices");
    };
    assert!(
        pending
            .iter()
            .any(|waiting| waiting.device == device && waiting.other_approver)
    );
    assert_eq!(
        pia.call(AdminCall::DeviceApprove { device })
            .await
            .unwrap_err(),
        AdminError::SelfApproval
    );
    // Meanwhile one group is deleted and another gains a role holder: the
    // author, a people admin, may no longer hand that one out.
    h.admin.delete_group(temp).await.unwrap();
    h.admin
        .apply_as_operator(Change::Membership {
            group: later,
            member: Member::User(boss.user),
            join: true,
        })
        .await
        .unwrap();
    paz.call(AdminCall::DeviceApprove { device }).await.unwrap();
    approval(&mut events, Approval::Approved).await;
    assert_eq!(groups_of(&paz, owner).await, vec![devs]);
    control.stop().await;
}

/// "Conexión bloqueada": owners only, audited, and every node whose owner
/// is not exempt (by role or by name) gets `locked` in its netmap; a role
/// granted later exempts its holder at once.
async fn the_connection_lock_reaches_netmaps(h: Harness) {
    let control = Control::start(&h).await;
    let mut olga = Person::join(&h, &control, "olga", &[Role::Owner]).await;
    let nico = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let mut mia = Person::join(&h, &control, "mia", &[]).await;
    let mut tom = Person::join(&h, &control, "tom", &[]).await;
    assert!(!mia.netmap.access.locked);

    let AdminReply::Settings(current) = olga.call(AdminCall::Settings).await.unwrap() else {
        panic!("settings expected");
    };
    assert_eq!(current.connection_lock, ConnectionLock::default());
    let locked = OrgSettings {
        connection_lock: ConnectionLock {
            enabled: true,
            exempt_roles: vec![Role::NetworkAdmin],
            exempt_users: vec![tom.user],
        },
        ..current.clone()
    };
    // Network admins and members do not change it.
    for person in [&nico, &mia] {
        assert_eq!(
            person
                .call(AdminCall::SettingsSet {
                    settings: locked.clone()
                })
                .await
                .unwrap_err(),
            AdminError::Forbidden
        );
    }
    // Nobody outside the organization is exempt.
    let stranger = UserId::new(OrgId::from([9; 32]), LocalId::from([1; 16]));
    let mut foreign = locked.clone();
    foreign.connection_lock.exempt_users = vec![stranger];
    assert_eq!(
        olga.call(AdminCall::SettingsSet { settings: foreign })
            .await
            .unwrap_err(),
        AdminError::NotFound
    );
    let revision = h.admin.org().await.unwrap().revision;
    let AdminReply::Settings(saved) = olga
        .call(AdminCall::SettingsSet {
            settings: locked.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("settings expected");
    };
    assert_eq!(saved.connection_lock, locked.connection_lock);
    assert_eq!(h.admin.org().await.unwrap().revision, revision + 1);
    // Saving the same lock again moves nothing.
    olga.call(AdminCall::SettingsSet {
        settings: locked.clone(),
    })
    .await
    .unwrap();
    assert_eq!(h.admin.org().await.unwrap().revision, revision + 1);
    let audit = h.admin.audit_log(10).await.unwrap();
    assert!(audit.iter().any(|(_, actor, action, subject)| {
        *actor == olga.user
            && action == "settings.set"
            && subject.contains("connection locked except=network_admin")
    }));

    // Members and owners are held; the exempt role and person are not.
    mia.netmap_until(|netmap| netmap.access.locked).await;
    olga.netmap_until(|netmap| netmap.access.locked).await;
    assert!(!h.admin.netmap(nico.device).await.unwrap().access.locked);
    assert!(!h.admin.netmap(tom.device).await.unwrap().access.locked);

    // A member made a network admin is exempt from then on.
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: mia.user,
            role: Role::NetworkAdmin,
            member: true,
        })
        .await
        .unwrap();
    mia.netmap_until(|netmap| !netmap.access.locked).await;
    // Tom loses his exemption with the list.
    let mut named = locked.clone();
    named.connection_lock.exempt_users.clear();
    olga.call(AdminCall::SettingsSet { settings: named })
        .await
        .unwrap();
    tom.netmap_until(|netmap| netmap.access.locked).await;

    // Turning it off releases everyone.
    olga.call(AdminCall::SettingsSet { settings: current })
        .await
        .unwrap();
    olga.netmap_until(|netmap| !netmap.access.locked).await;
    tom.netmap_until(|netmap| !netmap.access.locked).await;
    control.stop().await;
}

async fn asks(person: &Person, mailbox: AskBox) -> Result<Vec<AskView>, AdminError> {
    match person.call(AdminCall::Asks { mailbox, skip: 0 }).await? {
        AdminReply::Asks(asks) => Ok(asks),
        other => panic!("unexpected reply {other:?}"),
    }
}

async fn ask(person: &Person, subject: AskSubject, note: &str) -> Result<AdminReply, AdminError> {
    person
        .call(AdminCall::Ask {
            subject,
            note: note.to_owned(),
        })
        .await
}

async fn members_ask_and_network_admins_answer(h: Harness) {
    let control = Control::start(&h).await;
    let mut network = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let people = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let auditor = Person::join(&h, &control, "aldo", &[Role::Auditor]).await;
    let mut member = Person::join(&h, &control, "mia", &[]).await;
    let name = acequia_coordinator::model::GroupName::try_from("staff").unwrap();
    let group = h.admin.create_group(name, [].into()).await.unwrap().id;
    h.admin.add_user_to_group(member.user, group).await.unwrap();
    h.admin
        .assign_blocklist(
            group,
            "https://lists.example/a",
            acequia_core::BlocklistFormat::Domains,
            Some([7; 32]),
        )
        .await
        .unwrap();
    let domain = || AskSubject::Domain("games.example".to_owned());

    ask(
        &member,
        AskSubject::Domain(" Games.Example. ".to_owned()),
        "a \n b",
    )
    .await
    .unwrap();
    let (id, author) = network
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::AskCreated {
                id,
                author,
                subject,
            }) => {
                assert_eq!(subject, domain());
                Some((id, author))
            }
            _ => None,
        })
        .await;
    assert_eq!(author, member.user);
    // Asking again while nobody answered is the same ask.
    ask(&member, domain(), "").await.unwrap();
    ask(&member, AskSubject::Device(network.device), "to print")
        .await
        .unwrap();
    assert_eq!(asks(&member, AskBox::Mine).await.unwrap().len(), 2);

    // What cannot be asked for.
    for subject in [
        AskSubject::Device(member.device),
        AskSubject::Domain("not a name".to_owned()),
    ] {
        let refused = ask(&member, subject, "").await;
        assert!(
            matches!(refused, Err(AdminError::Invalid(_))),
            "{refused:?}"
        );
    }
    let unknown = DeviceId::new(member.device.org(), LocalId::from([9; 16]));
    for device in [foreign_device(), unknown] {
        let refused = ask(&member, AskSubject::Device(device), "").await;
        assert_eq!(refused.unwrap_err(), AdminError::NotFound);
    }

    // Who sees them and who answers.
    for (person, sees) in [
        (&network, true),
        (&auditor, true),
        (&people, false),
        (&member, false),
    ] {
        assert_eq!(asks(person, AskBox::Pending).await.is_ok(), sees);
    }
    let answer = |granted, reason: &str| AdminCall::AskAnswer {
        id,
        granted,
        reason: reason.to_owned(),
    };
    for person in [&auditor, &people, &member] {
        let refused = person.call(answer(true, "")).await;
        assert_eq!(refused.unwrap_err(), AdminError::Forbidden);
    }
    let pending = asks(&network, AskBox::Pending).await.unwrap();
    let found = pending.iter().find(|ask| ask.id == id).unwrap();
    assert_eq!(
        (found.device, found.filtered_by.as_slice()),
        (member.device, &[group][..])
    );

    network.call(answer(false, "not at work")).await.unwrap();
    let (granted, reason) = member
        .notice(|notice| match notice {
            Notice::Admin(AdminEvent::AskAnswered {
                granted, reason, ..
            }) => Some((granted, reason)),
            _ => None,
        })
        .await;
    assert_eq!((granted, reason.as_str()), (false, "not at work"));
    assert_eq!(
        network.call(answer(true, "")).await.unwrap_err(),
        AdminError::NotPending(RequestStatus::Rejected)
    );
    let mine = asks(&member, AskBox::Mine).await.unwrap();
    let own = mine.iter().find(|ask| ask.id == id).unwrap();
    assert_eq!((own.state, own.decided_by), (AskState::Refused, None));
    let answered = asks(&network, AskBox::Answered).await.unwrap();
    assert_eq!(answered.len(), 1);
    assert_eq!(answered[0].decided_by, Some(network.user));

    // Answered, so it can be asked again; and a day has a limit.
    for n in 0..ASKS_PER_DAY - 2 {
        ask(&member, AskSubject::Domain(format!("n{n}.example")), "")
            .await
            .unwrap();
    }
    assert_eq!(
        ask(&member, domain(), "").await.unwrap_err(),
        AdminError::Limited
    );
    h.clock.advance(24 * 60 * 60 + 1);
    ask(&member, domain(), "").await.unwrap();
    control.stop().await;
}

async fn scim_view(person: &Person) -> Result<ScimView, AdminError> {
    match person.call(AdminCall::Scim).await? {
        AdminReply::Scim(view) => Ok(view),
        other => panic!("unexpected reply {other:?}"),
    }
}

fn credentials(reply: AdminReply) -> ScimCredentials {
    match reply {
        AdminReply::ScimCredentials(credentials) => credentials,
        other => panic!("unexpected reply {other:?}"),
    }
}

async fn owners_run_the_directory_from_the_app(h: Harness) {
    let control = Control::start(&h).await;
    let owner = Person::join(&h, &control, "olga", &[Role::Owner]).await;
    let network = Person::join(&h, &control, "nico", &[Role::NetworkAdmin]).await;
    let people = Person::join(&h, &control, "pia", &[Role::PeopleAdmin]).await;
    let auditor = Person::join(&h, &control, "aldo", &[Role::Auditor]).await;
    let member = Person::join(&h, &control, "mia", &[]).await;
    let connect = || AdminCall::ScimConnect {
        provider: ScimProvider::Okta,
        on_leave: ScimLeaver::Suspend,
    };
    assert_eq!(scim_view(&owner).await.unwrap().connection, None);
    for person in [&network, &people, &auditor, &member] {
        for call in [
            connect(),
            AdminCall::ScimRotate,
            AdminCall::ScimDisconnect { reactivate: true },
            AdminCall::ScimLink {
                person: LocalId::from([1; 16]),
                same: true,
            },
            AdminCall::ScimMap {
                group: LocalId::from([1; 16]),
                to: ScimMapping::Ignore,
            },
        ] {
            let refused = person.call(call).await;
            assert_eq!(refused.unwrap_err(), AdminError::Forbidden);
        }
    }
    let first = credentials(owner.call(connect()).await.unwrap());
    assert!(
        first
            .token
            .expose()
            .starts_with(acequia_core::SCIM_TOKEN_PREFIX)
    );
    let second = credentials(owner.call(AdminCall::ScimRotate).await.unwrap());
    assert_ne!(first.token, second.token);
    owner
        .call(AdminCall::ScimOnLeave {
            on_leave: ScimLeaver::Revoke,
        })
        .await
        .unwrap();
    let seen = scim_view(&network).await.unwrap().connection.unwrap();
    assert_eq!(
        (seen.state, seen.on_leave),
        (ScimState::Waiting, ScimLeaver::Revoke)
    );
    assert_eq!(scim_view(&member).await.unwrap_err(), AdminError::Forbidden);

    // Its content: whoever administers people, and auditors.
    for (person, reads) in [
        (&owner, true),
        (&people, true),
        (&auditor, true),
        (&network, false),
    ] {
        for call in [
            AdminCall::ScimGroups { skip: 0 },
            AdminCall::ScimEvents { skip: 0 },
            AdminCall::ScimPeople { skip: 0 },
        ] {
            assert_eq!(person.call(call).await.is_ok(), reads);
        }
    }
    let unlinked = owner.call(AdminCall::ScimPeople { skip: 0 }).await.unwrap();
    assert_eq!(unlinked, AdminReply::ScimPeople(Vec::<ScimPerson>::new()));
    let missing = owner
        .call(AdminCall::ScimMap {
            group: LocalId::from([1; 16]),
            to: ScimMapping::Nothing,
        })
        .await;
    assert_eq!(missing.unwrap_err(), AdminError::NotFound);
    owner
        .call(AdminCall::ScimDisconnect { reactivate: false })
        .await
        .unwrap();
    let state = scim_view(&owner).await.unwrap().connection.unwrap().state;
    assert_eq!(state, ScimState::Disconnected);
    // In the owner's name, not the operator's.
    let log = h.admin.audit_log(50).await.unwrap();
    for action in ["scim.connect", "scim.rotate", "scim.disconnect"] {
        let (_, actor, ..) = log.iter().find(|(_, _, done, _)| done == action).unwrap();
        assert_eq!(*actor, owner.user, "{action}");
    }
    control.stop().await;
}
