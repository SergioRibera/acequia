//! Rules against their Cedar: emitting random rules and recognising the
//! text gives them back, and what the compiler (and Cedar) decide over the
//! emitted text is what the rules say, evaluated directly on the directory.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions: a panic is the right failure"
)]

use std::collections::BTreeSet;

use acequia_core::{
    DeviceId, GroupId, Id, IdKind, InboundRule, LocalId, OrgId, PortRange, Protocol, Subject,
    UserId,
};
use acequia_policy::rules::{
    Catalog, Effect, PortRule, Rule, RuleEntry, RuleError, RuleId, RuleSet, Selector, ShareId,
    Target, Warning, parse_ports, summarize_change,
};
use acequia_policy::{
    ClientVersion, Compliance, Directory, Policy, PostureCheck, Requirements, Schedule, Timestamp,
};
use proptest::prelude::*;

fn org() -> OrgId {
    OrgId::from([3; 32])
}
/// Monday 2026-12-14 00:00 UTC.
const MONDAY: i64 = 1_797_206_400;

fn id<K: IdKind>(kind: u8, serial: u8) -> Id<K> {
    let mut local = [0; 16];
    local[0] = kind;
    local[1] = serial;
    Id::new(org(), LocalId::from(local))
}

/// A small organization: groups (some nested), users in groups, devices
/// with or without owners and with generated posture.
#[derive(Clone, Debug)]
struct World {
    groups: Vec<Vec<u8>>,
    users: Vec<Vec<u8>>,
    devices: Vec<(Option<u8>, Vec<u8>, u8)>,
}

impl World {
    fn group(&self, n: u8) -> GroupId {
        id(1, n % u8::try_from(self.groups.len()).unwrap())
    }

    fn user(&self, n: u8) -> UserId {
        id(2, n % u8::try_from(self.users.len()).unwrap())
    }

    fn device(&self, n: u8) -> DeviceId {
        id(3, n % u8::try_from(self.devices.len()).unwrap())
    }

    fn directory(&self) -> Directory {
        let mut directory = Directory::default();
        for (at, parents) in self.groups.iter().enumerate() {
            let at = u8::try_from(at).unwrap();
            // Only earlier groups as parents: no cycles.
            let parents = parents
                .iter()
                .filter(|&&parent| at > 0 && parent % at < at)
                .map(|&parent| id(1, parent % at));
            directory.add_group(id(1, at), parents);
        }
        for (at, groups) in self.users.iter().enumerate() {
            let groups = groups.iter().map(|&group| self.group(group));
            directory.add_user(id(2, u8::try_from(at).unwrap()), groups);
        }
        for (at, (owner, groups, posture)) in self.devices.iter().enumerate() {
            let device = id(3, u8::try_from(at).unwrap());
            let groups = groups.iter().map(|&group| self.group(group));
            directory.add_device(device, owner.map(|owner| self.user(owner)), groups);
            directory.set_compliance(device, compliance(*posture));
        }
        directory
    }
}

fn compliance(bits: u8) -> Compliance {
    let mut compliance = Compliance::default();
    if bits & 1 != 0 {
        compliance = compliance.with(PostureCheck::OsCurrent);
    }
    if bits & 2 != 0 {
        compliance = compliance.with(PostureCheck::DiskEncrypted);
    }
    if bits & 4 != 0 {
        compliance = compliance.with(PostureCheck::ClientVersion(ClientVersion::new(1, 4, 0)));
    }
    compliance
}

fn world() -> impl Strategy<Value = World> {
    let picks = || prop::collection::vec(any::<u8>(), 0..3);
    (
        prop::collection::vec(picks(), 1..5),
        prop::collection::vec(picks(), 1..5),
        prop::collection::vec(
            (
                prop::option::weighted(0.8, any::<u8>()),
                picks(),
                any::<u8>(),
            ),
            2..9,
        ),
    )
        .prop_map(|(groups, users, devices)| World {
            groups,
            users,
            devices,
        })
}

/// A rule over `world`, valid by construction.
#[derive(Clone, Debug)]
struct RuleSpec {
    serial: u8,
    name: String,
    description: String,
    block: bool,
    enabled: bool,
    who: Vec<(u8, u8)>,
    except: Vec<(u8, u8)>,
    reaches: Vec<(u8, u8)>,
    ports: Vec<(u8, u16, u16)>,
    schedule: Option<u8>,
    requires: Vec<u8>,
}

fn target(world: &World, (kind, n): (u8, u8), reaches: bool) -> Target {
    match kind % if reaches { 8 } else { 4 } {
        0 => Target::Org(org()),
        1 => Target::Group(world.group(n)),
        2 => Target::User(world.user(n)),
        3 => Target::Device(world.device(n)),
        4 | 5 => Target::OwnDevices,
        6 => Target::Internet {
            exit: world.device(n),
        },
        _ => Target::Shared {
            share: ShareId::new(world.group(n)),
        },
    }
}

fn dedup(targets: impl IntoIterator<Item = Target>) -> Vec<Target> {
    let mut out = Vec::new();
    for target in targets {
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

const SCHEDULES: [&str; 3] = [
    "mon-fri 08:00-20:00 UTC",
    "sat,sun 22:00-06:00 Europe/Madrid",
    "mon,wed,fri 00:00-12:00 America/Argentina/Buenos_Aires",
];

impl RuleSpec {
    fn rule(&self, world: &World) -> Rule {
        let effect = if self.block {
            Effect::Block
        } else {
            Effect::Allow
        };
        let mut reaches = dedup(
            self.reaches
                .iter()
                .map(|&pick| target(world, pick, true))
                .filter(|target| {
                    effect == Effect::Allow || !matches!(target, Target::Internet { .. })
                }),
        );
        if reaches.is_empty() {
            reaches.push(Target::Org(org()));
        }
        let internet = reaches
            .iter()
            .any(|target| matches!(target, Target::Internet { .. }));
        let ports = if self.block || internet {
            Vec::new()
        } else {
            self.ports
                .iter()
                .map(|&(protocol, first, len)| {
                    let first = first.max(1);
                    let range =
                        PortRange::try_from((first, first.saturating_add(len % 100))).unwrap();
                    match protocol % 3 {
                        0 => PortRule::Tcp(range),
                        1 => PortRule::Udp(range),
                        _ => PortRule::Icmp,
                    }
                })
                .collect()
        };
        let requires = if self.block {
            Vec::new()
        } else {
            let checks: BTreeSet<PostureCheck> = self
                .requires
                .iter()
                .map(|&check| match check % 3 {
                    0 => PostureCheck::OsCurrent,
                    1 => PostureCheck::DiskEncrypted,
                    _ => PostureCheck::ClientVersion(ClientVersion::new(1, 4, 0)),
                })
                .collect();
            checks.into_iter().collect()
        };
        Rule {
            id: RuleId::new(org(), LocalId::from([self.serial; 16])),
            name: self.name.clone(),
            description: self.description.clone(),
            effect,
            enabled: self.enabled,
            who: Selector {
                any_of: dedup(self.who.iter().map(|&pick| target(world, pick, false))),
                except: dedup(self.except.iter().map(|&pick| target(world, pick, false))),
            },
            reaches: Selector::any_of(reaches),
            ports,
            schedule: self
                .schedule
                .map(|n| SCHEDULES[usize::from(n) % 3].parse().unwrap()),
            requires,
        }
    }
}

fn rule_spec() -> impl Strategy<Value = RuleSpec> {
    let pick = || (any::<u8>(), any::<u8>());
    (
        (
            any::<u8>(),
            "[a-zA-Z0-9 \"\\\\ñ'-]{1,20}",
            "[a-z \"\\n]{0,30}",
            prop::bool::weighted(0.25),
            prop::bool::weighted(0.85),
        ),
        (
            prop::collection::vec(pick(), 1..4),
            prop::collection::vec(pick(), 0..3),
            prop::collection::vec(pick(), 1..4),
        ),
        (
            prop::collection::vec((any::<u8>(), any::<u16>(), any::<u16>()), 0..4),
            prop::option::weighted(0.3, any::<u8>()),
            prop::collection::vec(any::<u8>(), 0..3),
        ),
    )
        .prop_map(
            |(
                (serial, name, description, block, enabled),
                (who, except, reaches),
                (ports, schedule, requires),
            )| RuleSpec {
                serial,
                name,
                description,
                block,
                enabled,
                who,
                except,
                reaches,
                ports,
                schedule,
                requires,
            },
        )
}

/// Rules with distinct ids.
fn rules(world: &World, specs: &[RuleSpec]) -> Vec<Rule> {
    let mut seen = BTreeSet::new();
    specs
        .iter()
        .filter(|spec| seen.insert(spec.serial))
        .map(|spec| spec.rule(world).normalized())
        .collect()
}

/// What the rules say about `from` reaching `to`, read off the directory
/// directly: `None` when denied, otherwise one rule naming `from` per grant
/// of every allow that matches; for exits, `Some` empty set when allowed.
fn intended(
    rules: &[Rule],
    directory: &Directory,
    from: DeviceId,
    to: DeviceId,
    exit: bool,
    at: Timestamp,
) -> Option<BTreeSet<InboundRule>> {
    let is = |target: &Target, device: DeviceId| match *target {
        Target::Org(of) => of == org() || device.org() == of,
        Target::Group(group) => directory.groups_of(device).contains(&group),
        Target::User(user) => directory.owner(device) == Some(user),
        Target::Device(id) => id == device,
        Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => false,
    };
    let reaches = |target: &Target| match *target {
        Target::OwnDevices => {
            !exit && directory.owner(from).is_some() && directory.owner(from) == directory.owner(to)
        }
        Target::Internet { exit: device } => exit && to == device,
        Target::Shared { share } => !exit && directory.groups_of(to).contains(&share.group()),
        Target::Org(_) | Target::Group(_) | Target::User(_) | Target::Device(_) => {
            !exit && is(target, to)
        }
    };
    let matches = |rule: &Rule| {
        rule.enabled
            && rule
                .schedule
                .as_ref()
                .is_none_or(|schedule| schedule.is_active(at))
            && rule.who.any_of.iter().any(|target| is(target, from))
            && !rule.who.except.iter().any(|target| is(target, from))
            && rule.reaches.any_of.iter().any(reaches)
    };
    if rules
        .iter()
        .any(|rule| rule.effect == Effect::Block && matches(rule))
    {
        return None;
    }
    let compliance = directory.compliance(from);
    let mut grants = BTreeSet::new();
    let mut allowed = false;
    for rule in rules
        .iter()
        .filter(|rule| rule.effect == Effect::Allow && matches(rule))
    {
        let requires = Requirements::try_from_checks(rule.requires.iter().copied()).unwrap();
        if !requires.satisfied_by(&compliance) {
            continue;
        }
        allowed = true;
        if exit {
            continue;
        }
        // Rules mixing internet and other targets grant the others all
        // traffic; ports are empty then.
        let grant: Vec<(Protocol, PortRange)> = if rule.ports.is_empty() {
            vec![(Protocol::Any, PortRange::ALL)]
        } else {
            rule.ports
                .iter()
                .map(|port| match *port {
                    PortRule::Tcp(range) => (Protocol::Tcp, range),
                    PortRule::Udp(range) => (Protocol::Udp, range),
                    PortRule::Icmp => (Protocol::Icmp, PortRange::ALL),
                })
                .collect()
        };
        grants.extend(grant.into_iter().map(|(protocol, ports)| InboundRule {
            from: Subject::Device(from),
            protocol,
            ports,
        }));
    }
    allowed.then_some(grants)
}

fn cedar(rules: &[Rule]) -> String {
    rules.iter().map(Rule::to_cedar).collect()
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    })]

    /// Emitting rules and recognising the text gives the rules back.
    #[test]
    fn rules_round_trip(world in world(), specs in prop::collection::vec(rule_spec(), 1..5)) {
        let rules = rules(&world, &specs);
        let src = cedar(&rules);
        let policy = Policy::parse(&src);
        prop_assert!(policy.is_ok(), "{:?}\n{}", policy.err(), src);
        let set = RuleSet::recognise(&policy.unwrap(), org());
        let expected: Vec<RuleEntry> = rules.iter().cloned().map(RuleEntry::Visual).collect();
        prop_assert_eq!(set.entries(), expected.as_slice(), "\n{}", src);
        prop_assert_eq!(set.to_cedar(), src);
    }

    /// The compiler and Cedar decide over the emitted text exactly what the
    /// rules say, for `connect` and `use_exit`, at a random instant.
    #[test]
    fn emitted_cedar_means_what_the_rules_say(
        world in world(),
        specs in prop::collection::vec(rule_spec(), 1..5),
        minutes in 0i64..7 * 24 * 60,
    ) {
        let rules = rules(&world, &specs);
        let src = cedar(&rules);
        let policy = Policy::parse(&src).unwrap();
        let directory = world.directory();
        let at = Timestamp::from_unix_seconds(MONDAY + minutes * 60);
        let compiler = policy.compiler_at(&directory, at).unwrap();
        let oracle = policy.reference_at(&directory, at).unwrap();
        let devices: Vec<DeviceId> = directory.devices().collect();
        for &from in &devices {
            for &to in devices.iter().filter(|&&to| to != from) {
                let want = intended(&rules, &directory, from, to, false, at);
                prop_assert_eq!(&compiler.allows(from, to).unwrap(), &want, "{:?} -> {:?}\n{}", from, to, src);
                prop_assert_eq!(&oracle.allows(from, to).unwrap(), &want);
                let exit = intended(&rules, &directory, from, to, true, at).is_some();
                prop_assert_eq!(compiler.may_use_exit(from, to).unwrap(), exit, "exit {:?} -> {:?}\n{}", from, to, src);
                prop_assert_eq!(oracle.allows_exit(from, to).unwrap(), exit);
            }
        }
    }
}

struct Nothing;

impl Catalog for Nothing {
    fn contains(&self, _: &Target) -> bool {
        false
    }

    fn is_exit_node(&self, _: DeviceId) -> bool {
        false
    }
}

struct Everything;

impl Catalog for Everything {
    fn contains(&self, _: &Target) -> bool {
        true
    }

    fn is_exit_node(&self, device: DeviceId) -> bool {
        device.local().as_bytes()[1] == 0
    }
}

fn base() -> Rule {
    Rule {
        id: RuleId::new(org(), LocalId::from([1; 16])),
        name: "devs to servers".to_owned(),
        description: String::new(),
        effect: Effect::Allow,
        enabled: true,
        who: Selector::any_of([Target::Group(id(1, 1))]),
        reaches: Selector::any_of([Target::Group(id(1, 2))]),
        ports: vec![PortRule::Tcp(PortRange::single(22))],
        schedule: None,
        requires: Vec::new(),
    }
}

#[test]
fn canonical_cedar_reads_as_the_design_says() {
    let mut rule = base();
    rule.who.except.push(Target::User(id(2, 1)));
    rule.ports
        .push(PortRule::Udp(PortRange::try_from((8000, 8100)).unwrap()));
    rule.reaches.any_of.push(Target::OwnDevices);
    rule.schedule = Some(SCHEDULES[0].parse().unwrap());
    rule.requires = vec![PostureCheck::DiskEncrypted];
    let text = rule.to_cedar();
    // Two targets by two protocols.
    assert_eq!(text.matches("permit (").count(), 4, "{text}");
    assert_eq!(text.matches("@target(\"own-devices\")").count(), 2);
    assert!(text.contains("@schedule(\"mon-fri 08:00-20:00 UTC\")"));
    assert!(text.contains("@requires(\"disk-encrypted\")"));
    assert!(text.contains("@protocol(\"udp\")\n@ports(\"8000-8100\")"));
    assert!(text.contains(" unless { principal in Acequia::User::"));
    assert!(!text.contains("@enabled"));

    let mut exit = base();
    exit.reaches = Selector::any_of([Target::Internet { exit: id(3, 0) }]);
    exit.ports.clear();
    let text = exit.to_cedar();
    assert!(
        text.contains("action == Acequia::Action::\"use_exit\""),
        "{text}"
    );
    assert!(exit.validate(&Everything).is_ok());

    let mut everyone = base();
    everyone.who = Selector::any_of([Target::Org(org())]);
    everyone.effect = Effect::Block;
    everyone.ports.clear();
    let text = everyone.to_cedar();
    assert!(text.contains("forbid (principal, action"), "{text}");
}

#[test]
fn validation_reports_every_problem() {
    let mut rule = base();
    rule.name = String::new();
    rule.who = Selector::any_of([Target::OwnDevices]);
    rule.reaches = Selector::any_of([
        Target::Group(id(1, 2)),
        Target::Group(id(1, 2)),
        Target::Internet { exit: id(3, 9) },
    ]);
    rule.effect = Effect::Block;
    rule.requires = vec![PostureCheck::OsCurrent];
    let errors = rule.validate(&Everything).unwrap_err().errors;
    for expected in [
        RuleError::NameEmpty,
        RuleError::TargetNotAllowed {
            field: acequia_policy::rules::Field::Who,
            target: Target::OwnDevices,
        },
        RuleError::DuplicateTarget {
            field: acequia_policy::rules::Field::Reaches,
            target: Target::Group(id(1, 2)),
        },
        RuleError::InternetOnBlock,
        RuleError::PortsWithInternet,
        RuleError::NotAnExitNode { device: id(3, 9) },
        RuleError::PortsOnBlock,
        RuleError::RequirementsOnBlock,
    ] {
        assert!(errors.contains(&expected), "{expected:?} not in {errors:?}");
    }

    let mut many = base();
    many.who.except = (0..21).map(|n| Target::Device(id(3, n))).collect();
    assert_eq!(
        many.validate(&Everything).unwrap(),
        [Warning::TooManyExceptions { len: 21, max: 20 }]
    );

    let errors = base().validate(&Nothing).unwrap_err().errors;
    assert!(errors.contains(&RuleError::UnknownTarget {
        field: acequia_policy::rules::Field::Who,
        target: Target::Group(id(1, 1)),
    }));
}

#[test]
fn ports_parse_like_the_editor_field() {
    assert_eq!(
        parse_ports(Protocol::Tcp, "22, 8000-8100").unwrap(),
        [
            PortRule::Tcp(PortRange::single(22)),
            PortRule::Tcp(PortRange::try_from((8000, 8100)).unwrap())
        ]
    );
    assert_eq!(
        parse_ports(Protocol::Tcp, "70000"),
        Err(RuleError::PortOutOfRange { port: 70000 })
    );
    assert_eq!(
        parse_ports(Protocol::Udp, "0"),
        Err(RuleError::PortOutOfRange { port: 0 })
    );
    assert_eq!(
        parse_ports(Protocol::Tcp, "8100-8000"),
        Err(RuleError::PortRangeReversed {
            first: 8100,
            last: 8000
        })
    );
    assert_eq!(
        parse_ports(Protocol::Icmp, "22"),
        Err(RuleError::IcmpWithPorts)
    );
    assert_eq!(
        parse_ports(Protocol::Tcp, "ssh"),
        Err(RuleError::MalformedPorts)
    );
}

#[test]
fn hand_written_policies_are_advanced_and_can_be_toggled() {
    let visual = base();
    let src = format!(
        "{}permit (principal, action, resource) when {{ principal in Acequia::Group::\"{}\" }};\n",
        visual.to_cedar(),
        id::<acequia_core::Group>(1, 5)
    );
    let policy = Policy::parse(&src).unwrap();
    let mut set = RuleSet::recognise(&policy, org());
    assert_eq!(set.entries().len(), 2);
    assert_eq!(set.entries()[0], RuleEntry::Visual(visual.clone()));
    let RuleEntry::Advanced(advanced) = &set.entries()[1] else {
        panic!("expected an advanced rule");
    };
    assert_eq!(advanced.id, None);

    let fresh = RuleId::new(org(), LocalId::from([9; 16]));
    set.assign_ids(|| fresh);
    assert!(set.set_enabled(fresh, false));
    let reparsed = RuleSet::recognise(&Policy::parse(&set.to_cedar()).unwrap(), org());
    let RuleEntry::Advanced(advanced) = reparsed.get(fresh).unwrap() else {
        panic!("still advanced");
    };
    assert!(!advanced.enabled);
    // Off policies grant nothing.
    let off = Policy::parse(&set.to_cedar()).unwrap();
    assert!(off.source().contains("@enabled(\"false\")"));

    // Advanced rules are not edited through the editor.
    let mut edited = visual;
    edited.id = fresh;
    edited.name = "other".to_owned();
    let errors = set.validate(&edited, &Everything).unwrap_err().errors;
    assert!(errors.contains(&RuleError::AdvancedReadOnly { id: fresh }));

    // Names are unique ignoring case.
    let mut clash = base();
    clash.id = RuleId::new(org(), LocalId::from([7; 16]));
    clash.name = "DEVS TO SERVERS".to_owned();
    let errors = set.validate(&clash, &Everything).unwrap_err().errors;
    assert!(matches!(errors.as_slice(), [RuleError::NameTaken { .. }]));
}

#[test]
fn summaries_name_the_change() {
    let rule = base();
    let mut off = rule.clone();
    off.enabled = false;
    assert_eq!(
        summarize_change(None, Some(&rule)),
        "Created rule devs to servers."
    );
    assert_eq!(
        summarize_change(Some(&rule), Some(&off)),
        "Turned off rule devs to servers."
    );
    let mut ports = rule.clone();
    ports.ports.push(PortRule::Icmp);
    assert_eq!(
        summarize_change(Some(&rule), Some(&ports)),
        "Edited ports of rule devs to servers."
    );
    let sentence = ports.sentence(|target| format!("{target:?}").chars().take(5).collect());
    assert!(sentence.contains("can access"), "{sentence}");
    assert!(sentence.contains("TCP 22 and ping"), "{sentence}");
}

#[test]
fn schedules_drive_boundaries_and_activity() {
    let mut rule = base();
    rule.schedule = Some(SCHEDULES[0].parse::<Schedule>().unwrap());
    let policy = Policy::parse(&rule.to_cedar()).unwrap();
    let monday_noon = Timestamp::from_unix_seconds(MONDAY + 12 * 3600);
    assert_eq!(
        policy.next_boundary(monday_noon),
        Some(Timestamp::from_unix_seconds(MONDAY + 20 * 3600))
    );
    let mut directory = Directory::default();
    directory.add_group(id(1, 1), []);
    directory.add_group(id(1, 2), []);
    directory.add_device(id(3, 1), None, [id(1, 1)]);
    directory.add_device(id(3, 2), None, [id(1, 2)]);
    let mut compiler = policy.compiler_at(&directory, monday_noon).unwrap();
    assert!(compiler.allows(id(3, 1), id(3, 2)).unwrap().is_some());
    let evening = Timestamp::from_unix_seconds(MONDAY + 21 * 3600);
    let affected = compiler.set_instant(evening);
    assert_eq!(affected.len(), 2);
    assert!(compiler.allows(id(3, 1), id(3, 2)).unwrap().is_none());
    let explanation = compiler.explain(id(3, 1), id(3, 2), None, None).unwrap();
    assert_eq!(explanation.verdict, acequia_policy::Verdict::NotNow);
    let schedule = explanation.unmet[0].schedule.unwrap();
    assert!(!schedule.active);
    assert_eq!(
        schedule.next_change,
        Some(Timestamp::from_unix_seconds(MONDAY + 32 * 3600))
    );
}
