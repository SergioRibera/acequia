//! What other programs can ask the app to do (`acequia::actions`), on the
//! mock: the manifest and the code agree, each action does what it says, and
//! no secret comes back.
#![cfg(target_os = "linux")]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::future::Future;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::rc::Rc;

use acequia::actions::{Desk, Runner};
use acequia::backend::mock::{MockBackend, MockConfig, Scenario};
use acequia::backend::{
    Backend as _, BackendHandle, Connection, InviteState, Mailbox, Protocol, RuleFilter,
};
use app_actions::{Error, PassedFile};
use serde_json::{Value, json};

const MANIFEST: &str = include_str!("../linux/rs.sergioribera.acequia.json");

/// Keeps what an action copies and opens.
#[derive(Default)]
struct FakeDesk {
    copied: RefCell<Vec<String>>,
    opened: RefCell<Vec<String>>,
    without_clipboard: Cell<bool>,
}

impl Desk for FakeDesk {
    fn copy_secret(&self, text: String) -> Pin<Box<dyn Future<Output = bool>>> {
        let copied = !self.without_clipboard.get();
        if copied {
            self.copied.borrow_mut().push(text);
        }
        Box::pin(std::future::ready(copied))
    }

    fn show(&self, link: String) -> bool {
        self.opened.borrow_mut().push(link);
        true
    }
}

struct App {
    backend: MockBackend,
    desk: Rc<FakeDesk>,
    runner: Runner,
}

impl App {
    fn new(scenario: Scenario) -> Self {
        let config = MockConfig::default().scenario(scenario).as_service();
        let backend = MockBackend::new(config);
        let desk = Rc::new(FakeDesk::default());
        let handle = BackendHandle(Rc::new(backend.clone()));
        let runner = Runner::new(handle, Rc::clone(&desk) as Rc<dyn Desk>);
        Self {
            backend,
            desk,
            runner,
        }
    }

    fn call(&self, action: &str, arguments: Value) -> Result<Value, Error> {
        self.call_with(action, arguments, Vec::new())
    }

    fn call_with(
        &self,
        action: &str,
        arguments: Value,
        files: Vec<PassedFile>,
    ) -> Result<Value, Error> {
        let outcome = pollster::block_on(self.runner.run(action, arguments, files))?;
        assert!(
            outcome.text.is_some_and(|text| !text.is_empty()),
            "{action}"
        );
        let data = outcome
            .data
            .map(|data| serde_json::from_str(&data).unwrap());
        Ok(data.unwrap_or_default())
    }

    /// The first item a listing gives.
    fn first(&self, action: &str, items: &str) -> Value {
        self.call(action, json!({})).unwrap()[items][0].clone()
    }

    /// Arguments for `action` with every property its schema has.
    fn example(&self, action: &str) -> Value {
        let rule = "devs puede acceder a build-servers";
        match action {
            "show-device" | "ping-device" | "explain-my-access" => {
                json!({"device": "Pixel-Sergio"})
            }
            "use-exit-node" => json!({"exit_node": "gw-ba"}),
            "set-local-network" => json!({"allowed": false}),
            "record-blocked-names" => json!({"recording": false}),
            "request-access" => json!({"device": "printer-3f", "note": "A page"}),
            "request-unblock" => json!({"name": "metrics.app.example", "note": "The bank"}),
            "switch-network" => json!({"network": "Hogar"}),
            "rename-network" => json!({"network": "casa.sergio", "name": "Home"}),
            "remove-network" => json!({"network": "Cliente", "leave": true}),
            "create-diagnostics-report" => json!({"include_names": true}),
            "open-screen" => json!({"screen": "dns"}),
            "open-invitation" => json!({"link": self.invitation()}),
            "approve-device" | "reject-device" => json!({"device": "lucia-mbp", "code": "7a21"}),
            "create-invitation" => json!({
                "for": "new-person", "person": "Ana", "groups": ["devs", "qa"],
                "uses": 2, "expires_days": 3, "needs_approval": true,
            }),
            "revoke-invitation" => {
                let invitation = self.first("list-invitations", "invitations");
                json!({"invitation": invitation["invitation"], "for": invitation["for"]})
            }
            "list-people" | "list-groups" | "list-rules" => json!({"query": "devs"}),
            "show-person" | "suspend-person" | "delete-person" => {
                json!({"person": "lucia@acme.example"})
            }
            "restore-person" => json!({"person": "Martín Paz"}),
            "rename-person" => json!({"person": "Lucía Gómez", "name": "Lucía G."}),
            "rename-device" => json!({"device": "nas-casa", "name": "nas"}),
            "revoke-device" | "renew-device" | "show-device-requirements" => {
                json!({"device": "nas-casa"})
            }
            "show-group" | "delete-group" => json!({"group": "qa"}),
            "create-group" => json!({"name": "ventas"}),
            "rename-group" => json!({"group": "qa", "name": "testing"}),
            "add-to-group" => json!({"group": "hogar", "people": ["Lucía Gómez"]}),
            "remove-from-group" => json!({"group": "devs", "people": ["Lucía Gómez"]}),
            "give-role" | "take-role" => json!({"person": "Lucía Gómez", "role": "auditor"}),
            "list-requests" => json!({"answered": false}),
            "answer-request" => {
                let request = self.first("list-requests", "requests");
                json!({
                    "request": request["request"], "person": request["person"],
                    "subject": request["subject"], "granted": false, "reason": "No",
                })
            }
            "show-rule" | "show-history" => json!({"rule": rule}),
            "turn-on-rule" => json!({
                "rule": "hogar puede acceder a nas-casa", "note": "Again",
            }),
            "turn-off-rule" | "delete-rule" => json!({"rule": rule, "note": "Not now"}),
            "create-rule" => rule_parts(),
            "change-rule" => {
                let mut parts = rule_parts();
                parts["rule"] = json!(rule);
                parts
            }
            "explain-access" => json!({"from": "laptop-sergio", "to": "nas-casa", "port": 22}),
            "list-changes" => json!({"box": "to-approve"}),
            "show-change" => {
                json!({"change": self.first("list-changes", "changes")["change"]})
            }
            "approve-change" => self.reviewed(),
            "reject-change" => {
                let mut decision = self.reviewed();
                decision["reason"] = json!("Too wide");
                decision
            }
            "withdraw-change" => {
                self.call("turn-off-rule", json!({"rule": rule})).unwrap();
                let mine = self.call("list-changes", json!({"box": "mine"})).unwrap();
                let change = &mine["changes"][0]["change"];
                self.decision(change)
            }
            "undo-version" | "restore-version" => json!({"version": 15, "note": "Back"}),
            "approve-exit-node" => json!({"exit_node": "exit-mia"}),
            "reject-exit-node" => json!({"exit_node": "exit-fra"}),
            "add-dns-list" => json!({
                "name": "Games", "url": "https://lists.example/games.txt", "format": "domains",
                "reason": "Work hours", "notify": true, "people_may_ask": false,
            }),
            "refresh-dns-list" => json!({"list": "Amenazas"}),
            "delete-dns-list" => json!({"list": "Bloqueos de la oficina"}),
            "create-dns-rule" => json!({
                "name": "No games", "effect": "block", "who": ["group:devs"],
                "who_except": ["person:Lucía Gómez"], "lists": ["Redes sociales"],
                "names": ["games.example"], "block_browser_dns": true, "schedule": hours(),
                "until": "2027-12-31T18:00:00Z", "tell_people": true, "note": "Try it",
            }),
            "turn-on-dns-rule" => json!({"rule": "Prueba de anuncios"}),
            "turn-off-dns-rule" | "delete-dns-rule" => json!({"rule": "Amenazas"}),
            "explain-dns" => json!({"who": "group:devs", "name": "www.facebook.com"}),
            "change-settings" => json!({
                "requirement_report_hours": 48, "change_expiry_days": 3,
                "people_admins_create_tokens": true, "lock_connection": true,
                "lock_exempts_admins": false,
            }),
            "show-analytics" => {
                json!({"dataset": "dns.queries", "range": "day", "group_by": ["time"]})
            }
            "delete-alert" => json!({"alert": "Muchos bloqueos"}),
            "revoke-token" => json!({"token": "terraform-red", "reason": "Leaked"}),
            "turn-on-webhook" => json!({"webhook": "siem"}),
            "turn-off-webhook" | "test-webhook" | "delete-webhook" => {
                json!({"webhook": "rrhh-plataforma"})
            }
            _ => json!({}),
        }
    }

    /// A link to join, as someone would send it.
    fn invitation(&self) -> String {
        self.call(
            "create-invitation",
            json!({"for": "new-person", "person": "Ana"}),
        )
        .unwrap();
        self.desk.copied.borrow_mut().pop().unwrap()
    }

    fn decision(&self, change: &Value) -> Value {
        let shown = self.call("show-change", json!({"change": change})).unwrap();
        json!({"change": shown["change"], "summary": shown["summary"]})
    }

    fn reviewed(&self) -> Value {
        self.decision(&self.first("list-changes", "changes")["change"])
    }
}

fn hours() -> Value {
    json!({"days": ["sat"], "from": "09:00", "to": "18:30", "zone": "America/La_Paz"})
}

fn rule_parts() -> Value {
    json!({
        "name": "devs to the NAS", "description": "Backups", "effect": "allow",
        "who": ["group:devs"], "who_except": ["person:Devon Ruiz"],
        "reaches": ["group:build-servers"], "reaches_except": ["device:dev-runner-01"],
        "ports": ["tcp/22", "udp/1000-2000", "icmp"], "schedule": hours(),
        "requires": ["firewall"], "note": "Agreed",
    })
}

fn file(name: &str, content: &str) -> PassedFile {
    let mut file = tempfile::tempfile().unwrap();
    // Left at the end, as by a client that just wrote it.
    file.write_all(content.as_bytes()).unwrap();
    (
        name.to_owned(),
        "text/plain".to_owned(),
        OwnedFd::from(file).into(),
    )
}

fn actions() -> Vec<Value> {
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    manifest["actions"].as_array().unwrap().clone()
}

/// With the names of its schema and no other one.
#[test]
fn every_action_of_the_manifest_runs_with_every_argument_it_declares() {
    for action in actions() {
        let id = action["id"].as_str().unwrap();
        let app = App::new(Scenario::Admin);
        let arguments = app.example(id);
        let given: BTreeSet<&String> = arguments.as_object().unwrap().keys().collect();
        let mut declared: BTreeSet<&String> = action["input"]["properties"]
            .as_object()
            .into_iter()
            .flat_map(|properties| properties.keys())
            .collect();
        // Given instead of an address, in a test of its own.
        let file = "file".to_owned();
        if id == "add-dns-list" {
            assert!(declared.remove(&file));
        }
        assert_eq!(given, declared, "{id}");
        if let Err(error) = app.call(id, arguments.clone()) {
            panic!("{id}: {error:?}");
        }
        let mut arguments = arguments;
        arguments["other"] = json!(1);
        assert!(
            matches!(app.call(id, arguments), Err(Error::InvalidArguments(_))),
            "{id} takes an argument its schema lacks"
        );
    }
}

#[test]
fn every_action_has_a_title_in_every_language() {
    for action in actions() {
        for key in ["title", "title[es]", "description", "effect"] {
            assert!(action[key].is_string(), "{} lacks {key}", action["id"]);
        }
    }
    let app = App::new(Scenario::Member);
    let missing = app.call("format-disk", json!({}));
    assert!(matches!(missing, Err(Error::NotFound(_))));
}

#[test]
fn the_connection_and_the_exit_node_follow_the_actions() {
    let app = App::new(Scenario::Member);
    let status = || pollster::block_on(app.backend.status()).unwrap();
    app.call("use-exit-node", json!({"exit_node": "gw-ba"}))
        .unwrap();
    assert_eq!(status().exit_node.unwrap().name, "gw-ba");
    app.call("stop-exit-node", json!({})).unwrap();
    assert_eq!(status().exit_node, None);
    app.call("disconnect", json!({})).unwrap();
    assert_eq!(status().connection, Connection::Disconnected);
    app.call("turn-off-dns-filter", json!({})).unwrap();
    let filter = app.call("show-dns-filter", json!({})).unwrap();
    assert_eq!(filter["on"], false);
}

/// What was read of an invitation, a token or a webhook never lets anyone in.
#[test]
fn no_secret_comes_back() {
    let app = App::new(Scenario::Admin);
    let created = app
        .call(
            "create-invitation",
            json!({"for": "person", "person": "Lucía Gómez"}),
        )
        .unwrap();
    let link = app.desk.copied.borrow().last().unwrap().clone();
    let invites = pollster::block_on(app.backend.invites()).unwrap();
    assert_eq!(invites[0].link.as_ref(), Some(&link));
    let shown = [
        created.to_string(),
        app.call("list-invitations", json!({})).unwrap().to_string(),
    ];
    for shown in &shown {
        assert!(
            !shown.contains(&link) && !shown.contains(&invites[0].code),
            "{shown}"
        );
    }
    let shown = app.call("list-webhooks", json!({})).unwrap().to_string();
    for webhook in pollster::block_on(app.backend.webhooks()).unwrap() {
        assert!(!shown.contains(&webhook.url), "{shown}");
    }
}

#[test]
fn an_invitation_asks_for_approval_unless_told_otherwise() {
    let app = App::new(Scenario::Admin);
    for (given, needs) in [(json!({}), true), (json!({"needs_approval": false}), false)] {
        let mut arguments = json!({"for": "guest"});
        arguments
            .as_object_mut()
            .unwrap()
            .extend(given.as_object().unwrap().clone());
        let created = app.call("create-invitation", arguments).unwrap();
        assert_eq!(created["needs_approval"], needs);
    }
}

#[test]
fn an_invitation_nobody_could_read_is_revoked() {
    let app = App::new(Scenario::Admin);
    app.desk.without_clipboard.set(true);
    let created = app.call("create-invitation", json!({"for": "guest"}));
    assert!(matches!(created, Err(Error::Failed(_))));
    let invites = pollster::block_on(app.backend.invites()).unwrap();
    assert_eq!(invites[0].state, InviteState::Revoked);
}

#[test]
fn joining_and_leaving_an_exit_node_are_confirmed_in_the_window() {
    let app = App::new(Scenario::Member);
    let link = App::new(Scenario::Admin).invitation();
    app.call("open-invitation", json!({"link": link})).unwrap();
    assert_eq!(app.desk.opened.take(), [link]);
    let other = app.call("open-invitation", json!({"link": "https://example.org"}));
    assert!(matches!(other, Err(Error::InvalidArguments(_))));

    app.call("use-exit-node", json!({"exit_node": "gw-ba"}))
        .unwrap();
    app.call("switch-network", json!({"network": "Hogar"}))
        .unwrap();
    let networks = pollster::block_on(app.backend.networks()).unwrap();
    let home = networks
        .list
        .iter()
        .find(|network| network.label == "Hogar")
        .unwrap();
    assert_ne!(networks.active.as_ref(), Some(&home.id));
    assert_eq!(
        app.desk.opened.take(),
        [format!("acequia://network/{}", home.id.0)]
    );
}

#[test]
fn a_rule_is_written_and_changed_by_its_parts() {
    let app = App::new(Scenario::SoleAdmin);
    let created = app.call("create-rule", rule_parts()).unwrap();
    assert_eq!(created["applied"], true);
    let shown = app
        .call("show-rule", json!({"rule": "Devs to the NAS"}))
        .unwrap();
    for (part, value) in rule_parts().as_object().unwrap() {
        if part != "note" {
            assert_eq!(&shown[part], value, "{part}");
        }
    }

    let change = json!({"rule": "devs to the NAS", "ports": ["tcp/443"], "schedule": null});
    app.call("change-rule", change).unwrap();
    let rules = app.backend.rules_list(RuleFilter::All, String::new());
    let rules = pollster::block_on(rules).unwrap().rules;
    let rule = rules
        .iter()
        .find(|rule| rule.name == "devs to the NAS")
        .unwrap();
    assert_eq!(
        (rule.ports[0].protocol, rule.ports[0].from),
        (Protocol::Tcp, 443)
    );
    assert_eq!(rule.schedule, None);
    assert_eq!(rule.description, "Backups");
}

#[test]
fn a_change_that_needs_someone_else_says_so() {
    let app = App::new(Scenario::Admin);
    let answer = app.call("create-rule", rule_parts()).unwrap();
    assert_eq!(answer["applied"], false);
    assert!(answer["waits_for"].is_string());
}

/// The broker shows the arguments to whoever allows the action, so they have
/// to say what is approved.
#[test]
fn approving_takes_what_the_person_was_shown() {
    let app = App::new(Scenario::Admin);
    let refused = |action: &str, arguments: Value| {
        let answer = app.call(action, arguments);
        assert!(
            matches!(answer, Err(Error::InvalidArguments(_))),
            "{answer:?}"
        );
    };
    let listed = app.first("list-changes", "changes");
    let mut decision = app.reviewed();
    // Without the revision, which only reading the change gives.
    refused(
        "approve-change",
        json!({"change": listed["change"], "summary": listed["summary"]}),
    );
    let summary = decision["summary"].take();
    decision["summary"] = json!("Something harmless");
    refused("approve-change", decision.clone());
    decision["summary"] = summary;
    app.call("approve-change", decision).unwrap();
    let closed = pollster::block_on(app.backend.requests_list(Mailbox::Closed)).unwrap();
    assert!(
        closed
            .iter()
            .any(|change| change.summary == listed["summary"])
    );

    let request = app.first("list-requests", "requests");
    refused(
        "answer-request",
        json!({
            "request": request["request"], "person": "someone else",
            "subject": request["subject"], "granted": true,
        }),
    );
    // Of another kind.
    refused("show-change", json!({"change": request["request"]}));
    let code = app.call(
        "approve-device",
        json!({"device": "lucia-mbp", "code": "C0D9"}),
    );
    assert!(matches!(code, Err(Error::NotFound(_))));
}

/// The numbers of another process may name something else.
#[test]
fn a_reference_of_an_earlier_process_is_refused() {
    let change = App::new(Scenario::Admin).first("list-changes", "changes");
    let app = App::new(Scenario::Admin);
    let shown = app.call("show-change", json!({"change": change["change"]}));
    assert!(matches!(shown, Err(Error::NotFound(_))), "{shown:?}");
}

#[test]
fn a_block_list_comes_from_a_file() {
    let app = App::new(Scenario::SoleAdmin);
    let list = |name: &str| json!({"name": "Games", "file": name});
    let missing = app.call("add-dns-list", list("games.txt"));
    assert!(matches!(missing, Err(Error::InvalidArguments(_))));
    let passed = vec![file("games.txt", "games.example\nplay.example\n")];
    app.call_with("add-dns-list", list("games.txt"), passed)
        .unwrap();
    let lists = pollster::block_on(app.backend.dns_lists()).unwrap();
    assert!(lists.iter().any(|list| list.spec.name == "Games"));
}

/// A file is given to read, not to write.
#[test]
fn logs_come_as_a_file() {
    let app = App::new(Scenario::Member);
    let outcome = app.runner.run("export-logs", json!({}), Vec::new());
    let (name, _, descriptor) = pollster::block_on(outcome)
        .unwrap()
        .files
        .unwrap()
        .remove(0);
    assert_eq!(name, "acequia.log");
    let mut file = std::fs::File::from(OwnedFd::from(descriptor));
    let logs = pollster::block_on(app.backend.export_logs()).unwrap();
    assert_eq!(std::io::read_to_string(&file).unwrap(), logs);
    assert!(file.write_all(b"x").is_err());
}
