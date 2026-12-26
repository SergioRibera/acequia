//! What anyone can do with their own device: the connection, exit nodes, the
//! DNS filter, saved networks and asking administrators.

use acequia_i18n::t;
use app_actions::Error;
use serde::Deserialize;
use serde_json::json;

use super::find::exact;
use super::{Answer, Kind, Nothing, Runner, view};
use crate::backend::{
    Ask, AskBox, AskState, AskSubject, Connection, IncomingInvite, SwitchOutcome, domain_of, iso,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Device {
    pub(super) device: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExitNode {
    pub(super) exit_node: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LocalNetwork {
    allowed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recording {
    recording: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccessRequest {
    device: String,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UnblockRequest {
    name: String,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Network {
    network: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewNetworkName {
    network: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NetworkToRemove {
    network: String,
    /// Also tells its coordinator, which takes this device out.
    leave: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReportOptions {
    #[serde(default)]
    include_names: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Screen {
    screen: ScreenName,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ScreenName {
    Network,
    ExitNode,
    Dns,
    Networks,
    MyRequests,
    Settings,
    Updates,
    SignInAgain,
    PendingDevices,
    Rules,
    Changes,
    Requests,
    ExitNodes,
    Integrations,
    Directory,
    Analytics,
    Privacy,
}

impl ScreenName {
    /// The link `ui::screens::open_link` opens it with.
    const fn link(self) -> &'static str {
        match self {
            Self::Network => "acequia://network",
            Self::ExitNode => "acequia://exit-node",
            Self::Dns => "acequia://dns",
            Self::Networks => "acequia://networks",
            Self::MyRequests => "acequia://asks/mine",
            Self::Settings => "acequia://settings",
            Self::Updates => "acequia://updates",
            Self::SignInAgain => "acequia://sign-in-again",
            Self::PendingDevices => "acequia://approvals",
            Self::Rules => "acequia://rules",
            Self::Changes => "acequia://requests",
            Self::Requests => "acequia://asks",
            Self::ExitNodes => "acequia://exit-nodes",
            Self::Integrations => "acequia://integrations",
            Self::Directory => "acequia://integrations/scim",
            Self::Analytics => "acequia://analytics",
            Self::Privacy => "acequia://analytics/privacy",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Invitation {
    link: String,
}

const fn state(state: AskState) -> &'static str {
    match state {
        AskState::Pending => "waiting",
        AskState::Granted => "granted",
        AskState::Refused => "refused",
    }
}

impl Runner {
    pub(super) async fn status(&self, _: Nothing) -> Result<Answer, Error> {
        let status = self.backend.status().await?;
        let text = match &status.connection {
            Connection::Connected => t!("app-connected-to", org = status.org),
            Connection::Connecting { .. } => t!("app-connecting").to_owned(),
            Connection::Disconnected => t!("app-disconnected").to_owned(),
            Connection::ServiceDown { .. } => t!("app-service-unavailable").to_owned(),
            Connection::Degraded | Connection::SessionEnded(_) => {
                t!("app-needs-attention").to_owned()
            }
        };
        Ok(Answer::said(text).with(view::status(&status)))
    }

    pub(super) async fn connect(&self, _: Nothing, up: bool) -> Result<Answer, Error> {
        self.backend.set_connected(up).await?;
        Ok(Answer::default())
    }

    pub(super) async fn devices(&self, _: Nothing) -> Result<Answer, Error> {
        let peers = self.backend.peers().await?;
        Ok(Answer::list("devices", &peers, |peer| {
            let text = view::with_path(&peer.name, &peer.path);
            (text, view::peer(peer))
        }))
    }

    pub(super) async fn device(&self, wanted: Device) -> Result<Answer, Error> {
        let peer = self.peer_called(&wanted.device).await?;
        let detail = self.backend.peer(peer.id).await?;
        let mut data = view::peer(&detail.peer);
        data["system"] = json!(detail.os);
        data["dns_name"] = json!(detail.fqdn);
        data["ipv6"] = json!(detail.ipv6);
        data["ipv4"] = json!(detail.ipv4);
        data["last_seen_seconds_ago"] = view::seconds(detail.seen);
        data["may_reach"] = json!(detail.allowed);
        data["ports"] = json!(detail.access.map(|access| access.ports));
        let text = format!("{}: {}, {}", peer.name, detail.fqdn, detail.ipv6);
        Ok(Answer::said(text).with(data))
    }

    pub(super) async fn ping(&self, wanted: Device) -> Result<Answer, Error> {
        let peer = self.peer_called(&wanted.device).await?;
        let took = self.backend.ping(peer.id).await?;
        let text = took.map_or_else(
            || t!("actions-no-answer", device = peer.name),
            |took| format!("{}: {took} ms", peer.name),
        );
        Ok(Answer::said(text).with(json!({"answered": took.is_some(), "round_trip_ms": took})))
    }

    pub(super) async fn explain_mine(&self, wanted: Device) -> Result<Answer, Error> {
        let peer = self.peer_called(&wanted.device).await?;
        let detail = self.backend.peer(peer.id).await?;
        let explained = self.backend.explain_self(peer.id).await?;
        let unmet: Vec<&str> = explained
            .unmet
            .iter()
            .map(|&check| view::check(check))
            .collect();
        Ok(Answer::said(explained.how_to.clone()).with(json!({
            "device": explained.target,
            "may_reach": detail.allowed,
            "unmet_requirements": unmet,
            "how_to_meet_them": explained.how_to,
            "schedule": explained.schedule,
        })))
    }

    pub(super) async fn exit_nodes(&self, _: Nothing) -> Result<Answer, Error> {
        let exits = self.backend.exit_nodes_available().await?;
        let used = self.backend.status().await?.exit_node.map(|exit| exit.id);
        Ok(Answer::list("exit_nodes", &exits, |exit| {
            let data = json!({
                "name": exit.name,
                "region": exit.region,
                "state": view::path_word(&exit.path),
                "in_use": used == Some(exit.id),
            });
            (view::with_path(&exit.name, &exit.path), data)
        }))
    }

    pub(super) async fn use_exit_node(&self, wanted: ExitNode) -> Result<Answer, Error> {
        let exits = self.backend.exit_nodes_available().await?;
        let exit = exact("exit node", &wanted.exit_node, exits, |exit| {
            vec![exit.name.clone()]
        })?;
        self.backend.set_exit_node(Some(exit.id)).await?;
        Ok(Answer::default())
    }

    pub(super) async fn local_network(&self, wanted: LocalNetwork) -> Result<Answer, Error> {
        self.backend.set_local_network(wanted.allowed).await?;
        Ok(Answer::default())
    }

    pub(super) async fn dns_filter(&self, _: Nothing) -> Result<Answer, Error> {
        let dns = self.backend.dns().await?;
        let allowed: Vec<_> = dns
            .allowed
            .iter()
            .map(|name| {
                json!({
                    "name": name.name,
                    "is_list": name.is_list,
                    "until": name.until.map(iso),
                })
            })
            .collect();
        let text = if dns.enabled {
            t!("actions-dns-on", blocked = dns.blocked_day)
        } else {
            t!("actions-dns-off").to_owned()
        };
        let data = json!({
            "on": dns.enabled,
            "kept_on_by_organization": dns.kept_on.is_some(),
            "lists": dns.lists,
            "blocked_last_day": dns.blocked_day,
            "blocked": dns.blocked,
            "queries": dns.queries,
            "recording_blocked_names": dns.history.map(|history| history.recording),
            "allowed_for_you": allowed,
        });
        Ok(Answer::said(text).with(data))
    }

    pub(super) async fn turn_dns_filter(&self, _: Nothing, on: bool) -> Result<Answer, Error> {
        self.backend.set_dns_enabled(on).await?;
        Ok(Answer::default())
    }

    pub(super) async fn blocked_names(&self, _: Nothing) -> Result<Answer, Error> {
        let history = self.backend.dns_history().await?;
        Ok(Answer::list("names", &history.names, |name| {
            (name.domain.clone(), view::blocked(name))
        }))
    }

    pub(super) async fn record_blocked(&self, wanted: Recording) -> Result<Answer, Error> {
        self.backend
            .set_dns_history_recording(wanted.recording)
            .await?;
        Ok(Answer::default())
    }

    pub(super) async fn request_access(&self, wanted: AccessRequest) -> Result<Answer, Error> {
        let peer = self.peer_called(&wanted.device).await?;
        self.backend.request_access(peer.id, wanted.note).await?;
        Ok(Answer::default())
    }

    pub(super) async fn request_unblock(&self, wanted: UnblockRequest) -> Result<Answer, Error> {
        let name = domain_of(&wanted.name)
            .ok_or_else(|| Error::InvalidArguments(format!("'{}' is not a name", wanted.name)))?;
        self.backend.request_unblock(name, wanted.note).await?;
        Ok(Answer::default())
    }

    pub(super) async fn my_asks(&self, _: Nothing) -> Result<Answer, Error> {
        let page = self.backend.asks(AskBox::Mine, 0).await?;
        Ok(self.ask_list(&page.items).more(page.more))
    }

    pub(super) fn ask_list(&self, asks: &[Ask]) -> Answer {
        Answer::list("requests", asks, |ask| {
            let what = match &ask.subject {
                AskSubject::Device(_) => "device",
                AskSubject::Domain(_) => "name",
            };
            let author = ask.author.label();
            let subject = ask.subject.name();
            let data = json!({
                "request": self.reference(Kind::Request, ask.id.0, None),
                "person": author,
                "from_device": ask.from,
                "asks_for": what,
                "subject": subject,
                "note": ask.note,
                "seconds_ago": ask.when.0,
                "state": state(ask.state),
                "answered_by": ask.decided_by,
                "answer": ask.reason,
            });
            (format!("{author}: {subject}"), data)
        })
    }

    pub(super) async fn account(&self, _: Nothing) -> Result<Answer, Error> {
        let account = self.backend.account().await?;
        let text = account
            .email
            .clone()
            .unwrap_or_else(|| account.name.clone());
        Ok(Answer::said(text).with(json!({
            "name": account.name,
            "email": account.email,
            "signs_in_with": account.provider,
            "guest": account.guest,
            "devices": account.devices,
        })))
    }

    pub(super) async fn my_devices(&self, _: Nothing) -> Result<Answer, Error> {
        let devices = self.backend.my_devices().await?;
        Ok(Answer::list("devices", &devices, super::admin::owned))
    }

    pub(super) async fn requirements(&self, _: Nothing) -> Result<Answer, Error> {
        let checks = self.backend.device_checks().await?;
        Ok(Answer::list("requirements", &checks, |item| {
            let data = json!({
                "requirement": view::check(item.check),
                "met": item.meets,
                "required": item.required,
                "detail": item.detail,
                "how_to_meet_it": item.fails().then(|| item.check.how_to()),
            });
            let mark = if item.fails() { "[ ]" } else { "[x]" };
            (format!("{mark} {}", item.check.label()), data)
        }))
    }

    pub(super) async fn networks(&self, _: Nothing) -> Result<Answer, Error> {
        let networks = self.backend.networks().await?;
        Ok(Answer::list("networks", &networks.list, |network| {
            let active = networks.active.as_ref() == Some(&network.id);
            let data = json!({
                "name": network.label,
                "domain": network.domain,
                "account": network.account,
                "device": network.device,
                "active": active,
                "ready": network.state.ready(),
                "needs_attention": network.attention,
            });
            (format!("{} ({})", network.label, network.domain), data)
        }))
    }

    pub(super) async fn switch_network(&self, wanted: Network) -> Result<Answer, Error> {
        let network = self.network_called(&wanted.network).await?;
        match self
            .backend
            .switch_network(network.id.clone(), false)
            .await?
        {
            SwitchOutcome::Started => Ok(Answer::default().with(json!({"switching": true}))),
            // Traffic would leave outside the exit node: the app explains it
            // and asks.
            SwitchOutcome::Confirm(_) => self.show(format!("acequia://network/{}", network.id.0)),
        }
    }

    pub(super) async fn rename_network(&self, wanted: NewNetworkName) -> Result<Answer, Error> {
        let network = self.network_called(&wanted.network).await?;
        self.backend.rename_network(network.id, wanted.name).await?;
        Ok(Answer::default())
    }

    pub(super) async fn remove_network(&self, wanted: NetworkToRemove) -> Result<Answer, Error> {
        let network = self.network_called(&wanted.network).await?;
        self.backend
            .remove_network(network.id, wanted.leave)
            .await?;
        Ok(Answer::default())
    }

    pub(super) async fn diagnostics(&self, _: Nothing) -> Result<Answer, Error> {
        let found = self.backend.diagnostics().await?;
        let text = format!("{}\n{}", found.service, found.coordinator);
        Ok(Answer::said(text).with(json!({
            "service": found.service,
            "service_ok": found.service_ok,
            "coordinator": found.coordinator,
            "nat": found.nat,
            "last_error": found.last_error,
            "interface": found.interface,
        })))
    }

    pub(super) async fn logs(&self, _: Nothing) -> Result<Answer, Error> {
        let logs = self.backend.export_logs().await?;
        text_file("acequia.log", &logs)
    }

    pub(super) async fn report(&self, wanted: ReportOptions) -> Result<Answer, Error> {
        let report = self
            .backend
            .diagnostics_report(wanted.include_names)
            .await?;
        text_file("acequia-diagnostics.txt", &report.to_text())
    }

    pub(super) async fn updates(&self, _: Nothing) -> Result<Answer, Error> {
        let updates = self.backend.check_updates().await?;
        let available = updates.available.as_ref();
        let text = available.map_or_else(
            || updates.current.clone(),
            |update| format!("{} -> {}", updates.current, update.version),
        );
        Ok(Answer::said(text).with(json!({
            "current": updates.current,
            "available": available.map(|update| &update.version),
            "page": available.map(|update| &update.page),
        })))
    }

    pub(super) fn open_screen(&self, wanted: &Screen) -> Result<Answer, Error> {
        self.show(wanted.screen.link().to_owned())
    }

    /// The app shows which network it is and asks before it joins.
    pub(super) fn open_invitation(&self, wanted: &Invitation) -> Result<Answer, Error> {
        let invite = IncomingInvite::from_uri(wanted.link.trim().to_owned(), None)
            .ok_or_else(|| Error::InvalidArguments("that is not an invitation link".to_owned()))?;
        self.show(invite.link)
    }

    fn show(&self, link: String) -> Result<Answer, Error> {
        if self.desk.show(link) {
            Ok(Answer::said(t!("actions-in-the-app")))
        } else {
            Err(Error::Failed(t!("actions-closing").to_owned()))
        }
    }
}

fn text_file(name: &str, text: &str) -> Result<Answer, Error> {
    Answer::file(name, "text/plain", text).map_err(|error| Error::Failed(error.to_string()))
}
