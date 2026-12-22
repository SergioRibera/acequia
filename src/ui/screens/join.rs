//! Joining with an invite link (design/invites.md, page 08): J01 to J06,
//! E01 to E08 and the phone boards MJ01 to MJ05.
//!
//! The flow sits above everything else (onboarding or the tabs): a link
//! can arrive at any time, from the OS, a QR code or the clipboard.
//! Nothing is sent before the person taps "Unirme" on J01; reading a link
//! never contacts its coordinator.

use acequia_i18n::t;
use freya::prelude::*;

use super::page;
use crate::backend::{
    BackendError, Enrollment, InviteInfo, InviteMembership, JoinProblem, PinnedKey,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Btn, DetailRow, DetailValue, NavRow, Snack, Spinner, StackHeader, TextField, line,
    rows, stack_bar, text,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, detach, use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// Length of an invite code without `aq-` and dashes: 8 groups of 8.
const CODE_DIGITS: usize = 64;

/// A link the person is looking at, with what it joins.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Invitation {
    /// The link as received (a secret: never shown whole or logged).
    pub link: String,
    pub info: InviteInfo,
    /// The network active when the link was opened (label, domain): the
    /// new one is added next to it (E05, N15, N16).
    pub previous: Option<(String, String)>,
    /// Switch to the new network once it is saved ("Agregar y cambiar").
    pub activate: bool,
}

impl Invitation {
    /// The organization as the link names it, or its domain.
    #[must_use]
    pub fn org(&self) -> String {
        self.info
            .name
            .clone()
            .unwrap_or_else(|| self.info.domain.clone())
    }

    /// The first coordinator's host, as J01 shows it.
    fn coordinator(&self) -> String {
        self.info
            .coordinators
            .first()
            .map(|c| c.trim_end_matches(":7447").to_owned())
            .unwrap_or_default()
    }
}

/// One screen of the join flow.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum JoinStep {
    /// J05 / J06 (MJ05 on phones): paste a link or a code, or scan.
    Paste,
    /// Reading the link (nothing is sent anywhere).
    Opening(String),
    /// J01 (MJ01, D11 in dark).
    Confirm(Invitation),
    /// J02: the device name.
    Name(Invitation),
    /// MJ03: why the VPN permission comes next.
    Permission(Invitation, String),
    /// J03; `true` once the coordinator registered the device and the
    /// network is being set up.
    Connecting(Invitation, String, bool),
    /// J04 (MJ04).
    Done(Invitation),
    /// N15 / MN06 (switched to the new network) or N16 (saved, the
    /// active one stays).
    Added(Invitation),
    /// E01 to E08; the invitation when it was read.
    Failed(Option<Invitation>, JoinProblem),
}

/// Starts the flow on `link` (a deep link, a scan or a paste).
pub fn open(store: Store, link: String) {
    let mut join = store.join;
    join.set(vec![JoinStep::Opening(link)]);
}

/// Starts the flow on the paste screen (J05).
pub fn paste(store: Store) {
    let mut join = store.join;
    join.set(vec![JoinStep::Paste]);
}

fn push(store: Store, step: JoinStep) {
    let mut join = store.join;
    join.write().push(step);
}

/// Replaces the current screen (results of reading or joining).
fn replace(store: Store, step: JoinStep) {
    let mut join = store.join;
    let mut steps = join.write();
    steps.pop();
    steps.push(step);
}

fn back(store: Store) -> Action {
    let mut join = store.join;
    Action::new(move || {
        join.write().pop();
    })
}

fn close(store: Store) -> Action {
    let mut join = store.join;
    Action::new(move || join.set(Vec::new()))
}

/// The flow's current screen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct JoinFlow;

impl Component for JoinFlow {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let step = store.join.read().last().cloned();
        match step {
            None | Some(JoinStep::Paste) => PasteInvite.into_element(),
            Some(JoinStep::Opening(link)) => Opening { link }.into_element(),
            Some(JoinStep::Confirm(invite)) => Confirm { invite }.into_element(),
            Some(JoinStep::Name(invite)) => DeviceName { invite }.into_element(),
            Some(JoinStep::Permission(invite, name)) => Permission { invite, name }.into_element(),
            Some(JoinStep::Connecting(invite, name, registered)) => Connecting {
                invite,
                name,
                registered,
            }
            .into_element(),
            Some(JoinStep::Done(invite)) => Done { invite }.into_element(),
            Some(JoinStep::Added(invite)) => Added { invite }.into_element(),
            Some(JoinStep::Failed(invite, problem)) => Failed { invite, problem }.into_element(),
        }
    }
}

/// Reads the link without contacting anyone, then shows J01 or the
/// error it already tells (damaged, newer, this or another network).
#[derive(Clone, PartialEq, Eq)]
struct Opening {
    link: String,
}

impl Component for Opening {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let link = self.link.clone();
        use_hook(move || {
            let future = backend.inspect_invite(link.clone());
            spawn(async move {
                let step = match future.await {
                    Ok(info) => {
                        let previous =
                            store.networks.peek().as_ref().and_then(|n| {
                                n.active().map(|a| (a.label.clone(), a.domain.clone()))
                            });
                        let invite = Invitation {
                            link,
                            info,
                            previous,
                            activate: true,
                        };
                        match invite.info.membership.clone() {
                            InviteMembership::None => JoinStep::Confirm(invite),
                            InviteMembership::Registering => {
                                store.snack(Snack::info(
                                    "join",
                                    t!("join-this-device-is-already-registering-in"),
                                ));
                                close(store).call();
                                return;
                            }
                            InviteMembership::Member { device } => JoinStep::Failed(
                                Some(invite),
                                JoinProblem::AlreadyMember { device },
                            ),
                            InviteMembership::Other { domain } => {
                                JoinStep::Failed(Some(invite), JoinProblem::OtherNetwork { domain })
                            }
                            InviteMembership::TooMany { .. } => {
                                close(store).call();
                                super::networks::hold_for_limit(
                                    store,
                                    invite.link.clone(),
                                    invite.org(),
                                );
                                return;
                            }
                        }
                    }
                    Err(BackendError::Join(problem)) => JoinStep::Failed(None, problem),
                    Err(e) => {
                        store.snack(Snack::error("join", t!("join-couldn-t-read-link", e = e)));
                        JoinStep::Paste
                    }
                };
                replace(store, step);
            });
        });
        page(
            StackHeader::closing(t!("join-join-with-invitation"), close(store)),
            vec![
                rect()
                    .width(Size::fill())
                    .padding((48., 0., 0., 0.))
                    .center()
                    .spacing(12.)
                    .child(Spinner::new(24., p.focus))
                    .child(line(t!("join-reading-invitation"), 14., 500, p.ink_muted))
                    .into_element(),
            ],
            None,
        )
    }
}

/// J05 / J06 / MJ05: paste a link or an `aq-` code, or scan a QR code.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PasteInvite;

/// What the paste field holds.
enum Pasted {
    Empty,
    /// An `aq-` code with groups missing (J06).
    Incomplete,
    /// An `aq-` code that fails its checksum.
    Mistyped,
    /// A whole `aq-` code: joining goes through the coordinator address.
    Code(String),
    /// Anything else is read as a link.
    Link(String),
}

fn classify(input: &str) -> Pasted {
    let text = input.trim();
    if text.is_empty() {
        return Pasted::Empty;
    }
    let is_code = text
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aq-"));
    if !is_code {
        return Pasted::Link(text.to_owned());
    }
    let digits = text
        .chars()
        .skip(3)
        .filter(char::is_ascii_alphanumeric)
        .count();
    if digits < CODE_DIGITS {
        return Pasted::Incomplete;
    }
    match text.parse::<acequia_core::InviteCode>() {
        Ok(code) => Pasted::Code(code.to_string()),
        Err(_) => Pasted::Mistyped,
    }
}

impl Component for PasteInvite {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let platform = use_platform();
        let value = use_state(String::new);
        let mut error = use_state(|| None::<String>);
        let mut scanning = use_state(|| false);
        let submit = move || match classify(&value.read()) {
            Pasted::Empty => {}
            Pasted::Incomplete => error.set(Some(t!("join-code-is-missing-parts-copy-all").into())),
            Pasted::Mistyped => error.set(Some(t!("join-code-has-error-copy-it-again").into())),
            Pasted::Code(code) => {
                // A bare code pins nothing: the coordinator address comes
                // first (O2), then the code is redeemed (design 5).
                let mut draft = store.draft;
                draft.write().pending_invite = Some(code);
                close(store).call();
                let mut nav = store.nav;
                nav.write().push_onboarding(Route::JoinAddress);
            }
            Pasted::Link(link) => {
                error.set(None);
                push(store, JoinStep::Opening(link));
            }
        };
        let submit_button = submit;
        let paste_platform = platform.clone();
        let mut value_paste = value;
        let on_paste = move || {
            let pasted = paste_platform.paste();
            spawn(async move {
                if let Some(text) = pasted.await {
                    value_paste.set(text.trim().to_owned());
                    error.set(None);
                }
            });
        };
        let on_scan = move || {
            let future = platform.scan_invite();
            scanning.set(true);
            spawn(async move {
                let result = future.await;
                scanning.set(false);
                match result {
                    Ok(Some(invite)) => push(store, JoinStep::Opening(invite.link)),
                    Ok(None) => {}
                    Err(problem) => store.snack(Snack::error(
                        "scan",
                        t!("join-couldn-t-scan", problem = problem),
                    )),
                }
            });
        };
        let actions = rect()
            .horizontal()
            .spacing(8.)
            .child(
                Btn::new(t!("join-paste"))
                    .secondary()
                    .small()
                    .icon(IconName::Paste)
                    .on_press(on_paste),
            )
            .maybe(phone, |r| {
                r.child(
                    Btn::new(t!("join-scan-qr"))
                        .secondary()
                        .small()
                        .icon(IconName::Scan)
                        .loading(*scanning.read())
                        .on_press(on_scan),
                )
            });
        let address = NavRow::new(IconName::Globe, t!("join-connect-by-coordinator-address"))
            .on_press(move || {
                close(store).call();
                let mut nav = store.nav;
                nav.write().push_onboarding(Route::JoinAddress);
            });
        let body = vec![
            text(
                t!("join-paste-link-or-code"),
                if phone { 20. } else { 16. },
                600,
                p.ink,
            )
            .into_element(),
            TextField::new(value)
                .label(t!("join-invitation-link-or-code"))
                .placeholder("https://join.acequia.dev/invite#v=1&n=")
                .helper(t!("join-full-link-works-or-aq-code"))
                .error(error.read().clone())
                .mono()
                .auto_focus()
                .on_submit(submit)
                .into_element(),
            actions.into_element(),
            rect()
                .width(Size::fill())
                .spacing(8.)
                .padding((2., 0., 0., 0.))
                .child(caps(t!("join-no-invitation"), p))
                .child(rows(p, vec![address.into_element()]))
                .into_element(),
        ];
        page(
            StackHeader::new(t!("join-join-with-invitation"), close(store)),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("join-continue"))
                            .fill()
                            .enabled(!value.read().trim().is_empty())
                            .on_press(submit_button)
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// Section label of the flow ("QUÉ SIGNIFICA UNIRTE").
fn caps(title: &str, p: Palette) -> Label {
    line(title.to_owned(), 11., 600, p.ink_subtle)
}

/// One line of "what joining means": an icon and a sentence.
fn meaning(icon: IconName, body: String, size: f32, p: Palette) -> Element {
    rect()
        .horizontal()
        .content(Content::flex())
        .spacing(10.)
        .width(Size::fill())
        .child(Icon::new(icon, 16., p.accent))
        .child(text(body, size, 400, p.ink_muted).width(Size::flex(1.)))
        .into_element()
}

/// A tinted note with an icon (trust note, approval notice).
fn note(icon: IconName, body: &str, fill: Color, ink: Color) -> Element {
    rect()
        .horizontal()
        .content(Content::flex())
        .spacing(8.)
        .width(Size::fill())
        .padding((10., 12., 10., 12.))
        .corner_radius(10.)
        .background(fill)
        .child(Icon::new(icon, 16., ink))
        .child(text(body.to_owned(), 12., 400, ink).width(Size::flex(1.)))
        .into_element()
}

/// J01 / MJ01 / D11: what the link joins, confirmed before anything is
/// sent. The domain and coordinator lead; the name is only the link's
/// claim.
#[derive(Clone, PartialEq, Eq)]
struct Confirm {
    invite: Invitation,
}

impl Component for Confirm {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let invite = self.invite.clone();
        let org = invite.org();
        let row_height = if phone { 52. } else { 42. };
        let body_size = if phone { 15. } else { 13. };
        let identity = rect()
            .horizontal()
            .cross_align(Alignment::center())
            .spacing(12.)
            .child(
                rect()
                    .width(Size::px(48.))
                    .height(Size::px(48.))
                    .corner_radius(12.)
                    .background(p.accent_subtle)
                    .center()
                    .child(Icon::new(IconName::Building, 24., p.accent_ink)),
            )
            .child(
                rect()
                    .spacing(2.)
                    .child(line(org.clone(), if phone { 22. } else { 20. }, 600, p.ink))
                    .child(line(invite.info.domain.clone(), 13., 400, p.ink_muted)),
            );
        let details = rows(
            p,
            vec![
                DetailRow::text(t!("join-coordinator"), invite.coordinator())
                    .height(row_height)
                    .into_element(),
                DetailRow::mono(
                    t!("join-coordinator-fingerprint"),
                    invite.info.coordinator_fingerprint.clone(),
                )
                .height(row_height)
                .into_element(),
                DetailRow::mono(t!("join-invitation"), invite.info.invite.clone())
                    .height(row_height)
                    .into_element(),
            ],
        );
        let what = rect()
            .width(Size::fill())
            .spacing(10.)
            .child(caps(t!("join-what-joining-means"), p))
            .child(meaning(
                IconName::Network,
                t!("join-this-device-gets-address-on-network", org = org),
                body_size,
                p,
            ))
            .child(meaning(
                IconName::Eye,
                t!("join-whoever-runs-sees-this-device-s", org = org),
                body_size,
                p,
            ))
            .child(meaning(
                IconName::Globe,
                t!("join-your-internet-traffic-doesn-t-change").into(),
                body_size,
                p,
            ));
        let next = invite;
        page(
            StackHeader::closing(t!("join-join-network"), close(store)),
            vec![
                identity.into_element(),
                details.into_element(),
                what.into_element(),
                note(
                    IconName::ShieldAlert,
                    t!("join-join-only-if-you-were-expecting"),
                    p.warning_subtle,
                    p.warning,
                ),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("join-join", org = org))
                            .fill()
                            .on_press(move || push(store, JoinStep::Name(next.clone())))
                            .into_element(),
                        Btn::new(t!("join-don-t-join"))
                            .ghost()
                            .fill()
                            .on_press(move || close(store).call())
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// Registers the device and follows the result.
fn start_join(
    store: Store,
    backend: &crate::backend::BackendHandle,
    invite: Invitation,
    name: String,
) {
    // A second press before J03 replaces the button (a double tap) would
    // send the invitation twice and the second would be refused as used.
    if store
        .join
        .peek()
        .iter()
        .any(|step| matches!(step, JoinStep::Connecting(..)))
    {
        return;
    }
    push(
        store,
        JoinStep::Connecting(invite.clone(), name.clone(), false),
    );
    let future = backend.join(invite.link.clone(), name.clone(), invite.activate);
    // J02 (whose button started this) is replaced by J03 right away.
    detach(async move {
        match future.await {
            // Another network stays active or a switch follows: N15, N16.
            Ok(Enrollment::Enrolled) if invite.previous.is_some() => {
                replace(store, JoinStep::Added(invite));
            }
            Ok(Enrollment::Enrolled) => replace(store, JoinStep::Connecting(invite, name, true)),
            // Waiting for approval (O6) and the rest are the root's screens.
            Ok(_) => close(store).call(),
            Err(BackendError::Join(JoinProblem::TooManyNetworks { .. })) => {
                close(store).call();
                super::networks::hold_for_limit(store, invite.link.clone(), invite.org());
            }
            Err(BackendError::Join(problem)) => {
                replace(store, JoinStep::Failed(Some(invite), problem));
            }
            Err(e) => {
                back(store).call();
                store.snack(Snack::error("join", t!("join-couldn-t-join", e = e)));
            }
        }
    });
}

/// J02: the name this device gets in the network.
#[derive(Clone, PartialEq, Eq)]
struct DeviceName {
    invite: Invitation,
}

impl Component for DeviceName {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let name = use_state(move || {
            store
                .status
                .peek()
                .as_ref()
                .map(|s| s.device.clone())
                .filter(|device| !device.is_empty())
                .or_else(|| platform.device_name())
                .unwrap_or_default()
        });
        let invite = self.invite.clone();
        let org = invite.org();
        let submit = move || {
            let chosen = name.read().trim().to_owned();
            if phone {
                push(store, JoinStep::Permission(invite.clone(), chosen));
            } else {
                start_join(store, &backend, invite.clone(), chosen);
            }
        };
        let submit_button = submit.clone();
        page(
            StackHeader::new(t!("join-join-2", org = org), back(store)),
            vec![
                rect().height(Size::px(4.)).into_element(),
                text(t!("join-what-this-device-is-called"), 16., 600, p.ink).into_element(),
                TextField::new(name)
                    .label(t!("join-device-name"))
                    .placeholder(t!("join-system-s-name"))
                    .helper(t!("join-this-is-how-others-in-see", org = org))
                    .auto_focus()
                    .on_submit(submit)
                    .into_element(),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new(if phone {
                            t!("join-continue")
                        } else {
                            t!("join-join-3")
                        })
                        .fill()
                        .on_press(submit_button)
                        .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// MJ03: what the VPN permission is for, before the system asks.
#[derive(Clone, PartialEq, Eq)]
struct Permission {
    invite: Invitation,
    name: String,
}

impl Component for Permission {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let org = self.invite.org();
        let os = if cfg!(target_os = "ios") {
            "iOS"
        } else {
            "Android"
        };
        let fact = |icon: IconName, title: String, body: &str| -> Element {
            rect()
                .horizontal()
                .content(Content::flex())
                .spacing(12.)
                .width(Size::fill())
                .padding(14.)
                .child(Icon::new(icon, 20., p.accent))
                .child(
                    rect()
                        .width(Size::flex(1.))
                        .spacing(2.)
                        .child(text(title, 15., 600, p.ink).width(Size::fill()))
                        .child(text(body.to_owned(), 13., 400, p.ink_muted).width(Size::fill())),
                )
                .into_element()
        };
        let invite = self.invite.clone();
        let name = self.name.clone();
        page(
            StackHeader::new(t!("join-join-2", org = org), back(store)),
            vec![
                rect().height(Size::px(16.)).into_element(),
                rect()
                    .width(Size::px(64.))
                    .height(Size::px(64.))
                    .corner_radius(16.)
                    .background(p.accent_subtle)
                    .center()
                    .child(Icon::new(IconName::Lock, 30., p.accent_ink))
                    .into_element(),
                text(t!("join-system-permission-is-missing"), 22., 600, p.ink).into_element(),
                text(
                    t!(
                        "join-to-reach-devices-of-acequia-creates",
                        org = org,
                        os = os
                    ),
                    16.,
                    400,
                    p.ink_muted,
                )
                .width(Size::fill())
                .into_element(),
                rows(
                    p,
                    vec![
                        fact(
                            IconName::ShieldCheck,
                            t!("join-only-traffic-to-goes-through-acequia", org = org),
                            t!("join-rest-of-internet-goes-out-as"),
                        ),
                        fact(
                            IconName::Eye,
                            t!("join-acequia-doesn-t-read-what-you").into(),
                            t!("join-traffic-is-encrypted-end-to-end"),
                        ),
                        fact(
                            IconName::X,
                            t!("join-you-can-disconnect-whenever-you-want").into(),
                            t!("join-from-app-or-from-system-s"),
                        ),
                    ],
                )
                .into_element(),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("join-continue"))
                            .fill()
                            .on_press(move || {
                                start_join(store, &backend, invite.clone(), name.clone());
                            })
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// One step of J03: done (check), in progress (spinner) or pending.
fn progress(state: Progress, title: &str, subtitle: String, p: Palette) -> Element {
    let mark: Element = match state {
        Progress::Done => Icon::new(IconName::CircleCheck, 20., p.success).into_element(),
        Progress::Running => Spinner::new(20., p.focus).into_element(),
        Progress::Pending => rect()
            .width(Size::px(20.))
            .height(Size::px(20.))
            .center()
            .child(
                rect()
                    .width(Size::px(18.))
                    .height(Size::px(18.))
                    .corner_radius(9.)
                    .border(
                        Border::new()
                            .width(1.5)
                            .alignment(BorderAlignment::Inner)
                            .fill(p.border_strong),
                    ),
            )
            .into_element(),
    };
    let title_color = if state == Progress::Pending {
        p.ink_subtle
    } else {
        p.ink
    };
    rect()
        .horizontal()
        .content(Content::flex())
        .spacing(12.)
        .width(Size::fill())
        .padding(12.)
        .child(mark)
        .child(
            rect()
                .width(Size::flex(1.))
                .spacing(2.)
                .child(line(title.to_owned(), 14., 600, title_color))
                .child(line(subtitle, 12., 400, p.ink_subtle)),
        )
        .into_element()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Done,
    Running,
    Pending,
}

/// J03: the registration in progress. The coordinator is verified and the
/// invite redeemed inside one call; the network is set up once it answers.
#[derive(Clone, PartialEq, Eq)]
struct Connecting {
    invite: Invitation,
    name: String,
    registered: bool,
}

impl Component for Connecting {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        // J03 stays mounted when the registration answers (only its props
        // change), so the effect and the follower read it as state.
        let registered_now = use_reactive(&self.registered);
        let stalled = use_state(|| false);
        let joined = self.invite.clone();
        use_side_effect(move || {
            let registered = *registered_now.read();
            let connected = store
                .status
                .read()
                .as_ref()
                .is_some_and(|s| s.connection == crate::backend::Connection::Connected);
            if registered && connected {
                replace(store, JoinStep::Done(joined.clone()));
            }
            // The invitation requires approval: the root shows O6.
            let waiting = store.status.read().as_ref().is_some_and(|s| {
                matches!(s.enrollment, crate::backend::Enrollment::Pending { .. })
            });
            if registered && waiting {
                close(store).call();
            }
        });
        let follower = backend.clone();
        use_hook(move || {
            spawn(follow_setup(follower, store, registered_now, stalled));
        });
        let registered = self.registered;
        let (first, second, third) = if registered {
            (Progress::Done, Progress::Done, Progress::Running)
        } else {
            (Progress::Running, Progress::Pending, Progress::Pending)
        };
        let org = self.invite.org();
        let device = if self.name.is_empty() {
            t!("join-this-device").to_owned()
        } else {
            self.name.clone()
        };
        // The node keeps retrying the coordinator meanwhile; say why it has
        // not answered yet.
        let problem = (!registered)
            .then(|| {
                store
                    .status
                    .read()
                    .as_ref()
                    .and_then(|s| s.registration_problem.clone())
            })
            .flatten()
            .map(|reason| {
                note(
                    IconName::Alert,
                    &t!(
                        "join-coordinator-hasn-t-answered-yet-acequia",
                        reason = reason
                    ),
                    p.warning_subtle,
                    p.warning,
                )
            });
        // Registered, but the network has not come up for a long while:
        // say so, and let the person go to the network tab, which shows
        // the connection as the device reports it.
        let not_ready = (registered && *stalled.read()).then(|| {
            let reason = store
                .status
                .read()
                .as_ref()
                .and_then(|s| s.registration_problem.clone());
            note(
                IconName::Alert,
                &match reason {
                    Some(reason) => t!("join-network-not-ready-yet-reason", reason = reason),
                    None => t!("join-network-not-ready-yet").into(),
                },
                p.warning_subtle,
                p.warning,
            )
        });
        let cancel = move || {
            let future = backend.cancel_enrollment();
            detach(async move {
                let _ = future.await;
            });
            close(store).call();
        };
        let see_network = move || {
            close(store).call();
            store.open(Tab::Network, Route::Network);
        };
        page(
            StackHeader::closing(t!("join-join-2", org = org), close(store)),
            vec![
                rect().height(Size::px(4.)).into_element(),
                text(t!("join-joining", org = org), 16., 600, p.ink).into_element(),
                rows(
                    p,
                    vec![
                        progress(
                            first,
                            if registered {
                                t!("join-coordinator-verified")
                            } else {
                                t!("join-verifying-coordinator")
                            },
                            if registered {
                                t!("join-its-key-matches-link-s").into()
                            } else {
                                t!("join-its-key-has-to-match-link").into()
                            },
                            p,
                        ),
                        progress(
                            second,
                            if registered {
                                t!("join-invitation-redeemed")
                            } else {
                                t!("join-redeeming-invitation")
                            },
                            t!(
                                "join-registering-in",
                                device = device,
                                domain = self.invite.info.domain
                            ),
                            p,
                        ),
                        progress(
                            third,
                            t!("join-setting-up-network"),
                            t!("join-this-device-s-address-routes-and").into(),
                            p,
                        ),
                    ],
                )
                .into_element(),
                text(
                    t!("join-it-takes-few-seconds-if-you"),
                    12.,
                    400,
                    p.ink_subtle,
                )
                .width(Size::fill())
                .into_element(),
            ]
            .into_iter()
            .chain(problem)
            .chain(not_ready)
            .collect(),
            Some(
                stack_bar(
                    (registered && *stalled.read())
                        .then(|| {
                            Btn::new(t!("join-see-network"))
                                .fill()
                                .on_press(see_network)
                                .into_element()
                        })
                        .into_iter()
                        .chain(std::iter::once(
                            Btn::new(t!("join-cancel"))
                                .ghost()
                                .fill()
                                .on_press(cancel)
                                .into_element(),
                        ))
                        .collect(),
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// How often J03 reads the status itself, whatever the events do.
const SETUP_POLL: std::time::Duration = std::time::Duration::from_secs(1);
/// How long a registered device may take to bring its network up before
/// J03 says so (the registration itself gives up after as long).
const SETUP_WAIT: std::time::Duration = std::time::Duration::from_secs(75);

/// Reads the status every [`SETUP_POLL`] while J03 is on screen, so a
/// lost event never leaves it waiting; once registered, marks `stalled`
/// after [`SETUP_WAIT`] without a connection. Ends with the screen.
#[expect(
    clippy::future_not_send,
    reason = "a task of the UI executor, which polls it on the window's thread"
)]
async fn follow_setup(
    backend: crate::backend::BackendHandle,
    store: Store,
    registered: State<bool>,
    mut stalled: State<bool>,
) {
    let mut status = store.status;
    let mut since = None::<std::time::Instant>;
    loop {
        crate::backend::sleep(SETUP_POLL).await;
        if let Ok(now) = backend.status().await {
            status.set_if_modified(Some(now));
        }
        if !*registered.peek() {
            continue;
        }
        let since = *since.get_or_insert_with(std::time::Instant::now);
        if since.elapsed() >= SETUP_WAIT && !*stalled.peek() {
            stalled.set(true);
        }
    }
}

/// J04 / MJ04: joined.
#[derive(Clone, PartialEq, Eq)]
struct Done {
    invite: Invitation,
}

impl Component for Done {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let platform = use_platform();
        let org = self.invite.org();
        let preview = crate::ui::store::use_live_load(|b| b.analytics_preview());
        // Q20: what the network collects, right after registering.
        let disclosure = preview.state.read().ready().and_then(|preview| {
            let policy = preview.policy.as_ref().filter(|policy| policy.collects())?;
            Some(
                rows(
                    p,
                    vec![
                        rect()
                            .width(Size::fill())
                            .padding((12., 14.))
                            .child(crate::ui::kit::text(
                                t!(
                                    "analytics-join-line",
                                    what = crate::backend::collected_text(policy)
                                ),
                                13.,
                                400,
                                p.ink_muted,
                            ))
                            .into_element(),
                        crate::ui::kit::NavRow::new(IconName::Eye, t!("analytics-see-collected"))
                            .on_press(move || {
                                let mut join = store.join;
                                join.set(Vec::new());
                                store.go(crate::ui::nav::Route::AnalyticsPrivacy);
                            })
                            .into_element(),
                    ],
                )
                .into_element(),
            )
        });
        let status = store.status.read().clone();
        let peers = store.peers.read().clone().unwrap_or_default();
        let device = status
            .as_ref()
            .map(|s| s.device.clone())
            .unwrap_or_default();
        let address = status.as_ref().map(|s| s.ipv6.clone()).unwrap_or_default();
        let groups = peers
            .iter()
            .find(|peer| peer.this_device)
            .map(|peer| peer.groups.clone())
            .unwrap_or_default();
        let reachable = peers
            .iter()
            .filter(|peer| !peer.this_device && peer.path.reachable())
            .count();
        let access = match groups.as_slice() {
            [] => String::new(),
            [one] => t!("join-with-access-from", one = one),
            [rest @ .., last] => t!(
                "join-with-access-from-and",
                value = rest.join(", "),
                last = last
            ),
        };
        let row_height = if phone { 52. } else { 44. };
        let copy_address = address.clone();
        page(
            rect().height(Size::px(if phone { 40. } else { 24. })),
            vec![
                rect()
                    .width(Size::fill())
                    .spacing(16.)
                    .cross_align(Alignment::center())
                    .child(
                        rect()
                            .width(Size::px(64.))
                            .height(Size::px(64.))
                            .corner_radius(32.)
                            .background(p.accent_subtle)
                            .center()
                            .child(Icon::new(IconName::ShieldCheck, 32., p.accent_ink)),
                    )
                    .child(
                        text(t!("join-you-re-in", org = org), 20., 600, p.ink)
                            .text_align(TextAlign::Center)
                            .width(Size::fill()),
                    )
                    .child(
                        text(
                            t!(
                                "join-connected-to",
                                device = device,
                                domain = self.invite.info.domain,
                                access = access
                            ),
                            13.,
                            400,
                            p.ink_muted,
                        )
                        .text_align(TextAlign::Center)
                        .width(Size::fill())
                        .padding((0., 14.)),
                    )
                    .maybe_child(disclosure)
                    .into_element(),
                rows(
                    p,
                    vec![
                        DetailRow::new(t!("join-your-address"), DetailValue::Copy(address))
                            .height(row_height)
                            .on_press(move || {
                                platform.copy(&copy_address);
                                store.snack(Snack::success("copy", t!("join-address-copied")));
                            })
                            .into_element(),
                        DetailRow::text(t!("join-groups"), groups.join(", "))
                            .height(row_height)
                            .into_element(),
                        DetailRow::text(t!("join-devices-within-reach"), reachable.to_string())
                            .height(row_height)
                            .into_element(),
                    ],
                )
                .into_element(),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("join-see-network"))
                            .fill()
                            .on_press(move || {
                                close(store).call();
                                store.open(Tab::Network, Route::Network);
                            })
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// N15 / MN06 (the new network is active) and N16 (saved; the active one
/// stays, also when the new one waits for approval).
#[derive(Clone, PartialEq, Eq)]
struct Added {
    invite: Invitation,
}

impl Component for Added {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let org = self.invite.org();
        let domain = self.invite.info.domain.clone();
        let (previous, previous_domain) = self
            .invite
            .previous
            .clone()
            .unwrap_or_else(|| (String::new(), String::new()));
        let networks = store.networks.read().clone().unwrap_or_default();
        let saved = networks.list.iter().find(|n| n.domain == domain).cloned();
        let pending = saved
            .as_ref()
            .is_some_and(|n| n.state == crate::backend::NetworkState::Pending);
        let switched = self.invite.activate && !pending;
        let status = store.status.read().clone();
        let device = saved.as_ref().map_or_else(
            || {
                status
                    .as_ref()
                    .map(|s| s.device.clone())
                    .unwrap_or_default()
            },
            |n| n.device.clone(),
        );
        let row_height = if look.form.is_phone() { 52. } else { 48. };
        let (title, body, details) = if switched {
            let address = status.as_ref().map(|s| s.ipv6.clone()).unwrap_or_default();
            (
                t!("join-you-re-in", org = org),
                t!(
                    "join-is-your-active-network-was-saved",
                    org = org,
                    previous = previous
                ),
                vec![
                    DetailRow::text(t!("join-active-network"), format!("{org}, {domain}")),
                    DetailRow::text(t!("join-saved"), format!("{previous}, {previous_domain}")),
                    DetailRow::text(t!("join-this-device-2"), device),
                    DetailRow::text(t!("join-address"), address),
                ],
            )
        } else {
            (
                t!("join-was-saved", org = org),
                if pending {
                    t!(
                        "join-you-re-still-in-when-admin",
                        previous = previous,
                        domain = domain
                    )
                } else {
                    t!(
                        "join-you-re-still-in-switch-to",
                        previous = previous,
                        org = org
                    )
                },
                vec![
                    DetailRow::text(
                        t!("join-active-network"),
                        format!("{previous}, {previous_domain}"),
                    ),
                    DetailRow::text(t!("join-saved"), format!("{org}, {domain}")),
                    DetailRow::text(t!("join-this-device-in", org = org), device),
                ],
            )
        };
        let details = details
            .into_iter()
            .map(|row| row.height(row_height).into_element())
            .collect();
        let done = close(store);
        let buttons = if switched {
            vec![
                Btn::new(t!("join-see-network"))
                    .fill()
                    .on_press(move || {
                        done.call();
                        store.open(Tab::Network, Route::Network);
                    })
                    .into_element(),
            ]
        } else {
            let target = saved.as_ref().map(|n| n.id.clone());
            let mut out = vec![
                Btn::new(t!("join-done"))
                    .fill()
                    .on_press({
                        let done = done.clone();
                        move || done.call()
                    })
                    .into_element(),
            ];
            if let Some(id) = target.filter(|_| !pending) {
                out.push(
                    Btn::new(t!("join-switch-to-now", org = org))
                        .secondary()
                        .fill()
                        .on_press(move || {
                            done.call();
                            super::networks::request_switch(store, &backend, id.clone(), false);
                        })
                        .into_element(),
                );
            }
            out
        };
        page(
            StackHeader::closing(t!("join-join-with-invitation"), close(store)),
            vec![
                super::hero(
                    Some(
                        rect()
                            .width(Size::px(56.))
                            .height(Size::px(56.))
                            .corner_radius(28.)
                            .background(p.success_subtle)
                            .center()
                            .child(Icon::new(IconName::CircleCheck, 26., p.accent_ink))
                            .into_element(),
                    ),
                    &title,
                    &body,
                    p,
                )
                .padding((24., 8., 0., 8.))
                .into_element(),
                rows(p, details).into_element(),
            ],
            Some(stack_bar(buttons, p).into_element()),
        )
    }
}

/// Look of an error board: the mark's icon and its two colours.
const fn mark(problem: &JoinProblem, p: Palette) -> (IconName, Color, Color) {
    match problem {
        JoinProblem::Expired => (IconName::Clock, p.warning_subtle, p.warning),
        JoinProblem::UsedUp => (IconName::Ticket, p.sunken, p.ink_muted),
        JoinProblem::Revoked => (IconName::Ban, p.danger_subtle, p.danger),
        JoinProblem::KeyMismatch { .. } => (IconName::ShieldAlert, p.danger_subtle, p.danger),
        JoinProblem::OtherNetwork { .. } => (IconName::Network, p.info_subtle, p.info),
        JoinProblem::AlreadyMember { .. } => (IconName::CircleCheck, p.info_subtle, p.info),
        JoinProblem::Damaged => (IconName::Link, p.warning_subtle, p.warning),
        JoinProblem::NewerVersion => (IconName::Download, p.info_subtle, p.info),
        JoinProblem::TooManyNetworks { .. } | JoinProblem::NoAnswer { .. } => {
            (IconName::Alert, p.warning_subtle, p.warning)
        }
    }
}

/// A sentence with one name set in semibold (the boards quote names that
/// way, never with quotation marks).
fn emphasis(before: &str, name: &str, after: &str, p: Palette) -> Element {
    paragraph()
        .width(Size::fill())
        .text_align(TextAlign::Center)
        .font_size(crate::ui::kit::scaled(13.))
        .line_height(1.35)
        .color(p.ink_muted)
        .span(Span::new(before.to_owned()).font_weight(400))
        .span(Span::new(name.to_owned()).font_weight(600))
        .span(Span::new(after.to_owned()).font_weight(400))
        .into_element()
}

/// E01 to E08: one board per [`JoinProblem`].
#[derive(Clone, PartialEq, Eq)]
struct Failed {
    invite: Option<Invitation>,
    problem: JoinProblem,
}

impl Component for Failed {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let backend = use_backend();
        let org = self
            .invite
            .as_ref()
            .map_or_else(|| t!("join-network").to_owned(), Invitation::org);
        let domain = self
            .invite
            .as_ref()
            .map(|i| i.info.domain.clone())
            .unwrap_or_default();
        let network_row = || {
            DetailRow::text(t!("join-network-2"), domain.clone())
                .height(40.)
                .into_element()
        };
        let selector_row = self.invite.as_ref().map(|i| {
            DetailRow::mono(t!("join-invitation"), i.info.invite.clone())
                .height(40.)
                .into_element()
        });
        let to_paste = move || {
            let mut join = store.join;
            join.set(vec![JoinStep::Paste]);
        };
        let closer = close(store);
        let close_btn = move || {
            let closer = closer.clone();
            Btn::new(t!("join-close"))
                .ghost()
                .fill()
                .on_press(move || closer.call())
                .into_element()
        };
        let (title, body, details, buttons): (String, Element, Vec<Element>, Vec<Element>) =
            match &self.problem {
                JoinProblem::Expired => (
                    t!("join-this-invitation-expired").into(),
                    plain(&t!("join-ask-whoever-invited-you-to-for", org = org), p),
                    std::iter::once(network_row()).chain(selector_row).collect(),
                    vec![
                        Btn::new(t!("join-paste-another-invitation"))
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::UsedUp => (
                    t!("join-this-invitation-was-already-used").into(),
                    plain(t!("join-it-was-accepted-on-every-device"), p),
                    std::iter::once(network_row()).chain(selector_row).collect(),
                    vec![
                        Btn::new(t!("join-paste-another-invitation"))
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::Revoked => (
                    t!("join-invitation-was-revoked").into(),
                    plain(&t!("join-whoever-runs-canceled-it-if-you", org = org), p),
                    vec![network_row()],
                    vec![
                        Btn::new(t!("join-paste-another-invitation"))
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::KeyMismatch {
                    key,
                    expected,
                    received,
                } => {
                    let host = self
                        .invite
                        .as_ref()
                        .map(Invitation::coordinator)
                        .unwrap_or_default();
                    let received = received
                        .clone()
                        .unwrap_or_else(|| t!("join-not-reported").into());
                    let which = match key {
                        PinnedKey::Coordinator => t!("join-coordinator-key"),
                        PinnedKey::Organization => t!("join-organization-key"),
                    };
                    let report = t!(
                        "join-acequia-coordinator-doesn-t-match-link",
                        host = host,
                        which = which,
                        expected = expected,
                        received = received
                    );
                    (
                        t!("join-coordinator-isn-t-link-s").into(),
                        emphasis(
                            &t!(
                                "join-answered-with-different-key-it-may",
                                host = host,
                                org = org
                            ),
                            t!("join-you-didn-t-join"),
                            t!("join-and-nothing-was-sent"),
                            p,
                        ),
                        vec![
                            DetailRow::mono(t!("join-expected-fingerprint"), expected.clone())
                                .height(40.)
                                .into_element(),
                            DetailRow::mono(t!("join-received-fingerprint"), received)
                                .height(40.)
                                .into_element(),
                        ],
                        vec![
                            Btn::new(t!("join-copy-details"))
                                .secondary()
                                .fill()
                                .on_press(move || {
                                    platform.copy(&report);
                                    store.snack(Snack::success("copy", t!("join-details-copied")));
                                })
                                .into_element(),
                            close_btn(),
                        ],
                    )
                }
                JoinProblem::OtherNetwork {
                    domain: active_domain,
                } => {
                    let (active, active_domain) = self
                        .invite
                        .as_ref()
                        .and_then(|i| i.previous.clone())
                        .unwrap_or_else(|| (active_domain.clone(), active_domain.clone()));
                    let next = |activate: bool| {
                        let invite = self.invite.clone();
                        move || {
                            if let Some(mut invite) = invite.clone() {
                                invite.activate = activate;
                                push(store, JoinStep::Confirm(invite));
                            }
                        }
                    };
                    (
                        t!("join-this-device-is-already-in", active = active),
                        emphasis(
                            t!("join-link-is-for"),
                            &org,
                            &t!(
                                "join-acequia-keeps-several-networks-and-uses",
                                domain = domain
                            ),
                            p,
                        ),
                        vec![
                            DetailRow::text(
                                t!("join-active-network"),
                                format!("{active}, {active_domain}"),
                            )
                            .height(40.)
                            .into_element(),
                            DetailRow::text(t!("join-link-s-network"), format!("{org}, {domain}"))
                                .height(40.)
                                .into_element(),
                        ],
                        vec![
                            Btn::new(t!("join-add-and-switch"))
                                .fill()
                                .on_press(next(true))
                                .into_element(),
                            Btn::new(t!("join-add-without-switching"))
                                .secondary()
                                .fill()
                                .on_press(next(false))
                                .into_element(),
                            Btn::new(t!("join-cancel"))
                                .ghost()
                                .fill()
                                .on_press(move || close(store).call())
                                .into_element(),
                        ],
                    )
                }
                JoinProblem::AlreadyMember { device } => (
                    t!("join-you-re-in", org = org),
                    plain(
                        &t!(
                            "join-is-already-part-of-there-s",
                            device = device,
                            domain = domain
                        ),
                        p,
                    ),
                    vec![],
                    vec![
                        Btn::new(t!("join-open", org = org))
                            .fill()
                            .on_press(move || {
                                close(store).call();
                                store.open(Tab::Network, Route::Network);
                            })
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::Damaged => (
                    t!("join-link-is-incomplete").into(),
                    plain(t!("join-part-of-link-is-missing-or"), p),
                    vec![],
                    vec![
                        Btn::new(t!("join-paste-again"))
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::TooManyNetworks { limit, .. } => (
                    t!("join-you-already-saved-networks", limit = limit),
                    plain(t!("join-remove-network-you-no-longer-use"), p),
                    vec![],
                    vec![
                        Btn::new(t!("join-see-networks"))
                            .fill()
                            .on_press(move || {
                                close(store).call();
                                store.open(Tab::Settings, Route::Networks);
                            })
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::NoAnswer { reason } => {
                    let host = self
                        .invite
                        .as_ref()
                        .map(Invitation::coordinator)
                        .filter(|host| !host.is_empty())
                        .unwrap_or_else(|| t!("join-coordinator-2").to_owned());
                    // Only a first network registers on the active
                    // session: giving up there stops its retries.
                    let first = self.invite.as_ref().is_some_and(|i| i.previous.is_none());
                    let give_up = move || {
                        if first {
                            let future = backend.cancel_enrollment();
                            detach(async move {
                                let _ = future.await;
                            });
                        }
                    };
                    let retry_invite = self.invite.clone();
                    let retry = {
                        let give_up = give_up.clone();
                        move || {
                            give_up();
                            match retry_invite.clone() {
                                Some(invite) => replace(store, JoinStep::Name(invite)),
                                None => to_paste(),
                            }
                        }
                    };
                    let details = std::iter::once(network_row())
                        .chain(reason.clone().map(|reason| {
                            DetailRow::text(t!("join-last-error"), reason)
                                .height(40.)
                                .into_element()
                        }))
                        .collect();
                    (
                        t!("join-no-contact-with-coordinator").into(),
                        plain(&t!("join-didn-t-register-this-device-in", host = host), p),
                        details,
                        vec![
                            Btn::new(t!("join-try-again"))
                                .fill()
                                .on_press(retry)
                                .into_element(),
                            Btn::new(t!("join-cancel"))
                                .ghost()
                                .fill()
                                .on_press(move || {
                                    give_up();
                                    close(store).call();
                                })
                                .into_element(),
                        ],
                    )
                }
                JoinProblem::NewerVersion => (
                    t!("join-update-acequia-to-use-this-link").into(),
                    plain(t!("join-link-uses-newer-format-than-this"), p),
                    vec![],
                    vec![
                        Btn::new(t!("join-check-for-updates"))
                            .fill()
                            .on_press(move || {
                                platform.open("https://github.com/SergioRibera/acequia/releases");
                            })
                            .into_element(),
                        close_btn(),
                    ],
                ),
            };
        let (icon, fill, ink) = mark(&self.problem, p);
        let mut body_els = vec![
            rect()
                .width(Size::fill())
                .padding((24., 8., 0., 8.))
                .spacing(14.)
                .cross_align(Alignment::center())
                .child(
                    rect()
                        .width(Size::px(56.))
                        .height(Size::px(56.))
                        .corner_radius(28.)
                        .background(fill)
                        .center()
                        .child(Icon::new(icon, 28., ink)),
                )
                .child(
                    text(title, 18., 600, p.ink)
                        .text_align(TextAlign::Center)
                        .width(Size::fill()),
                )
                .child(body)
                .into_element(),
        ];
        if !details.is_empty() {
            body_els.push(rows(p, details).into_element());
        }
        if let (JoinProblem::OtherNetwork { domain }, previous) = (
            &self.problem,
            self.invite.as_ref().and_then(|i| i.previous.clone()),
        ) {
            let active = previous.map_or_else(|| domain.clone(), |(label, _)| label);
            body_els.push(
                text(
                    t!("join-if-you-switch-this-device-leaves", active = active),
                    12.,
                    400,
                    p.ink_subtle,
                )
                .width(Size::fill())
                .into_element(),
            );
        }
        page(
            StackHeader::closing(t!("join-join-with-invitation"), close(store)),
            body_els,
            Some(stack_bar(buttons, p).into_element()),
        )
    }
}

fn plain(body: &str, p: Palette) -> Element {
    text(body.to_owned(), 13., 400, p.ink_muted)
        .text_align(TextAlign::Center)
        .width(Size::fill())
        .into_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_text_is_told_apart() {
        assert!(matches!(classify("  "), Pasted::Empty));
        assert!(matches!(
            classify("aq-rs3bbeap-ty2h7lui"),
            Pasted::Incomplete
        ));
        assert!(matches!(
            classify("https://join.acequia.dev/invite#v=1&d=acme.example"),
            Pasted::Link(_)
        ));
        let code =
            acequia_core::InviteCode::from_parts(acequia_core::LocalId::from([1; 16]), [2; 20])
                .to_string();
        assert!(matches!(classify(&code), Pasted::Code(_)));
        let mut typo = code.clone();
        typo.replace_range(5..6, if &code[5..6] == "a" { "b" } else { "a" });
        assert!(matches!(classify(&typo), Pasted::Mistyped));
    }
}
