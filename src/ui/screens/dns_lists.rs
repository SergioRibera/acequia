//! The organization's block lists: public ones, from an address or from a
//! file. What they block and for whom, the rules say (`dns_rules`).

use acequia_core::BlocklistFormat;
use acequia_i18n::t;
use freya::prelude::*;

use super::dns::thousands;
use super::{loaded, page};
use crate::backend::{
    AdminRoles, BackendError, DNS_LIST_FILE_MAX, DNS_LIST_NAME_MAX, DNS_LIST_PRESETS,
    DNS_LIST_URL_MAX, DnsList, DnsListCategory, DnsListId, DnsListPreset, DnsListProblem,
    DnsListSource, DnsListSpec, DnsRule, DnsRuleForm, PickProblem, PickedText, Submitted,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Banner, Btn, ChipItem, ChipTone, ConfirmDialog, DetailRow, DetailValue, EmptyState,
    NavRow, PillTone, ResultEnd, ResultRow, Segmented, Snack, StackHeader, TextField, TileTone,
    Tone, Trailing, card, hint, keyed, rows, section, sentence, stack_bar, text,
};
use crate::ui::nav::Route;
use crate::ui::shell::{PlatformHandle, use_platform};
use crate::ui::store::{Store, detach, run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Names all of a phone's lists may hold together; lists past it are left
/// out there (`acequia_tunnel::BlocklistConfig::phone`).
pub(super) const PHONE_RULES: u64 = 1 << 20;

/// What the list form starts from.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ListStart {
    /// One of the public lists, by key.
    Preset(&'static str),
    /// An address the person writes.
    Url,
    /// A file they picked.
    File(PickedText),
    /// A list there is.
    Edit(Box<DnsList>),
}

pub(super) fn can_edit(store: Store) -> bool {
    store
        .status
        .read()
        .as_ref()
        .and_then(|s| s.admin)
        .is_some_and(AdminRoles::can_change_rules)
}

const fn category_icon(category: Option<DnsListCategory>) -> (IconName, TileTone) {
    match category {
        Some(DnsListCategory::Ads) => (IconName::Filter, TileTone::Info),
        Some(DnsListCategory::Security) => (IconName::ShieldAlert, TileTone::Danger),
        Some(DnsListCategory::Social) => (IconName::Users, TileTone::Neutral),
        Some(DnsListCategory::Adult) => (IconName::Eye, TileTone::Neutral),
        Some(DnsListCategory::Gambling) => (IconName::Ticket, TileTone::Neutral),
        Some(DnsListCategory::Bypass) => (IconName::Lock, TileTone::Neutral),
        None => (IconName::Globe, TileTone::Neutral),
    }
}

pub(super) fn list_icon(list: &DnsList) -> (IconName, TileTone) {
    match &list.spec.source {
        DnsListSource::File { .. } => (IconName::Disk, TileTone::Neutral),
        DnsListSource::Url(_) => category_icon(list.category()),
    }
}

fn category_name(category: DnsListCategory) -> &'static str {
    match category {
        DnsListCategory::Ads => t!("dns-lists-ads"),
        DnsListCategory::Security => t!("dns-lists-security"),
        DnsListCategory::Social => t!("dns-lists-social"),
        DnsListCategory::Adult => t!("dns-lists-adult"),
        DnsListCategory::Gambling => t!("dns-lists-gambling"),
        DnsListCategory::Bypass => t!("dns-lists-bypass"),
    }
}

/// What a public list blocks, in words.
fn preset_text(preset: &DnsListPreset) -> &'static str {
    match preset.key {
        "ads-light" => t!("dns-lists-preset-ads-light"),
        "ads-balanced" => t!("dns-lists-preset-ads-balanced"),
        "ads-strict" => t!("dns-lists-preset-ads-strict"),
        "ads-hosts" => t!("dns-lists-preset-ads-hosts"),
        "threats" => t!("dns-lists-preset-threats"),
        "threats-wide" => t!("dns-lists-preset-threats-wide"),
        "scams" => t!("dns-lists-preset-scams"),
        "social" => t!("dns-lists-preset-social"),
        "facebook" => t!("dns-lists-preset-facebook"),
        "tiktok" => t!("dns-lists-preset-tiktok"),
        "adult" => t!("dns-lists-preset-adult"),
        "adult-wide" => t!("dns-lists-preset-adult-wide"),
        "gambling" => t!("dns-lists-preset-gambling"),
        "bypass" => t!("dns-lists-preset-bypass"),
        _ => "",
    }
}

const fn format_name(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Domains => "Domains",
        BlocklistFormat::Hosts => "Hosts",
        BlocklistFormat::Adblock => "Adblock",
    }
}

/// "240 000 dominios".
fn names(rules: u64) -> String {
    t!(
        "dns-lists-names",
        count = rules,
        n = thousands(u32::try_from(rules).unwrap_or(u32::MAX))
    )
}

fn problem_text(problem: DnsListProblem) -> &'static str {
    match problem {
        DnsListProblem::Unreachable => t!("dns-lists-unreachable"),
        DnsListProblem::Empty => t!("dns-lists-no-names"),
        DnsListProblem::TooLarge => t!("dns-lists-too-large"),
    }
}

/// How much it blocks and how fresh it is.
pub(super) fn state_text(list: &DnsList) -> String {
    let (Some(rules), Some(changed)) = (list.rules, list.changed) else {
        return t!("dns-lists-downloading").to_owned();
    };
    let since = match &list.spec.source {
        DnsListSource::Url(_) => t!("dns-lists-updated", ago = changed),
        DnsListSource::File { .. } => t!("dns-lists-imported", ago = changed),
    };
    sentence(&[names(rules), since])
}

/// Tells what came of a change; `done` is the text when it applied.
pub(super) fn told(store: Store, result: Result<Submitted, BackendError>, done: &str) -> bool {
    match result {
        Ok(Submitted::Applied { .. } | Submitted::Updated { .. }) => {
            store.bump();
            store.snack(
                Snack::success("dns-lists", done)
                    .action(t!("rules-view"), move || store.go(Route::History)),
            );
            true
        }
        Ok(Submitted::Requested { approver, .. }) => {
            store.bump();
            let text = if approver.is_empty() {
                t!("dns-lists-requested").to_owned()
            } else {
                t!("rules-request-sent-to", approver = approver)
            };
            store.snack(
                Snack::success("dns-lists", text)
                    .action(t!("rules-view"), move || store.go(Route::Requests)),
            );
            true
        }
        Err(BackendError::Invalid(errors)) => {
            store.snack(Snack::error(
                "dns-lists",
                errors.first().map_or_else(
                    || t!("dns-lists-couldn-t-save", e = t!("error-invalid")),
                    |e| t!("dns-lists-couldn-t-save", e = e.message),
                ),
            ));
            false
        }
        Err(e) => {
            store.snack(Snack::error(
                "dns-lists",
                t!("dns-lists-couldn-t-save", e = e),
            ));
            false
        }
    }
}

/// Picks a file and opens the form with it, or tells why not.
fn pick(platform: &PlatformHandle, store: Store, mut picked: impl FnMut(PickedText) + 'static) {
    let future = platform.pick_text(u64::from(DNS_LIST_FILE_MAX));
    detach(async move {
        match future.await {
            Ok(Some(file)) if file.content.is_empty() => {
                store.snack(Snack::error("dns-lists", t!("dns-lists-file-empty")));
            }
            Ok(Some(file)) => picked(file),
            Ok(None) => {}
            Err(problem) => store.snack(Snack::error(
                "dns-lists",
                match problem {
                    PickProblem::Unavailable => t!("dns-lists-no-picker"),
                    PickProblem::TooLarge => t!("dns-lists-file-too-large"),
                    PickProblem::Unreadable => t!("dns-lists-file-unreadable"),
                },
            )),
        }
    });
}

/// The organization's block lists.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsListsScreen;

impl Component for DnsListsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let lists = use_load(|b| b.dns_lists());
        let editor = can_edit(store);
        let body = loaded(
            &lists.state.read(),
            p,
            move || lists.reload(),
            |found| list_section(found, editor, store, p),
        );
        let header = StackHeader::new(t!("dns-lists-title"), store.back_action());
        page(
            if editor {
                header.action(IconName::Plus, t!("dns-lists-add"), move || {
                    store.go(Route::AddDnsList);
                })
            } else {
                header
            },
            body,
            None,
        )
    }
}

fn list_section(found: &[DnsList], editor: bool, store: Store, p: Palette) -> Vec<Element> {
    if found.is_empty() {
        let empty = EmptyState::new(
            IconName::Filter,
            t!("dns-lists-none"),
            t!("dns-lists-none-body"),
        );
        return vec![
            if editor {
                empty.button(t!("dns-lists-add"), IconName::Plus, move || {
                    store.go(Route::AddDnsList);
                })
            } else {
                empty
            }
            .into_element(),
        ];
    }
    let items = found
        .iter()
        .map(|list| {
            let id = list.id;
            let (icon, tone) = list_icon(list);
            let mut row = ResultRow::new(icon, list.spec.name.clone(), state_text(list))
                .tone(tone)
                .on_press(move || store.go(Route::DnsList(id)));
            let mut chips = rect()
                .horizontal()
                .content(Content::wrap_spacing(6.))
                .spacing(6.)
                .width(Size::fill())
                .padding((4., 0., 0., 0.));
            if list.problem.is_some() {
                chips = chips.child(ChipItem::new(t!("dns-lists-failing")).tone(ChipTone::Danger));
            }
            if list.used_by.is_empty() {
                chips = chips.child(ChipItem::new(t!("dns-lists-unused")));
            }
            for (_, rule) in &list.used_by {
                chips = chips.child(ChipItem::new(rule.clone()).tone(ChipTone::Filled));
            }
            row = row.extra(chips);
            keyed(id.to_string(), row)
        })
        .collect();
    vec![
        rows(p, items).into_element(),
        hint(t!("dns-lists-need-a-rule"), p).into_element(),
    ]
}

/// Agregar una lista: from an address, from a file, or a public one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AddDnsListScreen;

impl Component for AddDnsListScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let lists = use_load(|b| b.dns_lists());
        let body = loaded(
            &lists.state.read(),
            p,
            move || lists.reload(),
            |found| {
                let mut out = vec![
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Link, t!("dns-lists-from-url"))
                                .on_press(move || store.go(Route::DnsListForm(ListStart::Url)))
                                .into_element(),
                            NavRow::new(IconName::Disk, t!("dns-lists-from-file"))
                                .on_press(move || {
                                    pick(&platform, store, move |file| {
                                        store.go(Route::DnsListForm(ListStart::File(file)));
                                    });
                                })
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(t!("dns-lists-public-hint"), p).into_element(),
                ];
                for category in DnsListCategory::ALL {
                    out.push(section(category_name(category), p).into_element());
                    let items = DNS_LIST_PRESETS
                        .iter()
                        .filter(|preset| preset.category == category)
                        .map(|preset| preset_row(preset, found, store))
                        .collect();
                    out.push(rows(p, items).into_element());
                }
                out
            },
        );
        page(
            StackHeader::new(t!("dns-lists-add"), store.back_action()),
            body,
            None,
        )
    }
}

/// A public list: opens the form, or the list when it was added already.
fn preset_row(preset: &'static DnsListPreset, found: &[DnsList], store: Store) -> Element {
    let (icon, tone) = category_icon(Some(preset.category));
    let added = found
        .iter()
        .find(|list| matches!(&list.spec.source, DnsListSource::Url(url) if url == preset.url));
    let row = ResultRow::new(
        icon,
        preset.name,
        format!(
            "{} {}",
            preset_text(preset),
            t!("dns-lists-about", names = names(u64::from(preset.rules)))
        ),
    )
    .tone(tone);
    match added.map(|list| list.id) {
        Some(id) => row
            .end(ResultEnd::Pill(
                t!("dns-lists-added").to_owned(),
                PillTone::Gain,
            ))
            .on_press(move || store.go(Route::DnsList(id))),
        None => row.on_press(move || store.go(Route::DnsListForm(ListStart::Preset(preset.key)))),
    }
    .into_element()
}

const FORMATS: [BlocklistFormat; 3] = [
    BlocklistFormat::Domains,
    BlocklistFormat::Hosts,
    BlocklistFormat::Adblock,
];

/// A list to add or change.
#[derive(Clone, PartialEq, Eq)]
pub struct DnsListFormScreen {
    pub start: ListStart,
}

impl ListStart {
    /// The list as the form shows it first.
    fn spec(&self) -> DnsListSpec {
        let blank = DnsListSpec {
            name: String::new(),
            reason: String::new(),
            source: DnsListSource::Url(String::new()),
            format: BlocklistFormat::Domains,
            notify: true,
            requests: true,
        };
        match self {
            Self::Preset(key) => {
                let Some(preset) = DNS_LIST_PRESETS.iter().find(|preset| preset.key == *key) else {
                    return blank;
                };
                // Blocked all the time without anyone noticing: a
                // notification for each would only be in the way.
                let quiet = matches!(
                    preset.category,
                    DnsListCategory::Ads | DnsListCategory::Security
                );
                DnsListSpec {
                    name: preset.name.to_owned(),
                    source: DnsListSource::Url(preset.url.to_owned()),
                    format: preset.format,
                    notify: !quiet,
                    requests: preset.category != DnsListCategory::Security,
                    ..blank
                }
            }
            Self::Url => blank,
            Self::File(file) => DnsListSpec {
                name: file.list_name(),
                source: DnsListSource::File {
                    blake3: [0; 32],
                    name: file.name.clone(),
                },
                format: file.format(),
                ..blank
            },
            Self::Edit(list) => list.spec.clone(),
        }
    }
}

/// What is wrong with the name or the address before anything is sent.
#[derive(Clone, Default, PartialEq, Eq)]
struct Problems {
    name: Option<String>,
    url: Option<String>,
}

impl Problems {
    fn of(spec: &DnsListSpec) -> Option<Self> {
        let name = if spec.name.is_empty() {
            Some(t!("dns-lists-name-missing").to_owned())
        } else if spec.name.chars().count() > DNS_LIST_NAME_MAX {
            Some(t!("dns-lists-name-long", max = DNS_LIST_NAME_MAX))
        } else {
            None
        };
        let url = match &spec.source {
            DnsListSource::File { .. } => None,
            DnsListSource::Url(url) => {
                let written = ["https://", "http://"].iter().any(|scheme| {
                    url.strip_prefix(scheme)
                        .is_some_and(|rest| !rest.is_empty())
                });
                (!written || url.contains(char::is_whitespace) || url.len() > DNS_LIST_URL_MAX)
                    .then(|| t!("dns-lists-url-wrong").to_owned())
            }
        };
        (name.is_some() || url.is_some()).then_some(Self { name, url })
    }
}

impl Component for DnsListFormScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one form: name, source, format, reason and what people see"
    )]
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let start = self.start.clone();
        let first = use_state(move || start.spec());
        let name = use_state(move || first.peek().name.clone());
        let reason = use_state(move || first.peek().reason.clone());
        let url = use_state(move || match &first.peek().source {
            DnsListSource::Url(url) => url.clone(),
            DnsListSource::File { .. } => String::new(),
        });
        let mut format = use_state(move || first.peek().format);
        let mut notify = use_state(move || first.peek().notify);
        let mut requests = use_state(move || first.peek().requests);
        let started = match &self.start {
            ListStart::File(file) => Some(file.clone()),
            _ => None,
        };
        let mut file = use_state(move || started);
        let mut problems = use_state(Problems::default);
        let busy = use_state(|| false);
        let editing = match &self.start {
            ListStart::Edit(list) => Some(list.id),
            _ => None,
        };
        let from_file = matches!(first.read().source, DnsListSource::File { .. });
        let preset = match &first.read().source {
            DnsListSource::Url(url) => DnsListPreset::of_url(url),
            DnsListSource::File { .. } => None,
        };

        let submit = move || {
            let spec = DnsListSpec {
                name: name.peek().trim().to_owned(),
                reason: reason.peek().trim().to_owned(),
                source: if from_file {
                    first.peek().source.clone()
                } else {
                    DnsListSource::Url(url.peek().trim().to_owned())
                },
                format: *format.peek(),
                notify: *notify.peek(),
                requests: *requests.peek(),
            };
            if let Some(found) = Problems::of(&spec) {
                problems.set(found);
                return;
            }
            problems.set(Problems::default());
            let picked = file.peek().clone();
            run(
                busy,
                backend.save_dns_list(editing, spec, picked),
                move |result| {
                    let done = if editing.is_some() {
                        t!("dns-lists-saved")
                    } else {
                        t!("dns-lists-added-now-rule")
                    };
                    if told(store, result, done) {
                        let mut nav = store.nav;
                        nav.write().back_to(|r| {
                            matches!(
                                (r, editing),
                                (Route::DnsList(_), Some(_)) | (Route::DnsLists, None)
                            )
                        });
                    }
                },
            );
        };

        let mut body = vec![
            TextField::new(name)
                .label(t!("dns-lists-name"))
                .placeholder(t!("dns-lists-name-example"))
                .error(problems.read().name.clone())
                .into_element(),
        ];
        if let Some(preset) = preset {
            let home = preset.home;
            body.push(
                rows(
                    p,
                    vec![
                        DetailRow::text(t!("dns-lists-by"), preset.author).into_element(),
                        DetailRow::text(t!("dns-lists-license"), preset.license).into_element(),
                        DetailRow::new(
                            t!("dns-lists-project"),
                            DetailValue::Link("GitHub".to_owned()),
                        )
                        .on_press(move || platform.open(home))
                        .into_element(),
                    ],
                )
                .into_element(),
            );
        } else if from_file {
            let shown = file.read().as_ref().map_or_else(
                || match &first.read().source {
                    DnsListSource::File { name, .. } => name.clone(),
                    DnsListSource::Url(_) => String::new(),
                },
                |file| file.name.clone(),
            );
            body.push(
                rows(
                    p,
                    vec![
                        DetailRow::text(t!("dns-lists-file"), shown).into_element(),
                        NavRow::new(IconName::Disk, t!("dns-lists-other-file"))
                            .on_press(move || {
                                pick(&platform, store, move |picked| {
                                    format.set(picked.format());
                                    file.set(Some(picked));
                                });
                            })
                            .into_element(),
                    ],
                )
                .into_element(),
            );
        } else {
            body.push(
                TextField::new(url)
                    .label(t!("dns-lists-url"))
                    .placeholder("https://lists.example/block.txt")
                    .mono()
                    .helper(t!("dns-lists-url-helper"))
                    .error(problems.read().url.clone())
                    .into_element(),
            );
        }
        if preset.is_none() {
            let chosen = *format.read();
            body.push(
                Segmented::new(
                    &[
                        t!("dns-lists-format-domains"),
                        t!("dns-lists-format-hosts"),
                        format_name(BlocklistFormat::Adblock),
                    ],
                    FORMATS.iter().position(|f| *f == chosen).unwrap_or(0),
                )
                .on_select(move |i| {
                    if let Some(chosen) = FORMATS.get(i) {
                        format.set(*chosen);
                    }
                })
                .into_element(),
            );
            body.push(
                hint(
                    match chosen {
                        BlocklistFormat::Domains => t!("dns-lists-format-domains-hint"),
                        BlocklistFormat::Hosts => t!("dns-lists-format-hosts-hint"),
                        BlocklistFormat::Adblock => t!("dns-lists-format-adblock-hint"),
                    },
                    p,
                )
                .into_element(),
            );
        }
        let (tells, asks) = (*notify.read(), *requests.read());
        body.push(section(t!("dns-lists-what-people-see"), p).into_element());
        body.push(
            TextField::new(reason)
                .label(t!("dns-lists-reason"))
                .placeholder(t!("dns-lists-reason-example"))
                .helper(t!("dns-lists-reason-helper"))
                .into_element(),
        );
        body.push(
            rows(
                p,
                vec![
                    NavRow::new(IconName::Bell, t!("dns-lists-notify"))
                        .trailing(Trailing::Toggle {
                            on: tells,
                            locked: false,
                        })
                        .on_press(move || notify.set(!tells))
                        .into_element(),
                    NavRow::new(IconName::Send, t!("dns-lists-requests"))
                        .trailing(Trailing::Toggle {
                            on: asks,
                            locked: false,
                        })
                        .on_press(move || requests.set(!asks))
                        .into_element(),
                ],
            )
            .into_element(),
        );
        let noisy = tells && preset.is_some_and(|p| p.category == DnsListCategory::Ads);
        body.push(
            hint(
                match (tells, asks) {
                    _ if noisy => t!("dns-lists-noisy"),
                    (true, true) => t!("dns-lists-tells-and-asks"),
                    (true, false) => t!("dns-lists-tells-only"),
                    (false, true) => t!("dns-lists-asks-only"),
                    (false, false) => t!("dns-lists-silent"),
                },
                p,
            )
            .into_element(),
        );
        page(
            StackHeader::new(
                if editing.is_some() {
                    t!("dns-lists-edit")
                } else {
                    t!("dns-lists-new")
                },
                store.back_action(),
            ),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(if editing.is_some() {
                            t!("dns-lists-save")
                        } else {
                            t!("dns-lists-add")
                        })
                        .fill()
                        .loading(*busy.read())
                        .on_press(submit)
                        .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// One list: what it is, how it does, who applies it and what to do with
/// it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsListScreen {
    pub id: DnsListId,
}

impl Component for DnsListScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let lists = use_load(|b| b.dns_lists());
        let rules = use_load(|b| b.dns_rules());
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        let refreshing = use_state(|| false);
        let editor = can_edit(store);
        let found = lists
            .state
            .read()
            .ready()
            .and_then(|lists| lists.iter().find(|list| list.id == id).cloned());
        let refresh = backend.clone();
        let body = loaded(
            &lists.state.read(),
            p,
            move || lists.reload(),
            |_| match &found {
                None => vec![
                    EmptyState::new(
                        IconName::Filter,
                        t!("dns-lists-gone"),
                        t!("dns-lists-gone-body"),
                    )
                    .into_element(),
                ],
                Some(list) => {
                    let mut out = about(list, p);
                    out.extend(applied_by(
                        list,
                        rules.state.read().ready().map_or(&[], Vec::as_slice),
                        editor,
                        store,
                        p,
                    ));
                    if editor {
                        let start = ListStart::Edit(Box::new(list.clone()));
                        let mut actions = vec![
                            NavRow::new(IconName::Pencil, t!("dns-lists-edit"))
                                .on_press(move || {
                                    store.go(Route::DnsListForm(start.clone()));
                                })
                                .into_element(),
                        ];
                        if matches!(list.spec.source, DnsListSource::Url(_)) {
                            actions.push(
                                NavRow::new(IconName::Refresh, t!("dns-lists-refresh"))
                                    .enabled(!*refreshing.read())
                                    .on_press(move || {
                                        run(refreshing, refresh.refresh_dns_list(id), move |r| {
                                            store.snack(match r {
                                                Ok(()) => {
                                                    store.bump();
                                                    Snack::success(
                                                        "dns-lists",
                                                        t!("dns-lists-refreshing"),
                                                    )
                                                }
                                                Err(e) => Snack::error(
                                                    "dns-lists",
                                                    t!("dns-lists-couldn-t-save", e = e),
                                                ),
                                            });
                                        });
                                    })
                                    .into_element(),
                            );
                        }
                        let used = !list.used_by.is_empty();
                        actions.push(
                            NavRow::new(IconName::Trash, t!("dns-lists-delete"))
                                .destructive()
                                .enabled(!used)
                                .on_press(move || confirm.set(true))
                                .into_element(),
                        );
                        out.push(rows(p, actions).into_element());
                        if used {
                            out.push(hint(t!("dns-lists-delete-used"), p).into_element());
                        }
                    }
                    out
                }
            },
        );
        let title = found
            .as_ref()
            .map_or_else(String::new, |list| list.spec.name.clone());
        let name = title.clone();
        page(StackHeader::new(title, store.back_action()), body, None).maybe(*confirm.read(), |r| {
            let backend = backend.clone();
            r.child(ConfirmDialog {
                title: t!("dns-lists-delete-title", name = name),
                body: t!("dns-lists-delete-body").into(),
                confirm: t!("dns-lists-delete").into(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    run(busy, backend.delete_dns_list(id), move |result| {
                        confirm.set(false);
                        if told(store, result, t!("dns-lists-deleted")) {
                            let mut nav = store.nav;
                            nav.write().back_to(|r| *r == Route::DnsLists);
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
    }
}

/// What a list is and how it does.
fn about(list: &DnsList, p: Palette) -> Vec<Element> {
    let mut out = Vec::new();
    if let Some(problem) = list.problem {
        out.push(
            Banner::new(
                Tone::Warning,
                problem_text(problem),
                if list.rules.is_some() {
                    t!("dns-lists-still-in-force")
                } else {
                    t!("dns-lists-blocks-nothing-yet")
                },
            )
            .into_element(),
        );
    }
    if !list.spec.reason.is_empty() {
        out.push(
            card(p)
                .padding(12.)
                .child(text(list.spec.reason.clone(), 14., 400, p.ink).width(Size::fill()))
                .into_element(),
        );
    }
    let (from, source) = match &list.spec.source {
        DnsListSource::Url(url) => (
            t!("dns-lists-origin"),
            list.category()
                .map_or_else(|| host(url), |_| t!("dns-lists-public").to_owned()),
        ),
        DnsListSource::File { name, .. } => (t!("dns-lists-file"), name.clone()),
    };
    let yes_no = |on: bool| {
        if on {
            t!("dns-lists-yes")
        } else {
            t!("dns-lists-no")
        }
    };
    let mut facts = vec![
        DetailRow::text(from, source).into_element(),
        DetailRow::text(
            t!("dns-lists-blocks"),
            list.rules
                .map_or_else(|| t!("dns-lists-not-yet").to_owned(), names),
        )
        .into_element(),
    ];
    if let Some(changed) = list.changed {
        facts
            .push(DetailRow::text(t!("dns-lists-last-change"), changed.to_string()).into_element());
    }
    facts.push(DetailRow::text(t!("dns-lists-notify"), yes_no(list.spec.notify)).into_element());
    facts
        .push(DetailRow::text(t!("dns-lists-requests"), yes_no(list.spec.requests)).into_element());
    out.push(rows(p, facts).into_element());
    out
}

fn host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest).to_owned()
}

/// The rules that name a list.
fn applied_by(
    list: &DnsList,
    rules: &[DnsRule],
    editor: bool,
    store: Store,
    p: Palette,
) -> Vec<Element> {
    let mut items: Vec<Element> = list
        .used_by
        .iter()
        .map(|(id, name)| {
            let rule = rules.iter().find(|rule| rule.id == *id).cloned();
            let open = move || {
                if let Some(rule) = &rule {
                    store.dns.edit(rule);
                    store.go(Route::DnsRule);
                }
            };
            NavRow::new(IconName::Rules, name.clone())
                .on_press(open)
                .into_element()
        })
        .collect();
    let unused = items.is_empty();
    if editor {
        let list = list.clone();
        items.push(
            NavRow::new(IconName::Plus, t!("dns-lists-use-in-rule"))
                .on_press(move || {
                    store.dns.start(DnsRuleForm {
                        name: list.spec.name.clone(),
                        lists: vec![list.id],
                        ..DnsRuleForm::default()
                    });
                    store.go(Route::DnsRule);
                })
                .into_element(),
        );
    }
    let mut out = vec![section(t!("dns-lists-rules"), p).into_element()];
    if !items.is_empty() {
        out.push(rows(p, items).into_element());
    }
    if unused {
        out.push(hint(t!("dns-lists-unused-hint"), p).into_element());
    }
    out
}
