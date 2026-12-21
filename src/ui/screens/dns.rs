//! DNS tab: M14, M15, M16 (and the M23 snackbar).

use freya::prelude::*;

use super::network::root_header;
use super::{loaded, page};
use crate::backend::{DnsInfo, Feature};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Banner, EmptyState, Snack, Toggle, Tone, card, hint, interactive, line, meta, rows,
    section, use_interaction,
};
use crate::ui::store::{Store, use_backend, use_live_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Thousands separated by a thin space, as the boards show ("3 112").
#[must_use]
pub fn thousands(n: u32) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsScreen;

impl Component for DnsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let dns = use_live_load(|b| b.dns());
        let backend = use_backend();
        let platform = crate::ui::shell::use_platform();
        let body = loaded(
            &dns.state.read(),
            p,
            move || dns.reload(),
            |info| dns_body(info, p, store, &backend, &platform, dns),
        );
        page(root_header(store), body, None)
    }
}

fn dns_body(
    info: &DnsInfo,
    p: Palette,
    store: Store,
    backend: &crate::backend::BackendHandle,
    platform: &crate::ui::shell::PlatformHandle,
    loader: crate::ui::store::Loader<DnsInfo>,
) -> Vec<Element> {
    let enabled = info.enabled;
    let enforced = info.enforced;
    let backend_toggle = backend.clone();
    let subtitle = if enforced {
        vec![format!("Lo exige la política de {}", info.policy_group)]
    } else if enabled {
        vec![
            format!("Política de {}", info.policy_group),
            format!("{} listas", info.lists),
        ]
    } else {
        vec!["En pausa: tus consultas no se filtran".into()]
    };
    let header = card(p)
        .horizontal()
        .content(Content::flex())
        .cross_align(Alignment::center())
        .spacing(8.)
        .padding((12., 12., 12., 16.))
        .child(
            rect()
                .width(Size::flex(1.))
                .spacing(2.)
                .child(line("Filtro DNS", 16., 600, p.ink))
                .child(meta(&subtitle, 12., p.ink_subtle)),
        )
        .maybe(enforced, |r| {
            r.child(crate::ui::icons::Icon::new(
                IconName::Lock,
                16.,
                p.ink_muted,
            ))
        })
        .child(
            Toggle::new(enabled, "Filtro DNS")
                .locked(enforced)
                .on_change(move || {
                    let future = backend_toggle.set_dns_enabled(!enabled);
                    crate::ui::store::detach(async move {
                        match future.await {
                            Ok(()) => {
                                loader.reload();
                                store.snack(Snack::success(
                                    "dns",
                                    if enabled {
                                        "Filtro DNS en pausa"
                                    } else {
                                        "Filtro DNS activo"
                                    },
                                ));
                            }
                            Err(e) => store.snack(Snack::error(
                                "dns",
                                format!("No se pudo cambiar el filtro: {e}"),
                            )),
                        }
                    });
                }),
        );
    let pct = if info.queries == 0 {
        0
    } else {
        u64::from(info.blocked) * 100 / u64::from(info.queries)
    };
    let stat = |value: String, label: &str| {
        rect()
            .width(Size::flex(1.))
            .spacing(2.)
            .child(line(value, 18., 600, p.ink))
            .child(line(label.to_owned(), 12., 400, p.ink_muted))
    };
    let stats = card(p)
        .horizontal()
        .content(Content::flex())
        .padding((12., 16.))
        .child(stat(thousands(info.blocked_day), "bloqueos, 24 h"))
        .child(stat(thousands(info.queries), "consultas"))
        .child(stat(format!("{pct} %"), "filtrado"));
    let since_start = hint("Consultas y filtrado, desde que arrancó el filtro.", p);
    let mut out = vec![header.into_element()];
    if enforced {
        let platform = platform.clone();
        out.push(
            Banner::new(
                Tone::Info,
                "No se puede pausar",
                format!(
                    "Tu organización exige el filtro en los dispositivos de {}.",
                    info.policy_group
                ),
            )
            .action("Ver política", move || {
                platform.open("https://acme.example/politica-dns");
            })
            .into_element(),
        );
        out.push(stats.into_element());
        out.push(since_start.into_element());
        return out;
    }
    out.push(stats.into_element());
    out.push(since_start.into_element());
    if info.recent.is_empty() {
        out.push(if info.blocked_day == 0 {
            EmptyState::new(
                IconName::Filter,
                "Nada bloqueado en 24 h",
                "Los dominios que filtra tu política de DNS aparecen acá.",
            )
            .into_element()
        } else {
            hint(
                "Este equipo cuenta los dominios bloqueados pero no guarda cuáles fueron.",
                p,
            )
            .into_element()
        });
        return out;
    }
    out.push(section("Bloqueados recientemente", p).into_element());
    let unblock = backend.offers(Feature::RequestUnblock);
    let items = info
        .recent
        .iter()
        .map(|d| {
            let domain = d.domain.clone();
            let backend = backend.clone();
            BlockedRow {
                domain: d.domain.clone(),
                category: d.category.clone(),
                when: d.when.to_string(),
                action: unblock.then(|| {
                    Action::new(move || {
                        let future = backend.request_unblock(domain.clone());
                        let domain = domain.clone();
                        crate::ui::store::detach(async move {
                            store.snack(match future.await {
                                Ok(()) => {
                                    Snack::success("unblock", format!("Pediste habilitar {domain}"))
                                }
                                Err(e) => Snack::error("unblock", format!("No se pudo pedir: {e}")),
                            });
                        });
                    })
                }),
            }
            .into_element()
        })
        .collect();
    out.push(rows(p, items).into_element());
    out.push(
        hint(
            if unblock {
                "¿Algo dejó de andar? Tocá un dominio para pedir que lo habiliten."
            } else {
                "¿Algo dejó de andar? Pedile a quien administra la red que habilite el dominio."
            },
            p,
        )
        .into_element(),
    );
    out
}

#[derive(Clone, PartialEq)]
struct BlockedRow {
    domain: String,
    category: String,
    when: String,
    /// Asks for the domain to be unblocked; `None` when nobody can be asked
    /// from the app.
    action: Option<Action>,
}

impl Component for BlockedRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .height(Size::px(if look.form.is_phone() { 52. } else { 48. }))
            .padding((0., 12.))
            .background(if hovered { p.sunken } else { p.surface })
            .a11y_alt(if self.action.is_some() {
                format!("{}, {}. Pedir que lo habiliten", self.domain, self.category)
            } else {
                format!("{}, {}", self.domain, self.category)
            })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(Shadow::new().inset().spread(2.).color(p.focus))
            })
            .child(crate::ui::icons::Icon::new(IconName::Ban, 14., p.status_blocked).stroke(2.5))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .child(line(self.domain.clone(), 14., 400, p.ink))
                    .child(line(self.category.clone(), 12., 400, p.ink_subtle)),
            )
            .child(line(self.when.clone(), 12., 400, p.ink_subtle));
        interactive(
            el,
            state,
            self.action.is_some(),
            AccessibilityRole::Button,
            self.action.clone(),
        )
    }
}
