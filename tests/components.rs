//! Page 01 of the Penpot file, family by family: every state a component
//! can be put in without a pointer (hover, pressed and keyboard focus come
//! from interaction and are drawn through the same marks), light on the
//! left and dark on the right, at the boards' 2x scale.

mod common;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use acequia::ui::icons::IconName;
use acequia::ui::kit::{
    Action, BadgeTone, ChipItem, ChipTone, DetailRow, DetailValue, FieldMode, GoneTone, InviteLink,
    LinkState, ListLead, ListRow, Mark, MarkState, PickKind, PickMode, PickerField, PickerRow,
    QrCard, QrState, SecretField, SecretShow, SelectCard, Snack, SnackView, Toggle, checkbox_box,
    keycap, radio_circle,
};
use acequia::ui::theme::{FONTS, Insets, Look, Palette};
use freya::prelude::*;
use freya_testing::TestingRunner;

/// One theme's column of a family.
#[derive(Clone, PartialEq)]
struct Themed {
    dark: bool,
    family: Family,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Family {
    Checkbox,
    Radio,
    PickerRow,
    PickerField,
    SelectCard,
    InviteLink,
    QrCode,
    DetailRow,
    Small,
    Toast,
    Secret,
}

impl Component for Themed {
    fn render(&self) -> impl IntoElement {
        let palette = if self.dark {
            Palette::DARK
        } else {
            Palette::LIGHT
        };
        use_provide_context(move || {
            State::create(Look {
                palette,
                form: acequia::ui::theme::FormFactor::Tray,
                insets: Insets::default(),
                text_scale: 1.,
            })
        });
        let p = palette;
        let mut column = rect()
            .width(Size::px(360.))
            .padding(16.)
            .spacing(12.)
            .background(p.ground)
            .color(p.ink)
            .font_family("Inter");
        for item in items(self.family, p) {
            column = column.child(item);
        }
        column
    }
}

/// Every state of a mark: default, hover, focus, pressed, disabled, error.
fn mark_states() -> [MarkState; 6] {
    let base = MarkState::enabled();
    [
        base,
        MarkState {
            hovered: true,
            ..base
        },
        MarkState {
            focused: true,
            ..base
        },
        MarkState {
            pressed: true,
            ..base
        },
        MarkState {
            enabled: false,
            ..base
        },
        MarkState {
            error: true,
            ..base
        },
    ]
}

fn strip(children: Vec<Element>) -> Element {
    let mut row = rect()
        .horizontal()
        .spacing(16.)
        .cross_align(Alignment::center());
    for c in children {
        row = row.child(c);
    }
    row.into_element()
}

fn items(family: Family, p: Palette) -> Vec<Element> {
    match family {
        Family::Checkbox => [Mark::Off, Mark::On, Mark::Mixed]
            .into_iter()
            .map(|m| {
                strip(
                    mark_states()
                        .into_iter()
                        .map(|s| checkbox_box(m, s, p).into_element())
                        .collect(),
                )
            })
            .collect(),
        Family::Radio => [false, true]
            .into_iter()
            .map(|on| {
                strip(
                    mark_states()
                        .into_iter()
                        .map(|s| radio_circle(on, s, p).into_element())
                        .collect(),
                )
            })
            .collect(),
        Family::PickerRow => vec![
            PickerRow::new(PickMode::Multi(Mark::Off), PickKind::Group, "devs")
                .subtitle("Grupo: 41 personas, 48 dispositivos")
                .on_press(|| {})
                .into_element(),
            PickerRow::new(PickMode::Multi(Mark::On), PickKind::Group, "devs")
                .subtitle("Grupo: 41 personas, 48 dispositivos")
                .on_press(|| {})
                .into_element(),
            PickerRow::new(
                PickMode::Multi(Mark::Mixed),
                PickKind::Group,
                "build-servers",
            )
            .subtitle("Grupo: 3 de 8 dispositivos elegidos")
            .on_press(|| {})
            .into_element(),
            PickerRow::new(PickMode::Multi(Mark::Off), PickKind::Group, "admins")
                .locked("Solo quien es dueño puede asignarlo")
                .into_element(),
            PickerRow::new(PickMode::Single(false), PickKind::Person, "Luciano Gómez")
                .subtitle("luciano@acme.example, 1 dispositivo")
                .on_press(|| {})
                .into_element(),
            PickerRow::new(PickMode::Single(true), PickKind::Person, "Lucía Pérez")
                .subtitle("lucia@acme.example, 2 dispositivos")
                .on_press(|| {})
                .into_element(),
            PickerRow::new(PickMode::Single(false), PickKind::Guest, "lucio-invitado")
                .subtitle("Invitado sin cuenta, 1 dispositivo")
                .on_press(|| {})
                .into_element(),
        ],
        Family::PickerField => {
            let filled = || {
                PickerField::new("Grupos", "Elegir grupos")
                    .count("2 elegidos")
                    .chosen("hogar", Some(Action::new(|| {})))
                    .chosen("devs", Some(Action::new(|| {})))
                    .helper("Define qué ve y a qué llega el dispositivo")
                    .on_press(|| {})
            };
            vec![
                PickerField::new("Grupos", "Elegir grupos")
                    .count("Opcional")
                    .helper("Define qué ve y a qué llega el dispositivo")
                    .on_press(|| {})
                    .into_element(),
                filled().into_element(),
                PickerField::new("Grupos", "Elegir grupos")
                    .count("Ninguno elegido")
                    .error(Some(
                        "Elegí al menos un grupo: define qué ve y a qué llega".into(),
                    ))
                    .on_press(|| {})
                    .into_element(),
                filled().mode(FieldMode::Disabled).into_element(),
                PickerField::new("Grupos", "Elegir grupos")
                    .count("2 elegidos")
                    .chosen("hogar", None)
                    .chosen("devs", None)
                    .helper("Los grupos los fija la regla de la organización")
                    .mode(FieldMode::ReadOnly)
                    .into_element(),
                PickerField::new("Grupos", "Elegir grupos")
                    .count("Opcional")
                    .helper("Define qué ve y a qué llega el dispositivo")
                    .mode(FieldMode::Loading("Cargando grupos".into()))
                    .into_element(),
            ]
        }
        Family::SelectCard => {
            let card = |on: bool, enabled: bool| {
                SelectCard::new(
                    on,
                    "Persona nueva con nombre",
                    "Crea un usuario provisional; si después inicia sesión, conserva sus dispositivos",
                )
                .enabled(enabled)
                .on_press(|| {})
                .into_element()
            };
            vec![
                card(false, true),
                card(true, true),
                card(false, false),
                card(true, false),
            ]
        }
        Family::InviteLink => {
            let link = acequia::backend::mock::demo_invite_link(1);
            vec![
                InviteLink::new(link.clone()).on_copy(|| {}).into_element(),
                InviteLink::new(link)
                    .state(LinkState::Expired)
                    .into_element(),
            ]
        }
        Family::QrCode => vec![
            strip(vec![
                QrCard::new(QrState::Live(acequia::backend::mock::demo_invite_link(1)))
                    .size(156.)
                    .into_element(),
                QrCard::new(QrState::Loading).size(156.).into_element(),
            ]),
            strip(vec![
                QrCard::new(QrState::Gone {
                    icon: IconName::Clock,
                    tone: GoneTone::Danger,
                    title: "Invitación vencida".into(),
                    caption: "Creá una nueva para compartir".into(),
                })
                .size(156.)
                .into_element(),
                QrCard::new(QrState::Gone {
                    icon: IconName::CircleCheck,
                    tone: GoneTone::Success,
                    title: "Usos agotados".into(),
                    caption: "1 de 1 dispositivo ya se unió".into(),
                })
                .size(156.)
                .into_element(),
            ]),
            QrCard::new(QrState::Gone {
                icon: IconName::Ban,
                tone: GoneTone::Danger,
                title: "Invitación revocada".into(),
                caption: "El enlace ya no sirve".into(),
            })
            .size(156.)
            .into_element(),
        ],
        Family::DetailRow => vec![
            acequia::ui::kit::rows(
                p,
                vec![
                    DetailRow::text("Vence", "En 7 días").into_element(),
                    DetailRow::new("Código", DetailValue::Copy("aq-rs3bbeap".into()))
                        .on_press(|| {})
                        .into_element(),
                    DetailRow::new(
                        "Estado",
                        DetailValue::Badge {
                            label: "Activa".into(),
                            icon: Some(IconName::CircleCheck),
                            tone: BadgeTone::Success,
                        },
                    )
                    .into_element(),
                    DetailRow::new("Grupos", DetailValue::Link("hogar, devs".into()))
                        .on_press(|| {})
                        .into_element(),
                    DetailRow::text("IPv4 en este equipo", "").into_element(),
                ],
            )
            .into_element(),
        ],
        Family::Small => vec![
            strip(vec![
                keycap("Ctrl", p).into_element(),
                keycap("D", p).into_element(),
            ]),
            strip(vec![
                ChipItem::new("devs")
                    .tone(ChipTone::Input)
                    .on_press(|| {})
                    .into_element(),
                ChipItem::new("qa")
                    .tone(ChipTone::InputError)
                    .on_press(|| {})
                    .into_element(),
                ChipItem::new("devs")
                    .tone(ChipTone::Selected)
                    .icon_none()
                    .into_element(),
            ]),
            strip(vec![
                Toggle::new(true, "on").into_element(),
                Toggle::new(false, "off").into_element(),
                Toggle::new(true, "on").loading(true).into_element(),
                Toggle::new(false, "off").loading(true).into_element(),
                Toggle::new(true, "on").enabled(false).into_element(),
            ]),
        ],
        Family::Secret => vec![
            SecretField::new(SecretShow::Revealed(
                "aqt_bgbzzc6gzhx6dsbecuxrbtksqgm4vtewugzeuhpzh2cq3pe5m2ka".into(),
            ))
            .on_press(|| {})
            .into_element(),
            SecretField::new(SecretShow::Reveal("aqt_".into()))
                .on_press(|| {})
                .into_element(),
            SecretField::new(SecretShow::Reveal("aqt_".into()))
                .busy(true)
                .into_element(),
            SecretField::new(SecretShow::Masked("whsec_".into())).into_element(),
            strip(vec![
                acequia::ui::kit::status_tile(Some(201), p).into_element(),
                acequia::ui::kit::status_tile(Some(403), p).into_element(),
                acequia::ui::kit::status_tile(Some(503), p).into_element(),
                acequia::ui::kit::status_tile(None, p).into_element(),
                acequia::ui::icons::Icon::new(IconName::Plug, 20., p.ink_muted).into_element(),
                acequia::ui::icons::Icon::new(IconName::Webhook, 20., p.ink_muted).into_element(),
            ]),
            ListRow::new(
                ListLead::Icon {
                    icon: IconName::Key,
                    accent: true,
                },
                "terraform-red",
            )
            .mono()
            .line("Admin de red, 2 permisos, de sergio")
            .chip("Vence en 6 días", ChipTone::Warning)
            .on_press(|| {})
            .into_element(),
        ],
        Family::Toast => {
            let toast = |snack: Snack| Toasted { snack }.into_element();
            vec![
                toast(Snack::success("a", "Dirección copiada")),
                toast(Snack::success("b", "Invitación revocada").action("Deshacer", || {})),
                toast(Snack::info("c", "Reconectando con el coordinador")),
                toast(Snack::warning("d", "Sin conexión al coordinador")),
                toast(Snack::loading("e", "Creando invitación")),
                toast(Snack::error("f", "No se pudo aplicar la regla").action("Reintentar", || {})),
            ]
        }
    }
}

/// A toast with its own hover state, as the snackbar host gives it.
#[derive(Clone, PartialEq)]
struct Toasted {
    snack: Snack,
}

impl Component for Toasted {
    fn render(&self) -> impl IntoElement {
        let hovered = use_state(|| false);
        SnackView {
            snack: self.snack.clone(),
            on_dismiss: Action::new(|| {}),
            hovered,
        }
    }
}

fn render(name: &str, family: Family, height: f32) {
    // The boards' copy is Spanish.
    acequia::ui::language::apply(acequia::ui::language::Lang::Es);
    let (mut runner, ()) = TestingRunner::new(
        move || {
            rect()
                .horizontal()
                .child(Themed {
                    dark: false,
                    family,
                })
                .child(Themed { dark: true, family })
        },
        (720. * 2., height * 2.).into(),
        |_| {},
        2.,
    );
    for (font, bytes) in FONTS {
        runner.set_fonts(HashMap::from([(font, bytes)]));
    }
    runner.set_default_fonts(&["Inter".into()]);
    runner.poll_n(Duration::from_millis(1), 12);
    let texts =
        runner.find_many(|_, element| Label::try_downcast(element).map(|l| l.text.to_string()));
    for text in &texts {
        assert!(
            common::decorative(text).is_none(),
            "{name}: decorative character in {text:?}"
        );
    }
    let dir = std::env::var("SCREENSHOT_DIR").map_or_else(
        |_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("screens"),
        PathBuf::from,
    );
    std::fs::create_dir_all(&dir).expect("screenshot directory");
    runner.render_to_file(dir.join(format!("{name}.png")));
}

#[test]
fn page_01_families() {
    render("C01-checkbox", Family::Checkbox, 120.);
    render("C02-radio", Family::Radio, 90.);
    render("C03-picker-row", Family::PickerRow, 430.);
    render("C04-picker-field", Family::PickerField, 560.);
    render("C05-select-card", Family::SelectCard, 360.);
    render("C06-invite-link", Family::InviteLink, 140.);
    render("C07-qr-code", Family::QrCode, 560.);
    render("C08-detail-row", Family::DetailRow, 290.);
    render("C09-keycap-chip-switch", Family::Small, 150.);
    render("C10-toast", Family::Toast, 380.);
    render("C11-secret-field-status-list-row", Family::Secret, 400.);
}
