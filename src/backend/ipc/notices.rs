//! The coordinator's notices as the person reads them
//! (design/policy-editor.md 3.4): the text, where a tap leads, and whether
//! it goes to the OS or a snackbar.

use std::collections::HashMap;

use acequia_core::control::admin::{AccessEvent, AdminEvent, Notice as CoreNotice, WebhookPause};

use super::state::{Directory, Ids};
use crate::backend::types::{Notice, NoticeChannel};

/// Seconds a posture notice of one check is not repeated.
const POSTURE_QUIET_SECS: i64 = 24 * 60 * 60;

/// Posture notices already shown, by check, with when.
#[derive(Debug, Default)]
pub(super) struct PostureShown(HashMap<String, i64>);

impl PostureShown {
    /// Whether `checks` include one not shown in the last day; records them.
    fn fresh(&mut self, checks: &[String], now: i64) -> bool {
        let mut fresh = false;
        for check in checks {
            let last = self.0.get(check).copied();
            if last.is_none_or(|at| now.saturating_sub(at) >= POSTURE_QUIET_SECS) {
                self.0.insert(check.clone(), now);
                fresh = true;
            }
        }
        fresh
    }
}

fn notice(
    id: String,
    title: &str,
    body: String,
    action: Option<&str>,
    link: String,
    channel: NoticeChannel,
) -> Notice {
    Notice {
        id,
        title: title.to_owned(),
        body,
        action: action.map(str::to_owned),
        link,
        channel,
    }
}

/// The notice to show for `pushed`, if any. `PolicyChanged` shows
/// nothing: it only refreshes what the screens read.
pub(super) fn describe(
    pushed: &CoreNotice,
    dir: &Directory,
    ids: &mut Ids,
    shown: &mut PostureShown,
    now: i64,
) -> Option<Notice> {
    match pushed {
        CoreNotice::Admin(event) => Some(admin(event, dir, ids)),
        CoreNotice::Access(event) => access(event, dir, shown, now),
        CoreNotice::PolicyChanged { .. } => None,
    }
}

fn admin(event: &AdminEvent, dir: &Directory, ids: &mut Ids) -> Notice {
    match event {
        AdminEvent::RequestCreated {
            id,
            author,
            summary,
        } => {
            let local = ids.request(*id).0;
            notice(
                format!("request:{local}"),
                "Solicitud de cambio",
                format!("{} pide: {summary}", dir.user_name(*author)),
                Some("Revisar"),
                format!("acequia://requests/{local}"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::RequestDecided {
            id,
            approved,
            by,
            reason,
            version,
        } => {
            let local = ids.request(*id).0;
            let by = dir.user_name(*by);
            let (title, body) = if *approved {
                (
                    "Solicitud aprobada",
                    version.map_or_else(
                        || format!("{by} aprobó tu cambio."),
                        |v| format!("{by} aprobó tu cambio. Ya está aplicado como v{v}."),
                    ),
                )
            } else if reason.is_empty() {
                ("Solicitud rechazada", format!("{by} rechazó tu cambio."))
            } else {
                (
                    "Solicitud rechazada",
                    format!("{by} rechazó tu cambio: {reason}"),
                )
            };
            notice(
                format!("request:{local}"),
                title,
                body,
                Some("Ver"),
                format!("acequia://requests/{local}"),
                NoticeChannel::Adaptive,
            )
        }
        AdminEvent::RequestStale { id, changed_in } => {
            let local = ids.request(*id).0;
            notice(
                format!("request:{local}"),
                "Tu solicitud quedó desactualizada",
                format!("La regla cambió en v{changed_in}. Actualizala para que se pueda aprobar."),
                Some("Actualizar"),
                format!("acequia://requests/{local}"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::RequestExpired { id } => {
            let local = ids.request(*id).0;
            notice(
                format!("request:{local}"),
                "Venció tu solicitud de cambio",
                String::new(),
                Some("Ver"),
                format!("acequia://requests/{local}"),
                NoticeChannel::Snackbar,
            )
        }
        AdminEvent::ExitNodeAdvertised { device, region } => {
            let local = ids.device(*device).0;
            let name = dir.device_name(*device);
            notice(
                format!("exit:{local}"),
                "Nuevo exit node para aprobar",
                format!("{name} ofrece salir a internet desde {region}."),
                Some("Revisar"),
                "acequia://exit-nodes".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::ExitNodeDown { device } => {
            let local = ids.device(*device).0;
            let name = dir.device_name(*device);
            notice(
                format!("exit:{local}"),
                &format!("{name} sin conexión"),
                "El exit node no responde.".to_owned(),
                Some("Ver"),
                "acequia://exit-nodes".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::ExitNodeUp { device } => {
            let local = ids.device(*device).0;
            let name = dir.device_name(*device);
            notice(
                format!("exit:{local}"),
                &format!("{name} volvió"),
                "El exit node responde otra vez.".to_owned(),
                None,
                "acequia://exit-nodes".to_owned(),
                NoticeChannel::Adaptive,
            )
        }
        AdminEvent::DeviceAwaitingApproval {
            device,
            name,
            owner,
        } => {
            let local = ids.device(*device).0;
            notice(
                format!("approval:{local}"),
                "Dispositivo para aprobar",
                format!("{name} de {} espera aprobación.", dir.user_name(*owner)),
                Some("Revisar"),
                "acequia://approvals".to_owned(),
                NoticeChannel::Os,
            )
        }
        AdminEvent::TokenWithoutExpiry { token, name, by } => {
            let local = token.local();
            notice(
                format!("token:{local}"),
                "Token sin vencimiento",
                format!("{} creó {name}, que no vence nunca.", dir.user_name(*by)),
                Some("Ver"),
                format!("acequia://integrations/tokens/{local}"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::WebhookFailing {
            webhook,
            name,
            status,
            ..
        } => {
            let local = webhook.local();
            notice(
                format!("webhook:{local}"),
                &format!("{name} falla"),
                match status {
                    Some(status) => format!("Responde {status} desde hace 1 hora."),
                    None => "No responde desde hace 1 hora.".to_owned(),
                },
                Some("Ver entregas"),
                format!("acequia://integrations/webhooks/{local}"),
                NoticeChannel::Os,
            )
        }
        AdminEvent::WebhookPaused {
            webhook,
            name,
            pause,
        } => {
            let local = webhook.local();
            notice(
                format!("webhook:{local}"),
                &format!("{name} pausado"),
                match pause {
                    WebhookPause::Gone => {
                        "El receptor respondió 410: ya no existe.".to_owned()
                    }
                    WebhookPause::Failing { .. } | WebhookPause::Manual => {
                        "Falló durante 3 días; los eventos se guardan.".to_owned()
                    }
                },
                Some("Ver"),
                format!("acequia://integrations/webhooks/{local}"),
                NoticeChannel::Os,
            )
        }
    }
}

fn access(
    event: &AccessEvent,
    dir: &Directory,
    shown: &mut PostureShown,
    now: i64,
) -> Option<Notice> {
    match event {
        AccessEvent::PostureFailing { checks, .. } => {
            let names: Vec<String> = checks
                .iter()
                .map(|check| super::convert::app_check(*check).phrase().to_owned())
                .collect();
            if !shown.fresh(&names, now) {
                return None;
            }
            Some(notice(
                "posture:self".to_owned(),
                "Falta un requisito",
                format!("Sin {} perdés acceso a una regla.", names.join(" ni ")),
                Some("Cómo resolverlo"),
                "acequia://posture".to_owned(),
                NoticeChannel::Os,
            ))
        }
        AccessEvent::PostureOk => Some(notice(
            "posture:self".to_owned(),
            "Ya cumplís los requisitos",
            String::new(),
            None,
            "acequia://posture".to_owned(),
            NoticeChannel::Snackbar,
        )),
        AccessEvent::AccessRevoked { peer } => Some(notice(
            "access:self".to_owned(),
            "Cambió tu acceso",
            format!("Ya no podés acceder a {}.", dir.device_name(*peer)),
            Some("Ver detalles"),
            "acequia://network".to_owned(),
            NoticeChannel::Os,
        )),
        AccessEvent::ScheduleEnding { .. } => Some(notice(
            "access:self".to_owned(),
            "Tu acceso termina pronto",
            "Las conexiones de una regla con horario se cortan en 5 minutos.".to_owned(),
            None,
            "acequia://network".to_owned(),
            NoticeChannel::Os,
        )),
        AccessEvent::DeviceApproved => Some(notice(
            "approval:self".to_owned(),
            "Dispositivo aprobado",
            "Un admin aprobó este dispositivo. Ya estás en la red.".to_owned(),
            None,
            "acequia://network".to_owned(),
            NoticeChannel::Adaptive,
        )),
        AccessEvent::DeviceRejected => Some(notice(
            "approval:self".to_owned(),
            "Dispositivo rechazado",
            "Un admin rechazó este dispositivo.".to_owned(),
            None,
            "acequia://network".to_owned(),
            NoticeChannel::Os,
        )),
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::control::admin::AdminEvent;
    use acequia_core::{ChangeRequestId, LocalId, OrgId, PostureCheck, UserId};

    use super::*;

    #[test]
    fn notices_follow_the_design_table() {
        let dir = Directory::default();
        let mut ids = Ids::default();
        let mut shown = PostureShown::default();
        let org = OrgId::from([1; 32]);
        let id = ChangeRequestId::new(org, LocalId::from([2; 16]));
        let created = describe(
            &CoreNotice::Admin(AdminEvent::RequestCreated {
                id,
                author: UserId::new(org, LocalId::from([3; 16])),
                summary: "activar una regla".to_owned(),
            }),
            &dir,
            &mut ids,
            &mut shown,
            0,
        )
        .unwrap();
        assert_eq!(created.channel, NoticeChannel::Os);
        assert_eq!(created.id, "request:1");
        assert_eq!(created.link, "acequia://requests/1");
        let decided = describe(
            &CoreNotice::Admin(AdminEvent::RequestDecided {
                id,
                approved: true,
                by: UserId::new(org, LocalId::from([4; 16])),
                reason: String::new(),
                version: Some(17),
            }),
            &dir,
            &mut ids,
            &mut shown,
            0,
        )
        .unwrap();
        assert_eq!(decided.channel, NoticeChannel::Adaptive);
        assert!(decided.body.ends_with("v17."), "{}", decided.body);
        assert!(
            describe(
                &CoreNotice::PolicyChanged { version: 3 },
                &dir,
                &mut ids,
                &mut shown,
                0
            )
            .is_none()
        );

        // Posture: once per check and day.
        let failing = CoreNotice::Access(AccessEvent::PostureFailing {
            checks: vec![PostureCheck::DiskEncrypted],
            rule: None,
        });
        assert!(describe(&failing, &dir, &mut ids, &mut shown, 100).is_some());
        assert!(describe(&failing, &dir, &mut ids, &mut shown, 200).is_none());
        assert!(
            describe(
                &failing,
                &dir,
                &mut ids,
                &mut shown,
                100 + POSTURE_QUIET_SECS
            )
            .is_some()
        );
    }
}
