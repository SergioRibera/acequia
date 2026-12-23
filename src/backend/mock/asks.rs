//! What members asked for, in the mock.

use super::{World, initials};
use crate::backend::BackendError;
use crate::backend::types::{
    Ago, Ask, AskBox, AskId, AskState, AskSubject, DeviceId, GroupId, Target, UserId,
};

/// The viewer of the boards.
const ME: &str = "sergio";

fn ask(id: u32, author: &str, subject: AskSubject, note: &str, minutes: u64) -> Ask {
    Ask {
        id: AskId(id),
        author: Target::User {
            id: UserId(id),
            name: author.into(),
            devices: 2,
        },
        author_initials: initials(author),
        from: format!("laptop-{author}"),
        subject,
        note: note.into(),
        when: Ago(minutes * 60),
        state: AskState::Pending,
        decided_by: None,
        decided: None,
        reason: String::new(),
        filtered_by: Vec::new(),
    }
}

/// Two waiting, one of each kind, and one refused.
pub(super) fn seed() -> Vec<Ask> {
    let printer = Target::Device {
        id: DeviceId(6),
        name: "printer-3f".into(),
        owner: "oficina".into(),
    };
    vec![
        ask(
            1,
            "lucia",
            AskSubject::Device(printer),
            "Imprimo los remitos desde casa",
            12,
        ),
        Ask {
            filtered_by: vec![(GroupId(10), "devs".into())],
            ..ask(
                2,
                "ana",
                AskSubject::Domain("cdn.segment.example".into()),
                "",
                95,
            )
        },
        Ask {
            state: AskState::Refused,
            decided_by: Some(ME.into()),
            decided: Some(Ago(86_400)),
            reason: "Es una red de anuncios".into(),
            ..ask(
                3,
                "marta",
                AskSubject::Domain("ads.example".into()),
                "",
                1_500,
            )
        },
    ]
}

impl World {
    /// Records an ask of this device's person; the same one twice is one.
    pub(super) fn ask(&mut self, subject: AskSubject, note: &str) {
        if self
            .asks
            .iter()
            .any(|a| a.author.label() == ME && a.subject == subject && a.state == AskState::Pending)
        {
            return;
        }
        let id = self.fresh_id();
        self.asks.insert(0, ask(id, ME, subject, note, 0));
    }

    pub(super) fn asks_in(&self, mailbox: AskBox) -> Vec<Ask> {
        self.asks
            .iter()
            .filter(|a| match mailbox {
                AskBox::Mine => a.author.label() == ME,
                AskBox::Pending => a.state == AskState::Pending,
                AskBox::Answered => a.state != AskState::Pending,
            })
            .cloned()
            .collect()
    }

    pub(super) fn answer_ask(
        &mut self,
        id: AskId,
        granted: bool,
        reason: String,
    ) -> Result<(), BackendError> {
        let found = self
            .asks
            .iter_mut()
            .find(|a| a.id == id && a.state == AskState::Pending)
            .ok_or_else(|| BackendError::Refused("ese pedido ya tiene respuesta".into()))?;
        found.state = if granted {
            AskState::Granted
        } else {
            AskState::Refused
        };
        found.decided_by = Some(ME.into());
        found.decided = Some(Ago(0));
        found.reason = reason;
        Ok(())
    }
}
