//! Text typed on Android's on-screen keyboard, as the key presses
//! Freya's fields take.
//!
//! winit maps only key events on Android and drops `GameActivity`'s text
//! input state, so letters typed on the on-screen keyboard never reached a
//! field. `AcequiaActivity` publishes every change of that state on an
//! early queue as the characters removed from its end and the text added
//! there; the phone shell hands each [`Edit`] to the window as Backspace
//! presses, typed text and Enter for the editor action.

use freya::prelude::{Code, Key, NamedKey};

/// The early queue `AcequiaActivity` publishes on, and its capacity.
pub const CHANNEL: &str = "acequia.soft_keyboard";
pub const CAPACITY: usize = 256;

/// One change of the keyboard's text.
#[derive(Debug, PartialEq, Eq)]
pub struct Edit {
    /// Characters removed from the end.
    pub removed: u32,
    /// Text added after them.
    pub added: String,
}

impl Edit {
    /// `removed` (little-endian `u32`) then the added text in UTF-8.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (count, text) = bytes.split_first_chunk::<4>()?;
        Some(Self {
            removed: u32::from_le_bytes(*count),
            added: String::from_utf8(text.to_vec()).ok()?,
        })
    }

    /// The key presses this edit is, in order.
    #[must_use]
    pub fn keys(&self) -> Vec<(Key, Code)> {
        // Bounded: a selection replaced at once is not a page of text.
        let removed = self.removed.min(4_096);
        let mut keys: Vec<(Key, Code)> = (0..removed)
            .map(|_| (Key::Named(NamedKey::Backspace), Code::Backspace))
            .collect();
        let mut rest = self.added.as_str();
        while !rest.is_empty() {
            let (part, enter, tail) = match rest.split_once('\n') {
                Some((part, tail)) => (part, true, tail),
                None => (rest, false, ""),
            };
            if !part.is_empty() {
                keys.push((Key::Character(part.to_owned()), Code::Unidentified));
            }
            if enter {
                keys.push((Key::Named(NamedKey::Enter), Code::Enter));
            }
            rest = tail;
        }
        keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(removed: u32, added: &str) -> Vec<u8> {
        let mut bytes = removed.to_le_bytes().to_vec();
        bytes.extend_from_slice(added.as_bytes());
        bytes
    }

    #[test]
    fn edits_decode_and_become_key_presses() {
        let typed = Edit::decode(&edit(0, "ñá")).expect("valid edit");
        assert_eq!(
            typed.keys(),
            vec![(Key::Character("ñá".into()), Code::Unidentified)]
        );
        let corrected = Edit::decode(&edit(2, "la\n")).expect("valid edit");
        assert_eq!(
            corrected.keys(),
            vec![
                (Key::Named(NamedKey::Backspace), Code::Backspace),
                (Key::Named(NamedKey::Backspace), Code::Backspace),
                (Key::Character("la".into()), Code::Unidentified),
                (Key::Named(NamedKey::Enter), Code::Enter),
            ]
        );
        assert_eq!(Edit::decode(&[1, 0]), None);
        assert_eq!(
            Edit::decode(&edit(0, "")).map(|e| e.keys()),
            Some(Vec::new())
        );
        assert_eq!(Edit::decode(&[0, 0, 0, 0, 0xff]), None);
    }
}
