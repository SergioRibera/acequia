//! The keys a device may be registered with, and which one to try.
//!
//! Replacing a key takes several steps, any of which a crash or a lost
//! answer can undo or repeat, so for a while the device cannot know which
//! of its keys the coordinator has. It holds every one of them and finds
//! out by authenticating: the next key first (being accepted with it is
//! what makes it the registered one), then the current one, then the one
//! before (a coordinator restored from a backup taken before the
//! replacement knows only that).

use acequia_core::{DevicePublicKey, StaticKeypair};

/// The device's keys.
#[derive(Clone, Debug)]
pub(crate) struct Keyring {
    current: StaticKeypair,
    next: Option<StaticKeypair>,
    previous: Option<StaticKeypair>,
    /// Keys the coordinator refused since it last accepted one.
    refused: Vec<DevicePublicKey>,
}

impl Keyring {
    pub(crate) const fn new(
        current: StaticKeypair,
        next: Option<StaticKeypair>,
        previous: Option<StaticKeypair>,
    ) -> Self {
        Self {
            current,
            next,
            previous,
            refused: Vec::new(),
        }
    }

    /// The key to authenticate with now.
    pub(crate) fn candidate(&self) -> &StaticKeypair {
        [
            self.next.as_ref(),
            Some(&self.current),
            self.previous.as_ref(),
        ]
        .into_iter()
        .flatten()
        .find(|key| !self.refused.contains(&key.device_key()))
        .unwrap_or(&self.current)
    }

    /// The coordinator has another key than `key`; whether one is left to
    /// try.
    pub(crate) fn refuse(&mut self, key: DevicePublicKey) -> bool {
        self.refused.push(key);
        let left = !self.refused.contains(&self.candidate().device_key());
        if !left {
            self.refused.clear();
        }
        left
    }

    /// The coordinator accepted `key`; whether that changes which one the
    /// device uses.
    pub(crate) fn accept(&mut self, key: DevicePublicKey) -> bool {
        self.refused.clear();
        if key == self.current.device_key() {
            return false;
        }
        let taken = if self
            .next
            .as_ref()
            .is_some_and(|next| next.device_key() == key)
        {
            self.next.take()
        } else {
            self.previous.take()
        };
        let Some(taken) = taken else {
            return false;
        };
        self.previous = Some(std::mem::replace(&mut self.current, taken));
        true
    }

    /// The key the coordinator now knows the device moves to.
    pub(crate) fn announce(&mut self, next: StaticKeypair) {
        self.next = Some(next);
    }

    /// The next key, when the coordinator knows it.
    pub(crate) const fn next(&self) -> Option<&StaticKeypair> {
        self.next.as_ref()
    }

    /// Gives up the next key.
    pub(crate) fn forget_next(&mut self) {
        self.next = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> StaticKeypair {
        StaticKeypair::generate().unwrap()
    }

    #[test]
    fn every_key_is_tried_before_giving_up() {
        let (old, now, new) = (key(), key(), key());
        let mut ring = Keyring::new(now.clone(), Some(new.clone()), Some(old.clone()));
        assert_eq!(ring.candidate().device_key(), new.device_key());
        assert!(ring.refuse(new.device_key()));
        assert_eq!(ring.candidate().device_key(), now.device_key());
        assert!(ring.refuse(now.device_key()));
        assert_eq!(ring.candidate().device_key(), old.device_key());
        assert!(!ring.refuse(old.device_key()));
        // Asked again later, it starts over.
        assert_eq!(ring.candidate().device_key(), new.device_key());
    }

    #[test]
    fn the_accepted_key_is_the_current_one() {
        let (now, new) = (key(), key());
        let mut ring = Keyring::new(now.clone(), Some(new.clone()), None);
        assert!(ring.accept(new.device_key()));
        assert!(!ring.accept(new.device_key()));
        assert!(ring.next().is_none());
        // A coordinator restored to before the replacement: back to the
        // old key, the newer one kept in turn.
        assert!(ring.refuse(new.device_key()));
        assert_eq!(ring.candidate().device_key(), now.device_key());
        assert!(ring.accept(now.device_key()));
        assert!(ring.refuse(now.device_key()));
        assert_eq!(ring.candidate().device_key(), new.device_key());
    }
}
