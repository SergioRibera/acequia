//! Device records. The coordinator signs each record (device public key, name,
//! organization) with the organization key; nodes check the signature against
//! the organization keys they pin before trusting a peer.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::org::check_dns_label;
use crate::{DeviceId, DnsNameError, OrgId, OrgPublicKey, OrgSignature, OrgSigningKey, bytes};

/// Domain separation tag of the signed device record encoding.
const RECORD_TAG: &[u8] = b"acequia/device-record/v1";

/// Device name: one lowercase DNS label, the device's host name under the
/// organization domain.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeviceName(String);

impl DeviceName {
    /// Longest device name: one DNS label.
    pub const MAX_LEN: usize = 63;

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A device name made from the name the OS shows for this device
    /// (`Ana's MacBook Pro` gives `anas-macbook-pro`, `Teléfono de Ñandú`
    /// gives `telefono-de-nandu`): accents are dropped, apostrophes
    /// removed, every other run of characters outside `a-z0-9` becomes one
    /// dash, and the result is cut to [`Self::MAX_LEN`]. `None` when
    /// nothing usable is left.
    #[must_use]
    pub fn from_host_name(name: &str) -> Option<Self> {
        let mut label = String::with_capacity(name.len().min(Self::MAX_LEN));
        let mut dash = false;
        for c in name.chars() {
            if matches!(c, '\'' | '\u{2019}') {
                continue;
            }
            match fold(c) {
                Some(c) => {
                    if dash && !label.is_empty() {
                        label.push('-');
                    }
                    dash = false;
                    label.push(c);
                }
                None => dash = true,
            }
            if label.len() >= Self::MAX_LEN {
                break;
            }
        }
        label.truncate(Self::MAX_LEN);
        let label = label.trim_end_matches('-');
        Self::try_from(label).ok()
    }
}

/// `c` as a lowercase DNS label character, accents dropped; `None` for
/// separators and anything else.
fn fold(c: char) -> Option<char> {
    let c = match c {
        'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'Á' | 'À' | 'Â' | 'Ä' | 'Ã' | 'Å' => 'a',
        'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => 'i',
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'Ó' | 'Ò' | 'Ô' | 'Ö' | 'Õ' => 'o',
        'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => 'u',
        'ñ' | 'Ñ' => 'n',
        'ç' | 'Ç' => 'c',
        other => other,
    };
    c.is_ascii_alphanumeric().then(|| c.to_ascii_lowercase())
}

impl TryFrom<&str> for DeviceName {
    type Error = DnsNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let name = value.to_ascii_lowercase();
        check_dns_label(&name)?;
        Ok(Self(name))
    }
}

impl TryFrom<String> for DeviceName {
    type Error = DnsNameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl From<DeviceName> for String {
    fn from(name: DeviceName) -> Self {
        name.0
    }
}

impl fmt::Display for DeviceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Static public key of a device on the data plane. Each device generates its
/// own key pair; the coordinator only distributes the public half.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DevicePublicKey(#[serde(with = "bytes")] [u8; 32]);

impl DevicePublicKey {
    /// The key with these bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for DevicePublicKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DevicePublicKey(")?;
        bytes::write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// What the organization vouches for about a device. Its overlay address
/// follows from `id` ([`crate::OrgPrefix::device_address`]).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Device id; its organization is the one that must sign the record.
    pub id: DeviceId,
    /// Host name under the organization domain.
    pub name: DeviceName,
    /// Data-plane public key.
    pub public_key: DevicePublicKey,
}

impl DeviceRecord {
    /// Signs the record with the key of the organization it belongs to.
    ///
    /// # Errors
    ///
    /// [`VerifyError::WrongOrg`] when `key` belongs to another organization.
    pub fn sign(self, key: &OrgSigningKey) -> Result<SignedDeviceRecord, VerifyError> {
        let signer = key.public_key().org_id();
        if signer != self.id.org() {
            return Err(VerifyError::WrongOrg {
                record: self.id.org(),
                signer,
            });
        }
        let signature = key.sign(&self.signed_bytes());
        Ok(SignedDeviceRecord {
            record: self,
            signature,
        })
    }

    /// Canonical encoding covered by the signature. Fixed-size fields in
    /// order, then the length-prefixed name: independent of any wire codec so
    /// signatures survive codec changes.
    fn signed_bytes(&self) -> Vec<u8> {
        let name = self.name.as_str().as_bytes();
        let mut out = Vec::with_capacity(RECORD_TAG.len() + 32 + 16 + 32 + 1 + name.len());
        out.extend_from_slice(RECORD_TAG);
        out.extend_from_slice(self.id.org().as_bytes());
        out.extend_from_slice(self.id.local().as_bytes());
        out.extend_from_slice(self.public_key.as_bytes());
        out.push(
            u8::try_from(name.len())
                .expect("invariant: `DeviceName` is a DNS label of at most 63 bytes"),
        );
        out.extend_from_slice(name);
        out
    }
}

/// A [`DeviceRecord`] with its organization's signature.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignedDeviceRecord {
    record: DeviceRecord,
    signature: OrgSignature,
}

impl SignedDeviceRecord {
    /// The record, after checking its signature against the pinned keys.
    ///
    /// # Errors
    ///
    /// [`VerifyError::UnknownOrg`] when no key is pinned for the record's
    /// organization, [`VerifyError::BadSignature`] when the signature fails.
    pub fn verify(&self, trusted: &TrustedOrgs) -> Result<&DeviceRecord, VerifyError> {
        let org = self.record.id.org();
        let key = trusted.get(org).ok_or(VerifyError::UnknownOrg { org })?;
        if key.verify(&self.record.signed_bytes(), &self.signature) {
            Ok(&self.record)
        } else {
            Err(VerifyError::BadSignature {
                device: self.record.id,
            })
        }
    }

    /// The record without checking the signature: for code that already
    /// verified it (e.g. the coordinator that signed it) or only displays it.
    #[must_use]
    pub const fn unverified(&self) -> &DeviceRecord {
        &self.record
    }

    /// Device id, readable without verification (used as a map key).
    #[must_use]
    pub const fn id(&self) -> DeviceId {
        self.record.id
    }
}

/// Why a device record cannot be trusted or signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// No key is pinned for the organization the record claims.
    #[error("no key pinned for organization {org}")]
    UnknownOrg {
        /// Organization of the record.
        org: OrgId,
    },
    /// The signature does not match the record and the pinned key.
    #[error("invalid organization signature on device {device}")]
    BadSignature {
        /// Device the record describes.
        device: DeviceId,
    },
    /// A key tried to sign a record of another organization.
    #[error("organization {signer} cannot sign a device of organization {record}")]
    WrongOrg {
        /// Organization of the record.
        record: OrgId,
        /// Organization of the signing key.
        signer: OrgId,
    },
}

/// Organization keys a node pins: its own organization today, peered ones
/// with federation. Keys are indexed by the [`OrgId`] they certify.
#[derive(Clone, Debug, Default)]
pub struct TrustedOrgs(BTreeMap<OrgId, OrgPublicKey>);

impl TrustedOrgs {
    /// Pins `key`; returns the organization it certifies.
    pub fn pin(&mut self, key: OrgPublicKey) -> OrgId {
        let org = key.org_id();
        self.0.insert(org, key);
        org
    }

    /// Unpins an organization; its records stop verifying.
    pub fn unpin(&mut self, org: OrgId) -> Option<OrgPublicKey> {
        self.0.remove(&org)
    }

    /// Pinned key of `org`.
    #[must_use]
    pub fn get(&self, org: OrgId) -> Option<&OrgPublicKey> {
        self.0.get(&org)
    }

    /// Verifies every record, batching the signatures of each organization.
    /// Equivalent to calling [`SignedDeviceRecord::verify`] on each record,
    /// except that the batch skips the strict checks (see
    /// `OrgPublicKey::verify_batch`); a batch that fails is checked one by
    /// one to name the bad record.
    ///
    /// # Errors
    ///
    /// The first [`VerifyError`] found.
    pub fn verify_all<'a>(
        &self,
        records: impl IntoIterator<Item = &'a SignedDeviceRecord>,
    ) -> Result<(), VerifyError> {
        let mut by_org: BTreeMap<OrgId, Vec<&SignedDeviceRecord>> = BTreeMap::new();
        for record in records {
            by_org
                .entry(record.record.id.org())
                .or_default()
                .push(record);
        }
        for (org, records) in by_org {
            let key = self.get(org).ok_or(VerifyError::UnknownOrg { org })?;
            let Some(first) = records.first() else {
                continue;
            };
            if records.len() > 1 {
                let messages: Vec<Vec<u8>> = records
                    .iter()
                    .map(|record| record.record.signed_bytes())
                    .collect();
                let slices: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
                let signatures: Vec<OrgSignature> =
                    records.iter().map(|record| record.signature).collect();
                if key.verify_batch(&slices, &signatures) {
                    continue;
                }
            }
            records
                .iter()
                .try_for_each(|record| record.verify(self).map(drop))?;
            if records.len() > 1 {
                // Strict checks accept nothing the batch equation rejects;
                // refuse rather than trust a batch that failed.
                return Err(VerifyError::BadSignature {
                    device: first.record.id,
                });
            }
        }
        Ok(())
    }
}

impl FromIterator<OrgPublicKey> for TrustedOrgs {
    fn from_iter<I: IntoIterator<Item = OrgPublicKey>>(iter: I) -> Self {
        let mut trusted = Self::default();
        for key in iter {
            trusted.pin(key);
        }
        trusted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalId;

    #[test]
    fn host_names_become_device_names() {
        for (host, expected) in [
            ("Ana's MacBook Pro", Some("anas-macbook-pro")),
            ("Ana\u{2019}s iPhone", Some("anas-iphone")),
            ("Teléfono de Ñandú", Some("telefono-de-nandu")),
            ("DESKTOP-4F2K", Some("desktop-4f2k")),
            ("  --Pixel 9 (work)--  ", Some("pixel-9-work")),
            ("laptop.local", Some("laptop-local")),
            ("", None),
            ("---", None),
            ("日本", None),
        ] {
            assert_eq!(
                DeviceName::from_host_name(host)
                    .as_ref()
                    .map(DeviceName::as_str),
                expected,
                "{host}"
            );
        }
        let long = DeviceName::from_host_name(&format!("{}-b", "a".repeat(62))).unwrap();
        assert_eq!(long.as_str(), "a".repeat(62));
        assert_eq!(
            DeviceName::from_host_name(&"x".repeat(100))
                .unwrap()
                .as_str()
                .len(),
            DeviceName::MAX_LEN
        );
    }

    fn record(org: OrgId, name: &str) -> DeviceRecord {
        DeviceRecord {
            id: DeviceId::new(org, LocalId::from([4; 16])),
            name: DeviceName::try_from(name).unwrap(),
            public_key: DevicePublicKey::from([5; 32]),
        }
    }

    #[test]
    fn signed_record_verifies_with_pinned_key() {
        let key = OrgSigningKey::from_secret(&[1; 32]);
        let org = key.public_key().org_id();
        let signed = record(org, "laptop").sign(&key).unwrap();
        let trusted: TrustedOrgs = [key.public_key()].into_iter().collect();
        assert_eq!(signed.verify(&trusted).unwrap().name.as_str(), "laptop");
    }

    #[test]
    fn tampered_record_fails() {
        let key = OrgSigningKey::from_secret(&[1; 32]);
        let org = key.public_key().org_id();
        let mut signed = record(org, "laptop").sign(&key).unwrap();
        signed.record.public_key = DevicePublicKey::from([6; 32]);
        let trusted: TrustedOrgs = [key.public_key()].into_iter().collect();
        assert!(matches!(
            signed.verify(&trusted),
            Err(VerifyError::BadSignature { .. })
        ));
    }

    #[test]
    fn unpinned_org_fails() {
        let key = OrgSigningKey::from_secret(&[1; 32]);
        let signed = record(key.public_key().org_id(), "laptop")
            .sign(&key)
            .unwrap();
        assert!(matches!(
            signed.verify(&TrustedOrgs::default()),
            Err(VerifyError::UnknownOrg { .. })
        ));
    }

    #[test]
    fn foreign_key_cannot_sign() {
        let key = OrgSigningKey::from_secret(&[1; 32]);
        let other = OrgSigningKey::from_secret(&[2; 32]).public_key().org_id();
        assert!(matches!(
            record(other, "laptop").sign(&key),
            Err(VerifyError::WrongOrg { .. })
        ));
    }
}
