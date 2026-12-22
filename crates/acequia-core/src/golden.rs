//! Golden vectors of the frozen wire and state formats (feature `golden`,
//! tests only).
//!
//! [`generate`] builds a deterministic value of any serde type for every
//! variant of every enum reachable from it, by deserializing from a
//! generator instead of bytes: structs get every field, sequences and maps
//! one entry, options `Some`, numbers, strings and byte strings the first
//! of a fixed list of candidates that the type's own validation accepts
//! (a refused leaf moves to its next candidate, then backtracks). The
//! values depend only on the types' layouts and validation, so encoding
//! them with the real codec gives bytes that change exactly when the wire
//! layout changes.
//!
//! [`check`] compares such encodings with a fixture file of
//! `label value` lines: every line must still decode and re-encode to
//! itself, every sample must equal its line, and a sample without a line
//! (a new variant) fails unless `ACEQUIA_UPDATE_GOLDEN=1`, which appends
//! the missing lines and never rewrites one.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::Path;

use serde::de::{self, DeserializeOwned, DeserializeSeed, Visitor};

use std::net::IpAddr;
use std::num::NonZeroU16;

use crate::{
    CoordinatorEndpoint, CoordinatorKey, EndpointHost, InviteCode, InviteLink, LocalId, OrgDomain,
    OrgId, OrgSigningKey, wire,
};

/// Environment variable that makes [`check`] append missing fixtures.
pub const UPDATE_ENV: &str = "ACEQUIA_UPDATE_GOLDEN";

/// The organization whose ids travel relative in control fixtures.
#[must_use]
pub fn home() -> OrgId {
    signing_key().public_key().org_id()
}

/// The organization key of every fixture.
#[must_use]
pub fn signing_key() -> OrgSigningKey {
    OrgSigningKey::from_secret(&[9; 32])
}

/// One generated value and the variant it was generated for.
#[derive(Debug)]
pub struct Sample<T> {
    /// `Enum::Variant`, unique per type.
    pub label: String,
    /// The value.
    pub value: T,
}

/// What [`generate`] built.
#[derive(Debug)]
pub struct Generated<T> {
    /// One sample per variant reached, in discovery order.
    pub samples: Vec<Sample<T>>,
    /// Variants no value could be built for, with the reason.
    pub uncovered: Vec<String>,
}

/// Builds a value of `T` for every variant of every enum reachable from
/// it, with ids of `home` as the home organization (see `crate::wire`).
#[must_use]
pub fn generate<T: DeserializeOwned>(home: Option<OrgId>) -> Generated<T> {
    let candidates = Candidates::new();
    let mut discovery = Discovery::default();
    let mut samples = Vec::new();
    let mut uncovered = Vec::new();

    match attempt::<T>(&candidates, &Forced::default(), home) {
        Ok(outcome) => {
            let label = outcome.root.map_or_else(
                || "default".to_owned(),
                |(name, variants, index)| label(name, variants, index),
            );
            discovery.record(&outcome.seen, &Forced::default());
            samples.push(Sample {
                label,
                value: outcome.value,
            });
        }
        Err(reason) => uncovered.push(format!("default: {reason}")),
    }

    let mut next = 0;
    while let Some((name, variants, context)) = discovery.enums.get(next).cloned() {
        next += 1;
        for index in 0..variants.len() {
            let index = u32::try_from(index).unwrap_or(u32::MAX);
            if discovery.covered.contains(&(name, index)) {
                continue;
            }
            let mut forced = context.clone();
            forced.0.push((name, index));
            let label = label(name, variants, index);
            match attempt::<T>(&candidates, &forced, home) {
                Ok(outcome) => {
                    discovery.record(&outcome.seen, &forced);
                    samples.push(Sample {
                        label,
                        value: outcome.value,
                    });
                }
                Err(reason) => uncovered.push(format!("{label}: {reason}")),
            }
        }
    }
    Generated { samples, uncovered }
}

/// An enum met while generating, and the variant taken.
type Seen = (&'static str, &'static [&'static str], u32);

/// Enums met so far and the variants already covered.
#[derive(Default)]
struct Discovery {
    /// Enums in discovery order, with the forced variants that reached them.
    enums: Vec<(&'static str, &'static [&'static str], Forced)>,
    known: BTreeSet<&'static str>,
    covered: BTreeSet<(&'static str, u32)>,
}

impl Discovery {
    fn record(&mut self, seen: &[Seen], forced: &Forced) {
        for &(name, variants, index) in seen {
            self.covered.insert((name, index));
            if self.known.insert(name) {
                self.enums.push((name, variants, forced.clone()));
            }
        }
    }
}

fn label(name: &str, variants: &[&str], index: u32) -> String {
    let variant = usize::try_from(index)
        .ok()
        .and_then(|index| variants.get(index))
        .copied()
        .unwrap_or("?");
    format!("{name}::{variant}")
}

/// Decodes a fixture with the real codec and encodes the value again.
pub type Reencode<'a> = dyn Fn(&[u8]) -> Result<Vec<u8>, String> + 'a;

/// How fixture values are written in their file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// Lowercase hex of the bytes.
    Hex,
    /// The bytes as UTF-8 text on one line.
    Text,
}

/// Compares `entries` (label and encoding) with the fixture file at
/// `path`; `reencode` decodes a fixture with the real codec and encodes the
/// value again.
///
/// # Errors
///
/// A report of every fixture that no longer decodes or re-encodes to
/// itself, every sample whose encoding differs from its fixture, and every
/// sample without a fixture (unless [`UPDATE_ENV`] is set, which appends
/// them).
pub fn check(
    path: &Path,
    title: &str,
    form: Form,
    entries: &[(String, Vec<u8>)],
    reencode: &Reencode<'_>,
) -> Result<(), String> {
    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    let mut problems = Vec::new();
    let mut fixtures: HashMap<&str, Vec<u8>> = HashMap::new();
    for line in existing.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((label, value)) = line.split_once(' ') else {
            problems.push(format!("malformed line `{line}`"));
            continue;
        };
        let bytes = match form {
            Form::Hex => {
                let Some(bytes) = from_hex(value) else {
                    problems.push(format!("{label}: not hex"));
                    continue;
                };
                bytes
            }
            Form::Text => value.as_bytes().to_vec(),
        };
        match reencode(&bytes) {
            Ok(again) if again == bytes => {}
            Ok(_) => problems.push(format!("{label}: decodes but re-encodes differently")),
            Err(error) => problems.push(format!("{label}: no longer decodes: {error}")),
        }
        if fixtures.insert(label, bytes).is_some() {
            problems.push(format!("{label}: listed twice"));
        }
    }

    let mut missing = String::new();
    let mut labels = BTreeSet::new();
    for (label, bytes) in entries {
        if !labels.insert(label.as_str()) {
            problems.push(format!("{label}: generated twice"));
            continue;
        }
        match fixtures.get(label.as_str()) {
            Some(fixture) if fixture == bytes => {}
            Some(_) => problems.push(format!(
                "{label}: encoding changed (a frozen layout moved; see docs/compatibility.md)"
            )),
            None => {
                let value = match form {
                    Form::Hex => to_hex(bytes),
                    Form::Text => String::from_utf8_lossy(bytes).into_owned(),
                };
                let _ = writeln!(missing, "{label} {value}");
            }
        }
    }

    if !missing.is_empty() {
        if std::env::var_os(UPDATE_ENV).is_some_and(|value| value == "1") {
            append(path, title, existing.is_empty(), &missing)?;
        } else {
            problems.push(format!(
                "no fixture for (run with {UPDATE_ENV}=1 to append them):\n{missing}"
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("{}:\n{}", path.display(), problems.join("\n")))
    }
}

fn append(path: &Path, title: &str, new: bool, lines: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let mut text = String::new();
    if new {
        let _ = writeln!(
            text,
            "# {title}\n# Frozen (docs/compatibility.md): lines are appended, never changed."
        );
    }
    text.push_str(lines);
    file.write_all(text.as_bytes())
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

/// Variants forced for every occurrence of an enum, by enum name.
#[derive(Clone, Debug, Default)]
struct Forced(Vec<(&'static str, u32)>);

impl Forced {
    fn get(&self, name: &str) -> Option<u32> {
        self.0
            .iter()
            .rev()
            .find(|(forced, _)| *forced == name)
            .map(|&(_, index)| index)
    }
}

/// Values a leaf may take, in the order they are tried. Append-only: a
/// candidate inserted before another changes the samples built from it.
struct Candidates {
    strings: Vec<String>,
    bytes: Vec<Vec<u8>>,
}

impl Candidates {
    fn new() -> Self {
        let key = signing_key().public_key();
        let invite = InviteCode::from_parts(LocalId::from([3; 16]), [4; 20]);
        let strings = vec![
            "a".to_owned(),
            "a.example".to_owned(),
            invite.to_string(),
            CoordinatorKey::from([5; 32]).to_string(),
            "http://127.0.0.1:1/a".to_owned(),
            "a".repeat(43),
            invite_link(&invite),
        ];
        let mut bytes: Vec<Vec<u8>> = [32, 16, 64, 20, 8, 4, 24, 12]
            .into_iter()
            .map(|len| vec![1; len])
            .collect();
        bytes.push(key.as_bytes().to_vec());
        Self { strings, bytes }
    }
}

fn invite_link(code: &InviteCode) -> String {
    let endpoint = CoordinatorEndpoint::new(
        EndpointHost::Ip(IpAddr::from([192, 0, 2, 1])),
        NonZeroU16::MIN,
    );
    OrgDomain::try_from("a.example".to_owned())
        .ok()
        .and_then(|domain| {
            InviteLink::new(
                code.clone(),
                None,
                domain,
                signing_key().public_key(),
                vec![endpoint],
                CoordinatorKey::from([5; 32]),
            )
            .ok()
        })
        .map(|link| link.to_string())
        .unwrap_or_default()
}

const INTEGERS: [u64; 7] = [1, 0, 32, 2, 128, 7, 255];
const SEQUENCE_LENGTHS: [usize; 3] = [1, 0, 2];
const MAX_DEPTH: usize = 64;
const MAX_ATTEMPTS: usize = 20_000;

/// A successful generation.
struct Built<T> {
    value: T,
    /// Every enum met, with the variant taken.
    seen: Vec<(&'static str, &'static [&'static str], u32)>,
    /// The root enum and its variant, when the root is an enum.
    root: Option<(&'static str, &'static [&'static str], u32)>,
}

fn attempt<T: DeserializeOwned>(
    candidates: &Candidates,
    forced: &Forced,
    home: Option<OrgId>,
) -> Result<Built<T>, String> {
    let mut plan: Vec<usize> = Vec::new();
    for _ in 0..MAX_ATTEMPTS {
        let mut run = Run {
            candidates,
            forced,
            plan: &plan,
            picks: Vec::new(),
            alternatives: Vec::new(),
            seen: Vec::new(),
            root: None,
            depth: 0,
        };
        LAST.with(|last| last.set(None));
        match wire::scoped(home, || T::deserialize(&mut run)) {
            Ok(value) => {
                return Ok(Built {
                    value,
                    seen: run.seen,
                    root: run.root,
                });
            }
            Err(error) => {
                let Some(mut at) = error.at else {
                    return Err(error.message);
                };
                let alternatives = run.alternatives;
                plan = run.picks;
                loop {
                    plan.truncate(at + 1);
                    let alternatives = alternatives.get(at).copied().unwrap_or(0);
                    if let Some(pick) = plan.get_mut(at) {
                        *pick += 1;
                        if *pick < alternatives {
                            break;
                        }
                    }
                    if at == 0 {
                        return Err(format!("no candidate fits: {}", error.message));
                    }
                    at -= 1;
                }
            }
        }
    }
    Err("too many attempts".to_owned())
}

thread_local! {
    /// The latest choice made, so an error raised by a type's validation
    /// names the leaf it refused.
    static LAST: Cell<Option<usize>> = const { Cell::new(None) };
}

#[derive(Debug)]
struct GenError {
    message: String,
    at: Option<usize>,
}

impl fmt::Display for GenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GenError {}

impl de::Error for GenError {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self {
            message: message.to_string(),
            at: LAST.with(Cell::get),
        }
    }
}

struct Run<'a> {
    candidates: &'a Candidates,
    forced: &'a Forced,
    plan: &'a [usize],
    picks: Vec<usize>,
    alternatives: Vec<usize>,
    seen: Vec<(&'static str, &'static [&'static str], u32)>,
    root: Option<(&'static str, &'static [&'static str], u32)>,
    depth: usize,
}

impl Run<'_> {
    /// One choice among `alternatives`; the plan's pick, else the first.
    fn choose(&mut self, alternatives: usize) -> usize {
        let at = self.picks.len();
        let pick = self.plan.get(at).copied().unwrap_or(0);
        self.picks.push(pick);
        self.alternatives.push(alternatives);
        LAST.with(|last| last.set(Some(at)));
        pick
    }

    fn integer(&mut self, max: u64) -> u64 {
        let fitting: Vec<u64> = INTEGERS.into_iter().filter(|&n| n <= max).collect();
        let pick = self.choose(fitting.len());
        fitting.get(pick).copied().unwrap_or(0)
    }

    fn enter(&mut self) -> Result<(), GenError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(de::Error::custom("too deep"));
        }
        Ok(())
    }
}

macro_rules! integers {
    ($($method:ident $visit:ident $ty:ty),*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
            let value = self.integer(u64::try_from(<$ty>::MAX).unwrap_or(u64::MAX));
            visitor.$visit(<$ty>::try_from(value).unwrap_or_default())
        }
    )*};
}

impl<'de> de::Deserializer<'de> for &mut Run<'_> {
    type Error = GenError;

    integers!(
        deserialize_u8 visit_u8 u8,
        deserialize_u16 visit_u16 u16,
        deserialize_u32 visit_u32 u32,
        deserialize_u64 visit_u64 u64,
        deserialize_u128 visit_u128 u128,
        deserialize_i8 visit_i8 i8,
        deserialize_i16 visit_i16 i16,
        deserialize_i32 visit_i32 i32,
        deserialize_i64 visit_i64 i64,
        deserialize_i128 visit_i128 i128
    );

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, GenError> {
        Err(de::Error::custom(
            "self-describing data cannot be generated",
        ))
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        let pick = self.choose(2);
        visitor.visit_bool(pick == 0)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        self.choose(1);
        visitor.visit_f32(1.0)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        self.choose(1);
        visitor.visit_f64(1.0)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        self.choose(1);
        visitor.visit_char('a')
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        self.deserialize_string(visitor)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        let strings = &self.candidates.strings;
        let pick = self.choose(strings.len());
        visitor.visit_string(strings.get(pick).cloned().unwrap_or_default())
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        self.deserialize_byte_buf(visitor)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        let bytes = &self.candidates.bytes;
        let pick = self.choose(bytes.len());
        visitor.visit_byte_buf(bytes.get(pick).cloned().unwrap_or_default())
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        if self.choose(2) == 0 {
            self.enter()?;
            let value = visitor.visit_some(&mut *self);
            self.depth -= 1;
            value
        } else {
            visitor.visit_none()
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, GenError> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, GenError> {
        self.enter()?;
        let value = visitor.visit_newtype_struct(&mut *self);
        self.depth -= 1;
        value
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        let pick = self.choose(SEQUENCE_LENGTHS.len());
        let len = SEQUENCE_LENGTHS.get(pick).copied().unwrap_or(0);
        self.enter()?;
        let value = visitor.visit_seq(Elements {
            run: self,
            left: len,
        });
        self.depth -= 1;
        value
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, GenError> {
        self.enter()?;
        let value = visitor.visit_seq(Elements {
            run: &mut *self,
            left: len,
        });
        self.depth -= 1;
        value
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, GenError> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        let pick = self.choose(SEQUENCE_LENGTHS.len());
        let len = SEQUENCE_LENGTHS.get(pick).copied().unwrap_or(0);
        self.enter()?;
        let value = visitor.visit_map(Elements {
            run: self,
            left: len,
        });
        self.depth -= 1;
        value
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, GenError> {
        self.deserialize_tuple(fields.len(), visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, GenError> {
        let index = match self.forced.get(name) {
            Some(index) => {
                self.choose(1);
                index
            }
            None => u32::try_from(self.choose(variants.len())).unwrap_or(u32::MAX),
        };
        self.seen.push((name, variants, index));
        if self.depth == 0 && self.root.is_none() {
            self.root = Some((name, variants, index));
        }
        self.enter()?;
        let value = visitor.visit_enum(Variant {
            run: &mut *self,
            index,
        });
        self.depth -= 1;
        value
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, GenError> {
        Err(de::Error::custom("identifiers are not generated"))
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GenError> {
        visitor.visit_unit()
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

struct Elements<'r, 'a> {
    run: &'r mut Run<'a>,
    left: usize,
}

impl<'de> de::SeqAccess<'de> for Elements<'_, '_> {
    type Error = GenError;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, GenError> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.run).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.left)
    }
}

impl<'de> de::MapAccess<'de> for Elements<'_, '_> {
    type Error = GenError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, GenError> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.run).map(Some)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, GenError> {
        seed.deserialize(&mut *self.run)
    }
}

struct Variant<'r, 'a> {
    run: &'r mut Run<'a>,
    index: u32,
}

impl<'de> de::EnumAccess<'de> for Variant<'_, '_> {
    type Error = GenError;
    type Variant = Self;

    fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Self), GenError> {
        let index = de::value::U32Deserializer::<GenError>::new(self.index);
        Ok((seed.deserialize(index)?, self))
    }
}

impl<'de> de::VariantAccess<'de> for Variant<'_, '_> {
    type Error = GenError;

    fn unit_variant(self) -> Result<(), GenError> {
        Ok(())
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, GenError> {
        seed.deserialize(&mut *self.run)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, GenError> {
        de::Deserializer::deserialize_tuple(&mut *self.run, len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, GenError> {
        de::Deserializer::deserialize_tuple(&mut *self.run, fields.len(), visitor)
    }
}
