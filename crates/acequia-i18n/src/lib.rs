//! The text acequia shows, in English and Spanish.
//!
//! Catalogs are [Fluent](https://projectfluent.org/) files under
//! `locales/<language>/`, embedded at build time. Messages are looked up by
//! id with [`t!`]: without arguments it gives a `&'static str` (each
//! message is resolved once per language), with arguments a `String`.
//! Plurals, selectors and every other rule live in the catalogs.
//!
//! The language is process-wide ([`set_language`]); a thread can take
//! another one for itself ([`set_thread_language`]), which tests use to
//! render the same interface in both languages at once.

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use unic_langid::LanguageIdentifier;

pub mod catalog;

/// A language the catalogs cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum Lang {
    /// English, also what unsupported languages fall back to.
    #[default]
    En,
    /// Spanish.
    Es,
}

impl Lang {
    /// Every language, in the order the catalogs list them.
    pub const ALL: [Self; 2] = [Self::En, Self::Es];

    /// The language's BCP-47 primary subtag.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Es => "es",
        }
    }

    /// The language a BCP-47 or POSIX tag (`es-AR`, `es_ES.UTF-8`, `en`)
    /// names, when the catalogs cover it.
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        let primary = tag
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Self::En),
            "es" => Some(Self::Es),
            _ => None,
        }
    }

    /// The first covered language of `preferred` (most preferred first),
    /// English when none is.
    #[must_use]
    pub fn negotiate<I>(preferred: I) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        preferred
            .into_iter()
            .find_map(|tag| Self::from_tag(tag.as_ref()))
            .unwrap_or_default()
    }

    const fn index(self) -> u8 {
        match self {
            Self::En => 0,
            Self::Es => 1,
        }
    }

    const fn from_index(index: u8) -> Self {
        match index {
            1 => Self::Es,
            _ => Self::En,
        }
    }

    fn id(self) -> LanguageIdentifier {
        match self {
            Self::En => LanguageIdentifier::from_parts(
                unic_langid::subtags::Language::from_bytes(b"en").unwrap_or_default(),
                None,
                None,
                &[],
            ),
            Self::Es => LanguageIdentifier::from_parts(
                unic_langid::subtags::Language::from_bytes(b"es").unwrap_or_default(),
                None,
                None,
                &[],
            ),
        }
    }
}

impl fmt::Display for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

static LANGUAGE: AtomicU8 = AtomicU8::new(0);

thread_local! {
    #[allow(
        clippy::missing_const_for_thread_local,
        reason = "the initializer is const; clippy for Android targets still flags the expansion"
    )]
    static THREAD_LANGUAGE: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// The language text is shown in on this thread.
#[must_use]
pub fn language() -> Lang {
    THREAD_LANGUAGE
        .with(Cell::get)
        .unwrap_or_else(|| Lang::from_index(LANGUAGE.load(Ordering::Relaxed)))
}

/// Shows text in `lang` on every thread that has not chosen its own.
pub fn set_language(lang: Lang) {
    LANGUAGE.store(lang.index(), Ordering::Relaxed);
}

/// Shows text in `lang` on this thread only; `None` follows the process
/// again.
pub fn set_thread_language(lang: Option<Lang>) {
    THREAD_LANGUAGE.with(|cell| cell.set(lang));
}

struct Bundles {
    en: FluentBundle<FluentResource>,
    es: FluentBundle<FluentResource>,
}

impl Bundles {
    const fn get(&self, lang: Lang) -> &FluentBundle<FluentResource> {
        match lang {
            Lang::En => &self.en,
            Lang::Es => &self.es,
        }
    }
}

fn bundle(lang: Lang) -> &'static FluentBundle<FluentResource> {
    static BUNDLES: OnceLock<Bundles> = OnceLock::new();
    BUNDLES
        .get_or_init(|| Bundles {
            en: build(Lang::En),
            es: build(Lang::Es),
        })
        .get(lang)
}

fn build(lang: Lang) -> FluentBundle<FluentResource> {
    let mut bundle = FluentBundle::new_concurrent(vec![lang.id()]);
    // Unicode isolation marks around variables would reach the screen as
    // invisible characters; every catalog is left to right.
    bundle.set_use_isolating(false);
    for (_, source) in catalog::sources(lang) {
        // Syntax errors and duplicates are refused by the catalog tests;
        // whatever parsed is still served.
        let resource = FluentResource::try_new((*source).to_owned()).unwrap_or_else(|(r, _)| r);
        bundle.add_resource_overriding(resource);
    }
    bundle
}

fn resolve(lang: Lang, key: &str, args: Option<&FluentArgs<'_>>) -> Option<String> {
    let bundle = bundle(lang);
    let pattern = bundle.get_message(key)?.value()?;
    let mut errors = Vec::new();
    Some(
        bundle
            .format_pattern(pattern, args, &mut errors)
            .into_owned(),
    )
}

/// The message `key` in the current language, or the key itself when no
/// catalog has it.
#[must_use]
pub fn message(key: &'static str) -> &'static str {
    message_in(language(), key)
}

/// The message `key` in `lang`, resolved once and kept for the life of the
/// process (messages are few and small).
#[must_use]
pub fn message_in(lang: Lang, key: &'static str) -> &'static str {
    static RESOLVED: OnceLock<Mutex<HashMap<(Lang, &'static str), &'static str>>> = OnceLock::new();
    let resolved = RESOLVED.get_or_init(Mutex::default);
    let mut resolved = resolved
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    resolved.entry((lang, key)).or_insert_with(|| {
        resolve(lang, key, None).map_or(key, |text| Box::leak(text.into_boxed_str()))
    })
}

/// The message `key` with `args`, in the current language; the key itself
/// when no catalog has it.
#[must_use]
pub fn format(key: &str, args: &[(&str, Arg)]) -> String {
    format_in(language(), key, args)
}

/// The message `key` with `args`, in `lang`.
#[must_use]
pub fn format_in(lang: Lang, key: &str, args: &[(&str, Arg)]) -> String {
    let mut fluent = FluentArgs::with_capacity(args.len());
    for (name, Arg(value)) in args {
        fluent.set(*name, value.clone());
    }
    resolve(lang, key, Some(&fluent)).unwrap_or_else(|| key.to_owned())
}

/// A message argument: a number (plural rules select on it) or text.
#[derive(Debug, Clone, PartialEq)]
pub struct Arg(FluentValue<'static>);

impl Arg {
    /// A number argument.
    #[must_use]
    pub fn number(value: f64) -> Self {
        Self(FluentValue::from(value))
    }

    /// A text argument.
    #[must_use]
    pub fn text(value: impl Into<String>) -> Self {
        Self(FluentValue::from(value.into()))
    }
}

/// The message `key` in the current language: `t!("key")` is a
/// `&'static str`, `t!("key", name = value, …)` a `String`. Values that
/// are numbers select plural forms; anything else is shown through
/// `Display`.
#[macro_export]
macro_rules! t {
    ($key:literal) => {
        $crate::message($key)
    };
    ($key:literal, $($name:ident = $value:expr),+ $(,)?) => {{
        #[allow(unused_imports, reason = "one of the two applies per argument")]
        use $crate::__private::{DisplayArg as _, NumberArg as _};
        $crate::format(
            $key,
            &[$((stringify!($name), (&$crate::__private::Wrap(&$value)).to_arg())),+],
        )
    }};
}

#[doc(hidden)]
pub mod __private {
    //! Picks a number or a text argument by autoref: `NumberArg` is found
    //! first, on `Wrap<T>`, when `T` is a number; `DisplayArg` on
    //! `&Wrap<T>` otherwise.

    use std::fmt::Display;

    use super::Arg;

    #[derive(Debug)]
    pub struct Wrap<'a, T: ?Sized>(pub &'a T);

    pub trait Number: Copy {
        fn to_f64(self) -> f64;
    }

    macro_rules! numbers {
        ($($ty:ty),*) => {$(
            impl Number for $ty {
                #[allow(
                    clippy::cast_precision_loss,
                    clippy::cast_lossless,
                    reason = "counts shown to people; which lint fires depends on the type"
                )]
                fn to_f64(self) -> f64 {
                    self as f64
                }
            }
        )*};
    }

    numbers!(
        u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64
    );

    pub trait NumberArg {
        fn to_arg(&self) -> Arg;
    }

    impl<T: Number> NumberArg for Wrap<'_, T> {
        fn to_arg(&self) -> Arg {
            Arg::number(self.0.to_f64())
        }
    }

    pub trait DisplayArg {
        fn to_arg(&self) -> Arg;
    }

    impl<T: Display + ?Sized> DisplayArg for &Wrap<'_, T> {
        fn to_arg(&self) -> Arg {
            Arg::text(self.0.to_string())
        }
    }
}
