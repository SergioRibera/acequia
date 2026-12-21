//! The language the interface is shown in: the first of the system's
//! preferred languages the catalogs cover (istmo's system info, English
//! when none is), unless Ajustes picks one.

pub use acequia_i18n::Lang;

/// Language the person picked in Ajustes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LanguageChoice {
    /// Follow the system's preferred languages, live.
    #[default]
    System,
    English,
    Spanish,
}

impl LanguageChoice {
    /// Every choice, in the order Ajustes offers them.
    pub const ALL: [Self; 3] = [Self::System, Self::English, Self::Spanish];

    /// The language shown, with `system` the OS's preferred languages
    /// (BCP-47 tags, most preferred first).
    #[must_use]
    pub fn resolve(self, system: &[String]) -> Lang {
        match self {
            Self::System => Lang::negotiate(system),
            Self::English => Lang::En,
            Self::Spanish => Lang::Es,
        }
    }

    /// How the settings file writes it.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::English => "en",
            Self::Spanish => "es",
        }
    }

    /// The choice a settings file names.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|choice| choice.key() == key)
    }
}

/// Shows text in `lang` from now on, in this process and on this thread
/// (tests render several windows on several threads at once).
pub fn apply(lang: Lang) {
    acequia_i18n::set_language(lang);
    acequia_i18n::set_thread_language(Some(lang));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_language_is_followed_unless_one_is_picked() {
        let system = vec!["fr-FR".to_owned(), "es-AR".to_owned()];
        assert_eq!(LanguageChoice::System.resolve(&system), Lang::Es);
        assert_eq!(LanguageChoice::System.resolve(&["de".to_owned()]), Lang::En);
        assert_eq!(LanguageChoice::English.resolve(&system), Lang::En);
        assert_eq!(LanguageChoice::Spanish.resolve(&[]), Lang::Es);
        for choice in LanguageChoice::ALL {
            assert_eq!(LanguageChoice::from_key(choice.key()), Some(choice));
        }
    }
}
