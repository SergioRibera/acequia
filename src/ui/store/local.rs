//! Settings kept by the app itself (not by the service), in a small text
//! file of the app's data directory: one `key = value` per line, unknown
//! keys and malformed lines ignored, so older and newer builds read each
//! other's files.

use std::path::{Path, PathBuf};

use crate::ui::language::LanguageChoice;
use crate::ui::theme::ThemeMode;

/// File name inside the app's data directory.
const FILE_NAME: &str = "settings";

/// Settings kept by the app itself.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches and flags, each its own line of the file"
)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LocalSettings {
    /// Desktop: start with the system (the shown value is istmo's).
    pub autostart: bool,
    /// Notices become OS notifications ("Avisos de acequia").
    pub notifications: bool,
    /// Android: the person said Xiaomi's autostart permission is on.
    pub xiaomi_autostart_confirmed: bool,
    /// Android: the first-connection permission flow ran.
    pub background_flow_done: bool,
    /// Android: the home banner about background running stays hidden
    /// until then (Unix seconds).
    pub background_banner_snoozed_until: u64,
    /// The newer version the person was last told about.
    pub update_told: String,
    /// When (Unix seconds).
    pub update_told_at: u64,
    /// The owner hid the first steps of a new organization.
    pub first_steps_hidden: bool,
    /// The language picked in Ajustes ("Idioma").
    pub language: LanguageChoice,
}

impl Default for LocalSettings {
    fn default() -> Self {
        Self {
            autostart: true,
            notifications: true,
            xiaomi_autostart_confirmed: false,
            background_flow_done: false,
            background_banner_snoozed_until: 0,
            update_told: String::new(),
            update_told_at: 0,
            first_steps_hidden: false,
            language: LanguageChoice::System,
        }
    }
}

/// What the settings file holds.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Saved {
    /// The theme chosen in Ajustes, if one was saved.
    pub theme: Option<ThemeMode>,
    /// Everything else.
    pub local: LocalSettings,
}

impl Saved {
    /// Reads `text`; anything it does not name keeps its default.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut saved = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            let flag = || match value {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            let local = &mut saved.local;
            match key.trim() {
                "theme" => {
                    saved.theme = match value {
                        "system" => Some(ThemeMode::System),
                        "light" => Some(ThemeMode::Light),
                        "dark" => Some(ThemeMode::Dark),
                        _ => saved.theme,
                    };
                }
                "notices" => local.notifications = flag().unwrap_or(local.notifications),
                "autostart" => local.autostart = flag().unwrap_or(local.autostart),
                "xiaomi_autostart_confirmed" => {
                    local.xiaomi_autostart_confirmed =
                        flag().unwrap_or(local.xiaomi_autostart_confirmed);
                }
                "background_flow_done" => {
                    local.background_flow_done = flag().unwrap_or(local.background_flow_done);
                }
                "first_steps_hidden" => {
                    local.first_steps_hidden = flag().unwrap_or(local.first_steps_hidden);
                }
                "update_told" => value.clone_into(&mut local.update_told),
                "update_told_at" => {
                    local.update_told_at = value.parse().unwrap_or(local.update_told_at);
                }
                "language" => {
                    local.language = LanguageChoice::from_key(value).unwrap_or(local.language);
                }
                "background_banner_snoozed_until" => {
                    local.background_banner_snoozed_until = value
                        .parse()
                        .unwrap_or(local.background_banner_snoozed_until);
                }
                _ => {}
            }
        }
        saved
    }

    /// The file's text.
    #[must_use]
    pub fn render(&self) -> String {
        let theme = match self.theme.unwrap_or_default() {
            ThemeMode::System => "system",
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
        };
        let local = &self.local;
        format!(
            "theme = {theme}\nlanguage = {}\nnotices = {}\nautostart = {}\n\
             xiaomi_autostart_confirmed = {}\nbackground_flow_done = {}\n\
             background_banner_snoozed_until = {}\n\
             update_told = {}\nupdate_told_at = {}\n\
             first_steps_hidden = {}\n",
            local.language.key(),
            local.notifications,
            local.autostart,
            local.xiaomi_autostart_confirmed,
            local.background_flow_done,
            local.background_banner_snoozed_until,
            local.update_told,
            local.update_told_at,
            local.first_steps_hidden,
        )
    }
}

/// Where the settings live; nowhere for test windows and screenshots.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SettingsFile(Option<PathBuf>);

impl SettingsFile {
    /// The file at `path`.
    #[must_use]
    pub const fn at(path: PathBuf) -> Self {
        Self(Some(path))
    }

    /// The file in `dir`, the app's data directory.
    #[must_use]
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        Self::at(dir.as_ref().join(FILE_NAME))
    }

    /// What was saved; defaults when nothing was or it cannot be read.
    #[must_use]
    pub fn load(&self) -> Saved {
        let Some(path) = &self.0 else {
            return Saved::default();
        };
        match std::fs::read_to_string(path) {
            Ok(text) => Saved::parse(&text),
            Err(error) => {
                if error.kind() != std::io::ErrorKind::NotFound {
                    log::warn!("the app's settings were not read: {error}");
                }
                Saved::default()
            }
        }
    }

    /// Writes `saved`, replacing the file in one rename.
    pub fn save(&self, saved: &Saved) {
        let Some(path) = &self.0 else {
            return;
        };
        if let Some(dir) = path.parent()
            && let Err(error) = std::fs::create_dir_all(dir)
        {
            log::warn!("the app's settings were not saved: {error}");
            return;
        }
        let temporary = path.with_extension("new");
        let written = std::fs::write(&temporary, saved.render())
            .and_then(|()| std::fs::rename(&temporary, path));
        if let Err(error) = written {
            log::warn!("the app's settings were not saved: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_through_text() {
        let saved = Saved {
            theme: Some(ThemeMode::Dark),
            local: LocalSettings {
                autostart: false,
                notifications: false,
                xiaomi_autostart_confirmed: true,
                background_flow_done: true,
                background_banner_snoozed_until: 1_766_000_000,
                update_told: "1.1.0".to_owned(),
                update_told_at: 1_766_000_100,
                first_steps_hidden: true,
                language: LanguageChoice::Spanish,
            },
        };
        assert_eq!(Saved::parse(&saved.render()), saved);
    }

    #[test]
    fn unknown_and_malformed_lines_keep_the_defaults() {
        let saved =
            Saved::parse("theme = sepia\nlanguage = fr\nnotices = maybe\nfuture = 3\nnonsense\n");
        assert_eq!(saved, Saved::default());
    }
}
