//! The part of `rfd`'s API that Freya calls: a message dialog for fatal
//! errors, reported on standard error (the device log on iOS) instead of a
//! native window. See this crate's manifest for why it exists.

use std::fmt;

/// How serious the message is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MessageLevel {
    /// Information.
    #[default]
    Info,
    /// A warning.
    Warning,
    /// An error.
    Error,
}

impl fmt::Display for MessageLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        })
    }
}

/// What the person answered; there is nobody to answer here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MessageDialogResult {
    /// Yes.
    Yes,
    /// No.
    No,
    /// Ok.
    Ok,
    /// Dismissed.
    #[default]
    Cancel,
    /// A custom button.
    Custom(String),
}

/// A message for the person running the app.
#[derive(Debug, Clone, Default)]
pub struct MessageDialog {
    title: String,
    description: String,
    level: MessageLevel,
}

impl MessageDialog {
    /// An empty message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Its title.
    #[must_use]
    pub fn set_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    /// Its text.
    #[must_use]
    pub fn set_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// How serious it is.
    #[must_use]
    pub const fn set_level(mut self, level: MessageLevel) -> Self {
        self.level = level;
        self
    }

    /// Reports the message on standard error.
    pub fn show(self) -> MessageDialogResult {
        eprintln!("{} ({}): {}", self.title, self.level, self.description);
        MessageDialogResult::Ok
    }
}
