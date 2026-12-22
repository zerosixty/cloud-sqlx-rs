//! The error of the library.

use std::{fmt, sync::Arc};

/// Why the library can't connect. The text names every cause down to the first one.
///
/// Connections that wait for the same refresh get the same error, so it is cheap to clone.
#[derive(Clone, Debug)]
pub struct Error(Arc<str>);

impl Error {
    pub(crate) fn new(message: impl AsRef<str>) -> Self {
        Self(message.as_ref().into())
    }

    /// Adds the text of the cause and of every cause behind it.
    pub(crate) fn caused(message: impl fmt::Display, cause: &dyn std::error::Error) -> Self {
        let mut text = format!("{message}: {cause}");
        let mut next = cause.source();
        while let Some(cause) = next {
            let cause_text = cause.to_string();
            // Some errors already have the text of their cause in their own text.
            if !text.contains(&cause_text) {
                text.push_str(": ");
                text.push_str(&cause_text);
            }
            next = cause.source();
        }
        Self(text.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
