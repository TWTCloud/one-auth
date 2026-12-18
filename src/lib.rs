//! One authentication standard for web applications: choosing an identity provider becomes a
//! configuration choice, never a code change.
//!
//! An application enables one or more modes with the same settings everywhere (see
//! [`AuthSettings`] and `docs/standard.md`), and gets back a verified [`Identity`]. Accounts,
//! sessions and storage stay in the application.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod identity;
pub mod settings;

pub use error::Error;
pub use identity::Identity;
pub use settings::AuthSettings;
