//! One authentication standard for web applications: choosing an identity provider becomes a
//! configuration choice, never a code change.
//!
//! An application enables one or more modes with the same settings everywhere (see
//! [`AuthSettings`] and `docs/standard.md`), and gets back a verified [`Identity`]. Accounts,
//! sessions and storage stay in the application.
//!
//! The library brings no web framework and no async runtime. Requests to providers go through an
//! HTTP client that the application provides by implementing [`AsyncHttpClient`] (implemented by
//! `oauth2` for `reqwest::Client` with its `reqwest` feature). That client must not follow
//! redirections.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod fetch;
mod identity;
mod keys;
pub mod oidc;
pub mod proxy;
mod retry;
pub mod settings;
#[cfg(test)]
mod test_support;

pub use error::{Error, Step};
pub use http;
pub use identity::Identity;
pub use oauth2::{AsyncHttpClient, HttpRequest, HttpResponse};
pub use settings::AuthSettings;
