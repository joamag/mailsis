//! Shared utilities for the Mailsis mail server.
//!
//! This crate provides the core building blocks used by the SMTP and IMAP
//! binaries: authentication engines, message types, routing, storage,
//! the database of the web interface, TLS configuration, and email
//! transformers.

pub mod auth;
pub mod config;
pub mod database;
pub mod exec;
pub mod file;
pub mod handler;
pub mod handlers;
pub mod imap;
pub mod mailbox;
pub mod message;
pub mod metadata;
pub mod mime;
pub mod router;
pub mod storage;
pub mod throttle;
pub mod tls;
pub mod transformer;
pub mod transformers;

pub use auth::*;
pub use config::*;
pub use database::*;
pub use exec::*;
pub use file::*;
pub use handler::*;
pub use handlers::*;
pub use imap::*;
pub use mailbox::*;
pub use message::*;
pub use metadata::*;
pub use mime::*;
pub use router::*;
pub use storage::*;
pub use throttle::*;
pub use tls::*;
pub use transformer::*;
pub use transformers::*;
