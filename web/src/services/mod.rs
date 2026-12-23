//! The services of the web application, the rules beneath the actions.
//!
//! A service holds what the web server does apart from any request: signing
//! in, keeping the uploaded files, holding and releasing the emails sent,
//! delivering them to other servers, pushing new email to the browser and
//! reading emails for display. Its records are read and written through
//! the data layer.

pub mod auth;
pub mod delivery;
pub mod events;
pub mod send;
pub mod uploads;
pub mod view;
