//! The actions of the web application, one for each route.
//!
//! An action takes the request apart, with the session of the user, calls
//! the services or the data it needs and puts the answer together as JSON.
//! What a request may do is decided here, and how it is done below.

pub mod compose;
pub mod events;
pub mod mail;
pub mod send;
pub mod session;
