#![doc = include_str!("../README.md")]

mod admin;
mod auth;
mod connection;
mod dialer;
#[cfg(feature = "dns")]
mod dns;
mod error;
mod instance;
mod key;
#[cfg(all(unix, feature = "postgres"))]
mod postgres;
mod refresh;
mod resolve;
#[cfg(all(unix, feature = "postgres"))]
mod socket;
#[cfg(test)]
mod tests;
mod tls;

pub use connection::Connection;
pub use dialer::{Dialer, DialerBuilder};
pub use error::Error;
#[cfg(all(unix, feature = "postgres"))]
pub use postgres::connect_options;
