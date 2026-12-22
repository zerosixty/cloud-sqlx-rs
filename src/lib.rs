#![doc = include_str!("../README.md")]

mod admin;
mod auth;
mod dialer;
mod error;
mod instance;
mod key;
#[cfg(all(unix, feature = "postgres"))]
mod postgres;
mod refresh;
#[cfg(test)]
mod tests;
mod tls;

pub use admin::IpType;
pub use dialer::{Dialer, DialerBuilder};
pub use error::Error;
#[cfg(all(unix, feature = "postgres"))]
pub use postgres::connect_options;
