//! The tests of the whole library against fake services of Google Cloud on this machine.

// The times here are constants, so a subtraction can't go below zero.
#![allow(clippy::unchecked_time_subtraction)]

mod cloud;
mod connect;
#[cfg(feature = "dns")]
mod dns;
#[cfg(all(unix, feature = "postgres"))]
mod live;
#[cfg(all(unix, feature = "postgres"))]
mod postgres;
mod refresh;
mod resolve;
#[cfg(all(unix, feature = "postgres"))]
mod socket;
mod tls;
