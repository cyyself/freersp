//! freersp: an SGP.22 SM-DP+ (ES9+) with a persistent profile inventory,
//! notification-driven lifecycle tracking, multi-profile orders and an
//! admin API / web console.

pub mod accounts;
pub mod admin;
pub mod certgen;
pub mod cli;
pub mod config;
pub mod db;
pub mod dbcopy;
pub mod demo;
pub mod error;
pub mod es9p;
pub mod inventory;
pub mod pki;
pub mod portal;
pub mod queries;
pub mod ratelimit;
pub mod serve;
pub mod smds;
pub mod sql;
pub mod store;
pub mod templates;
pub mod tenancy;
pub mod util;
pub mod web;

pub use config::Config;
pub mod qr;
