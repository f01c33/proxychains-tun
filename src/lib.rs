//! Library surface for the `proxychains-tun` crate.
//!
//! The binary entry point lives in `main.rs`; this module exists so auxiliary
//! binaries (e.g. `probe_nodes`) can reuse the same share-link URI parsing that
//! the tunnel itself uses for its proxy list.

pub mod config;
