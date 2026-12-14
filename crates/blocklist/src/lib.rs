//! Blocklist parsing and domain matching for Ferrous (PLAN.md Phase 1).
//!
//! One internal representation ([`Entry`]) is produced by every format parser,
//! stored in a domain-suffix trie (exact domains) plus a small regex list (ABP
//! edge cases and `*` wildcards), and queried through [`Engine::classify`].

pub mod bundle;
pub mod error;
pub mod filter;
pub mod format;
pub mod lines;
mod trie;

pub use bundle::{BundleList, DEFAULT_BUNDLE};
pub use error::{Error, Result};
pub use filter::{Engine, LoadReport, Verdict};
pub use format::{Entry, Format, Parsed, detect, parse, parse_adlists_file};
pub use trie::DomainTrie;
