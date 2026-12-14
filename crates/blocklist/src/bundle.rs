//! The default blocklist bundle (PLAN.md Phase 1).
//!
//! URLs only; fetching lives in `ferrous-core` so this crate stays I/O-free.

/// One list in the default bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleList {
    pub name: &'static str,
    pub url: &'static str,
}

/// The three lists every fresh install subscribes to.
pub const DEFAULT_BUNDLE: &[BundleList] = &[
    BundleList {
        name: "StevenBlack unified hosts",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
    BundleList {
        name: "AdGuard DNS filter",
        url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    },
    BundleList {
        name: "OISD small",
        url: "https://small.oisd.nl/",
    },
];
