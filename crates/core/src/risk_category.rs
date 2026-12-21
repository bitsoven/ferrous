//! Shared risk category classification for list/service metadata.

/// List categories that are routine or internal and not treated as risk.
pub(crate) const NON_RISK_CATEGORIES: &[&str] = &[
    "ads",
    "tracking",
    "social",
    "service",
    "custom",
    "access",
    "malformed",
    "rebinding",
];

/// True when a matched list/reason category should be shown as a risk signal.
pub(crate) fn is_risk_category(category: &str) -> bool {
    !category.is_empty() && !NON_RISK_CATEGORIES.contains(&category)
}
