use serde::{Deserialize, Serialize};

/// One custom filter rule. `kind` is `"allow"` for `@@` rules, else `"block"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleView {
    pub id: i64,
    pub text: String,
    pub enabled: bool,
    pub created_unix: i64,
    pub kind: String,
}

/// `POST /api/rules`; `enabled` defaults to true.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewRule {
    pub text: String,
    pub enabled: Option<bool>,
}

/// `PATCH /api/rules/{id}`; omitted fields are unchanged.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePatch {
    pub enabled: Option<bool>,
    pub text: Option<String>,
}
