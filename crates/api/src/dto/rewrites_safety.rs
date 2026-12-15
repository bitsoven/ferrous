use serde::{Deserialize, Serialize};

/// One custom DNS rewrite record (`A`, `AAAA` or `CNAME`, domain may start
/// with the leftmost wildcard label `*.`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RewriteView {
    pub id: i64,
    pub domain: String,
    pub answer: String,
    /// `A`, `AAAA` or `CNAME`.
    pub kind: String,
    pub created_unix: i64,
}

/// `POST /api/rewrites`; `kind` is inferred from `answer` when omitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewRewrite {
    pub domain: String,
    pub answer: String,
    pub kind: Option<String>,
}

/// `PATCH /api/rewrites/{id}`; omitted fields keep their current value. When
/// `answer` changes without an explicit `kind`, the kind is re-inferred.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RewritePatch {
    pub domain: Option<String>,
    pub answer: Option<String>,
    pub kind: Option<String>,
}

/// Global Safe Search switch. `PUT /api/safety` takes the same shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyView {
    pub safe_search_enabled: bool,
}

/// `PUT /api/safety` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyUpdate {
    pub safe_search_enabled: bool,
}
