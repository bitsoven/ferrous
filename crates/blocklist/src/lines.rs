//! Shared line reader and tokenizer for every blocklist format (RULES §1).
//!
//! Every parser walks the file through [`Lines`] and [`Line`]; only the
//! per-format interpretation of the tokens differs.

use std::borrow::Cow;

/// Maximum DNS name length in presentation form, without the trailing dot.
const MAX_DOMAIN_LEN: usize = 253;
/// Maximum length of a single DNS label.
const MAX_LABEL_LEN: usize = 63;

/// One non-empty, trimmed line with its 1-based line number (for diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line<'a> {
    pub number: usize,
    pub text: &'a str,
}

impl<'a> Line<'a> {
    /// The text before the first `marker` character, trimmed.
    pub fn before(&self, marker: char) -> &'a str {
        self.text
            .split_once(marker)
            .map_or(self.text, |(before, _)| before)
            .trim()
    }

    /// Whitespace-separated tokens.
    pub fn words(&self) -> impl Iterator<Item = &'a str> {
        self.text.split_whitespace()
    }
}

/// Iterator over the meaningful lines of a list: blank lines are skipped, a
/// leading UTF-8 BOM is ignored, and `\r\n` endings are handled by `str::lines`.
#[derive(Debug, Clone)]
pub struct Lines<'a> {
    inner: std::str::Lines<'a>,
    number: usize,
}

impl<'a> Lines<'a> {
    pub fn new(input: &'a str) -> Self {
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);
        Self {
            inner: input.lines(),
            number: 0,
        }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        for raw in self.inner.by_ref() {
            self.number += 1;
            let text = raw.trim();
            if !text.is_empty() {
                return Some(Line {
                    number: self.number,
                    text,
                });
            }
        }
        None
    }
}

/// Lowercases and validates a domain name, borrowing when it is already clean.
///
/// Accepts ASCII letters, digits, `-` and `_` (underscore appears in real lists)
/// per label, tolerates one trailing dot, and rejects anything else, including
/// non-ASCII bytes. Returning `None` means "not a hostname we can match", never
/// an error.
pub fn normalize(raw: &str) -> Option<Cow<'_, str>> {
    let raw = raw.trim();
    let raw = raw.strip_suffix('.').unwrap_or(raw);
    if raw.is_empty() || raw.len() > MAX_DOMAIN_LEN || raw.starts_with('.') {
        return None;
    }

    if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        let lowered = raw.to_ascii_lowercase();
        return valid_domain(&lowered).then_some(Cow::Owned(lowered));
    }

    valid_domain(raw).then_some(Cow::Borrowed(raw))
}

fn valid_domain(domain: &str) -> bool {
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    })
}

/// Owned form of [`normalize`], for storing a validated domain.
pub fn normalize_domain(raw: &str) -> Option<String> {
    normalize(raw).map(Cow::into_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_skip_blanks_and_strip_bom() {
        let lines: Vec<_> = Lines::new("\u{feff}one\r\n\r\n  two  \nthree\n").collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].number, 1);
        assert_eq!(lines[0].text, "one");
        assert_eq!(lines[1].number, 3);
        assert_eq!(lines[1].text, "two");
        assert_eq!(lines[2].number, 4);
        assert_eq!(lines[2].text, "three");
    }

    #[test]
    fn line_helpers_split_comments_and_words() {
        let line = Line {
            number: 1,
            text: "0.0.0.0 ads.example.com # tracker",
        };
        assert_eq!(line.before('#'), "0.0.0.0 ads.example.com");
        let words: Vec<_> = line.words().collect();
        assert_eq!(words, ["0.0.0.0", "ads.example.com", "#", "tracker"]);
    }

    #[test]
    fn normalize_lowercases_and_strips_trailing_dot() {
        assert_eq!(normalize("Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(
            normalize("a_b.example.com").as_deref(),
            Some("a_b.example.com")
        );
        assert!(matches!(normalize("example.com"), Some(Cow::Borrowed(_))));
    }

    #[test]
    fn normalize_rejects_non_hostnames() {
        let long_label = format!("{}.com", "a".repeat(64));
        for bad in [
            "",
            ".",
            ".example.com",
            "a..b",
            "exa mple.com",
            "münchen.de",
            "a/b",
            "*",
            "example.com:53",
            long_label.as_str(),
        ] {
            assert!(normalize(bad).is_none(), "should reject {bad:?}");
        }
        let long = vec!["a".repeat(60); 5].join(".");
        assert!(normalize(&long).is_none());
    }
}
