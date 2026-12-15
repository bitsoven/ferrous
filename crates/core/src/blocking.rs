//! Blocking-mode settings shared by the reply builder and the admin API.
//!
//! The mode is stored in one row (`state::blocking`) and read from the live
//! [`crate::filter::Filter`] on the query path, so a change applies without a
//! restart.

use std::net::{Ipv4Addr, Ipv6Addr};

/// How a blocked query is answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockingMode {
    /// `0.0.0.0` / `::` answers, the historical Ferrous/Pi-hole NULL mode.
    #[default]
    Default,
    /// NXDOMAIN with no answers.
    NxDomain,
    /// REFUSED with no answers.
    Refused,
    /// Caller-supplied A/AAAA addresses; other types get empty NOERROR.
    Custom,
}

impl BlockingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::NxDomain => "nxdomain",
            Self::Refused => "refused",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "nxdomain" => Ok(Self::NxDomain),
            "refused" => Ok(Self::Refused),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "invalid blocking mode `{other}`: expected default, nxdomain, refused or custom"
            )),
        }
    }
}

/// The persisted blocking configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockingSettings {
    pub mode: BlockingMode,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl BlockingSettings {
    /// Builds settings from API strings, rejecting invalid modes and addresses.
    pub fn from_parts(mode: &str, ipv4: Option<&str>, ipv6: Option<&str>) -> Result<Self, String> {
        let settings = Self {
            mode: BlockingMode::parse(mode)?,
            ipv4: parse_optional(ipv4, "ipv4")?,
            ipv6: parse_optional(ipv6, "ipv6")?,
        };
        settings.validate()?;
        Ok(settings)
    }

    /// `custom` needs both addresses; every other mode ignores them.
    pub fn validate(&self) -> Result<(), String> {
        if self.mode == BlockingMode::Custom && (self.ipv4.is_none() || self.ipv6.is_none()) {
            return Err("custom blocking mode requires both ipv4 and ipv6".into());
        }
        Ok(())
    }

    /// Rebuilds settings from stored strings; corrupt values fall back to the
    /// default mode so a damaged row can never break DNS.
    pub(crate) fn from_stored(mode: &str, ipv4: Option<&str>, ipv6: Option<&str>) -> Self {
        let mode = BlockingMode::parse(mode).unwrap_or_else(|err| {
            tracing::warn!(error = %err, "invalid stored blocking mode; using default");
            BlockingMode::Default
        });
        let ipv4 = parse_optional(ipv4, "ipv4").unwrap_or_else(|err| {
            tracing::warn!(error = %err, "invalid stored blocking ipv4; ignoring");
            None
        });
        let ipv6 = parse_optional(ipv6, "ipv6").unwrap_or_else(|err| {
            tracing::warn!(error = %err, "invalid stored blocking ipv6; ignoring");
            None
        });
        let settings = Self { mode, ipv4, ipv6 };
        match settings.validate() {
            Ok(()) => settings,
            Err(err) => {
                tracing::warn!(error = %err, "incomplete stored blocking settings; using default");
                Self::default()
            }
        }
    }
}

fn parse_optional<T: std::str::FromStr>(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<T>, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => value
            .parse()
            .map(Some)
            .map_err(|_| format!("invalid {field} address `{value}`")),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_parse_and_reject_unknown() {
        assert_eq!(BlockingMode::parse("NXDOMAIN"), Ok(BlockingMode::NxDomain));
        assert!(BlockingMode::parse("drop").is_err());
    }

    #[test]
    fn addresses_are_validated() {
        let settings =
            BlockingSettings::from_parts("custom", Some("192.0.2.7"), Some("2001:db8::7"))
                .expect("valid");
        assert_eq!(settings.ipv4, Some(Ipv4Addr::new(192, 0, 2, 7)));
        assert!(BlockingSettings::from_parts("custom", Some("nope"), Some("2001:db8::7")).is_err());
        assert!(BlockingSettings::from_parts("custom", Some("192.0.2.7"), None).is_err());
        assert!(BlockingSettings::from_parts("default", None, None).is_ok());
    }

    #[test]
    fn stored_junk_falls_back_to_default() {
        let settings = BlockingSettings::from_stored("bogus", Some("nope"), None);
        assert_eq!(settings, BlockingSettings::default());
    }
}
