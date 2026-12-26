//! Engagement mode: red-team (full offensive workflow) vs SRC (path-by-path security review).
//!
//! The mode is chosen per session at creation time (or via the global default / CLI flag) and
//! inherited by every derived subagent context. Red-team is the historical default; SRC adds
//! path coverage discipline and forbids post-exploitation.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Engagement workflow mode of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EngagementMode {
    /// Full red-team workflow: exploitation, post-exploitation, lateral movement and flags.
    #[default]
    RedTeam,
    /// Path-by-path security review: cover every site-map path with non-destructive PoCs and
    /// no post-exploitation / write-type exploitation.
    Src,
}

/// Canonical wire names of the supported engagement modes.
pub const ENGAGEMENT_MODES: &[&str] = &["red_team", "src"];

impl EngagementMode {
    /// Canonical wire name (`red_team` / `src`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RedTeam => "red_team",
            Self::Src => "src",
        }
    }

    /// Tolerant parser accepting common aliases (`redteam`, `red-team`, `rt`, `red`, `src`,
    /// plus legacy `sr`).
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| !matches!(c, '_' | '-' | ' '))
            .collect();
        match normalized.as_str() {
            "redteam" | "rt" | "red" => Some(Self::RedTeam),
            "src" | "sr" => Some(Self::Src),
            _ => None,
        }
    }

    /// Whether this is the SRC (path-by-path security review) mode.
    pub fn is_src(self) -> bool {
        matches!(self, Self::Src)
    }
}

impl fmt::Display for EngagementMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EngagementMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            format!("invalid engagement mode {s:?} (expected one of red_team, src)")
        })
    }
}

impl Serialize for EngagementMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EngagementMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_red_team_and_wire_names_are_stable() {
        assert_eq!(EngagementMode::default(), EngagementMode::RedTeam);
        assert_eq!(EngagementMode::RedTeam.as_str(), "red_team");
        assert_eq!(EngagementMode::Src.as_str(), "src");
        assert_eq!(EngagementMode::RedTeam.to_string(), "red_team");
        assert_eq!(EngagementMode::Src.to_string(), "src");
        assert_eq!(ENGAGEMENT_MODES, ["red_team", "src"].as_slice());
        assert!(!EngagementMode::RedTeam.is_src());
        assert!(EngagementMode::Src.is_src());
    }

    #[test]
    fn parse_accepts_aliases_case_insensitively() {
        for raw in ["red_team", "RED-TEAM", "redteam", "rt", " red ", "Red Team"] {
            assert_eq!(EngagementMode::parse(raw), Some(EngagementMode::RedTeam), "{raw}");
        }
        for raw in ["src", "SRC", " Src ", "sr", "SR"] {
            assert_eq!(EngagementMode::parse(raw), Some(EngagementMode::Src), "{raw}");
        }
        assert_eq!(EngagementMode::parse("bogus"), None);
        assert_eq!(EngagementMode::parse(""), None);
        let err = "bogus".parse::<EngagementMode>().unwrap_err();
        assert!(err.contains("red_team, src"), "{err}");
    }

    #[test]
    fn serde_roundtrips_and_rejects_invalid_values() {
        for mode in [EngagementMode::RedTeam, EngagementMode::Src] {
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{}\"", mode.as_str()));
            let back: EngagementMode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, mode);
        }
        // Aliases (including legacy `sr`) are tolerated on deserialization too.
        let alias: EngagementMode = serde_json::from_str("\"SRC\"").unwrap();
        assert_eq!(alias, EngagementMode::Src);
        let legacy: EngagementMode = serde_json::from_str("\"sr\"").unwrap();
        assert_eq!(legacy, EngagementMode::Src);
        let err = serde_json::from_str::<EngagementMode>("\"bogus\"").unwrap_err();
        assert!(err.to_string().contains("red_team, src"), "{err}");
    }
}
