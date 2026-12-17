use std::fmt;

use serde::{Deserialize, Serialize};

/// Explicit dual-slot identity managed by `membus-ab-router`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlotId {
    #[default]
    #[serde(rename = "slot-a")]
    SlotA,
    #[serde(rename = "slot-b")]
    SlotB,
}

impl SlotId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SlotA => "slot-a",
            Self::SlotB => "slot-b",
        }
    }

    pub fn other(self) -> Self {
        match self {
            Self::SlotA => Self::SlotB,
            Self::SlotB => Self::SlotA,
        }
    }

    pub fn route_origin(self) -> String {
        format!("router:{}", self.as_str())
    }
}

impl fmt::Display for SlotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
