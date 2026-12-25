//! Who wants the access.

/// The capabilities of Linux that matter for a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities(u64);

impl Capabilities {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(u64::MAX);

    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn common(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn has(self, capability: Capability) -> bool {
        self.0 >> capability as u8 & 1 == 1
    }
}

/// A capability, with its number in `linux/capability.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    DacOverride = 1,
    DacReadSearch = 2,
    Fowner = 3,
}

impl Capability {
    pub const fn name(self) -> &'static str {
        match self {
            Self::DacOverride => "CAP_DAC_OVERRIDE",
            Self::DacReadSearch => "CAP_DAC_READ_SEARCH",
            Self::Fowner => "CAP_FOWNER",
        }
    }
}

/// The numbers that a user namespace has, as ranges of a first one and how many.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdMap(Vec<(u32, u32)>);

impl IdMap {
    pub fn new(ranges: Vec<(u32, u32)>) -> Self {
        Self(ranges)
    }

    /// Whether every user has a number, as outside of any user namespace.
    pub fn is_full(&self) -> bool {
        self.0 == [(0, u32::MAX)]
    }

    pub fn contains(&self, id: u32) -> bool {
        self.0
            .iter()
            .any(|(first, length)| id >= *first && id - first < *length)
    }
}

/// Whose files the capabilities of a process count for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// Those of everybody whom the caller has a number for.
    Everybody,
    /// Those of an owner and a group that its user namespace has numbers for too.
    Among {
        users: IdMap,
        groups: IdMap,
    },
    Unknown,
}

/// Where the identity comes from, which decides what is known about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The process that asks.
    Caller,
    /// An account, or a bare number.
    Account,
    /// A running process.
    Process(u32),
}

/// The identity that the rules are applied to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub uid: u32,
    /// Every group, the primary one first.
    pub groups: Vec<u32>,
    pub capabilities: Capabilities,
    /// What is left of them in a program that it executes.
    pub capabilities_after_execution: Capabilities,
    /// Whose files its capabilities count for, when it lives in another user
    /// namespace than the caller.
    pub reach: Reach,
    pub origin: Origin,
    /// The service of systemd that the process belongs to.
    pub unit: Option<String>,
}

impl Subject {
    pub fn is_in(&self, group: u32) -> bool {
        self.groups.contains(&group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_mask_of_the_kernel() {
        // What a container of Docker gives to root by default.
        let docker = Capabilities::from_bits(0xa804_25fb);
        assert!(docker.has(Capability::DacOverride));
        assert!(!docker.has(Capability::DacReadSearch));
        assert!(docker.has(Capability::Fowner));
        assert_eq!(Capability::DacReadSearch.name(), "CAP_DAC_READ_SEARCH");
    }
}
