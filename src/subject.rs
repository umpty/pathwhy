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
    /// Whether its capabilities may not count, because it lives in another user
    /// namespace than the caller.
    pub is_in_other_namespace: bool,
    pub origin: Origin,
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
