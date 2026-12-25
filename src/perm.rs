//! The three permission bits of a file mode or an access list entry.

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign, Not};

/// Any combination of read, write and execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Perm(u8);

impl Perm {
    pub const NONE: Self = Self(0);
    pub const X: Self = Self(1);
    pub const W: Self = Self(2);
    pub const R: Self = Self(4);
    pub const ALL: Self = Self(7);
    pub const EACH: [Self; 3] = [Self::R, Self::W, Self::X];

    /// The lowest three bits. The others are ignored.
    pub const fn from_bits(bits: u32) -> Self {
        Self((bits & 7) as u8)
    }

    pub const fn bits(self) -> u32 {
        self.0 as u32
    }

    pub fn contains(self, other: Self) -> bool {
        self & other == other
    }

    pub fn is_empty(self) -> bool {
        self == Self::NONE
    }

    /// The letters without dashes, as `chmod` and `setfacl` take them.
    pub fn letters(self) -> String {
        [(Self::R, 'r'), (Self::W, 'w'), (Self::X, 'x')]
            .into_iter()
            .filter_map(|(bit, letter)| self.contains(bit).then_some(letter))
            .collect()
    }
}

impl BitOr for Perm {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOrAssign for Perm {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl BitAnd for Perm {
    type Output = Self;

    fn bitand(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl Not for Perm {
    type Output = Self;

    fn not(self) -> Self {
        Self(!self.0 & 7)
    }
}

/// Three characters, as `ls -l` prints them.
impl fmt::Display for Perm {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (bit, letter) in [(Self::R, "r"), (Self::W, "w"), (Self::X, "x")] {
            out.write_str(if self.contains(bit) { letter } else { "-" })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_like_ls_and_like_chmod() {
        assert_eq!((Perm::R | Perm::X).to_string(), "r-x");
        assert_eq!((Perm::R | Perm::X).letters(), "rx");
        assert_eq!(Perm::from_bits(0o1762).to_string(), "-w-");
        assert_eq!(!Perm::W, Perm::R | Perm::X);
        assert_eq!(Perm::ALL.bits(), 7);
    }
}
