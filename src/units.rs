// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Quantities that must never mix: satoshis, weight units, the cost of signature operations.

use std::fmt;

use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;

/// An amount in satoshis, never negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Sats(u64);

/// A weight, in units: a byte outside the witnesses weighs four, a byte of them one (BIP141).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct WeightUnits(u64);

/// What signature operations cost: four in an old script, one in a witness (BIP141).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SigopCost(u64);

macro_rules! quantity {
    ($name:ident) => {
        impl $name {
            /// Nothing.
            pub const ZERO: $name = $name(0);

            /// The quantity `value`.
            #[must_use]
            pub const fn new(value: u64) -> $name {
                $name(value)
            }

            /// The number.
            #[must_use]
            pub const fn value(self) -> u64 {
                self.0
            }

            /// The sum, or `None` when it does not fit.
            #[must_use]
            pub const fn checked_add(self, other: $name) -> Option<$name> {
                match self.0.checked_add(other.0) {
                    Some(sum) => Some($name(sum)),
                    None => None,
                }
            }
        }
    };
}

quantity!(Sats);
quantity!(WeightUnits);
quantity!(SigopCost);

impl fmt::Display for Sats {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} sat", self.0)
    }
}

impl WeightUnits {
    /// The virtual size in vbytes: a fourth of the weight, rounded up (BIP141).
    #[must_use]
    pub const fn virtual_size_vbytes(self) -> u64 {
        self.0.div_ceil(WITNESS_SCALE_FACTOR)
    }
}
