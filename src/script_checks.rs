// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scripts verified once: a transaction whose scripts passed when it entered the mempool does not run
//! them again in a template.
//!
//! The cache is keyed by the wtxid, which commits to every byte of a transaction, and by the rules its
//! scripts passed under. Its hasher has random keys: nobody can fill one bucket. It never takes more
//! memory than its budget; past it, the oldest eighth of its entries leaves.

use std::mem::size_of;

use bitcoin2050_primitives::{Transaction, Wtxid};
use bitcoin2050_script::sighash::TransactionDigests;
use bitcoin2050_script::{
    InputError, ScriptFlags, SignatureVerifier, SpentOutput, VerificationFlags, verify_input,
    verify_input_with_flags,
};
use bitcoin2050_validation::verify::InputRejection;

use crate::identifier_tables::{IdentifierHashing, IdentifierMap};

/// Verifies every input of `transaction` under `flags`: those nodes ask of a transaction before they
/// relay it ([`VerificationFlags::STANDARD`]), or any other set.
///
/// # Errors
///
/// The first input that fails.
pub fn verify_transaction_scripts(
    verifier: &SignatureVerifier,
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    flags: VerificationFlags,
) -> Result<(), InputRejection> {
    verify_each_input(transaction, spent_outputs, |digests, input_index| {
        verify_input_with_flags(verifier, digests, input_index, flags)
    })
}

/// The same, under the `rules` of a block.
///
/// # Errors
///
/// The first input that fails.
pub fn verify_transaction_scripts_in_block(
    verifier: &SignatureVerifier,
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    rules: ScriptFlags,
) -> Result<(), InputRejection> {
    verify_each_input(transaction, spent_outputs, |digests, input_index| {
        verify_input(verifier, digests, input_index, rules)
    })
}

fn verify_each_input(
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    verify: impl Fn(&TransactionDigests<'_>, usize) -> Result<(), InputError>,
) -> Result<(), InputRejection> {
    let digests = digests_of(transaction, spent_outputs)?;
    for input_index in 0..transaction.inputs.len() {
        verify(&digests, input_index).map_err(|error| InputRejection { input_index, error })?;
    }
    Ok(())
}

/// What the scripts of `transaction` sign, whose inputs spend `spent_outputs`, in order.
///
/// # Errors
///
/// The inputs and the outputs are not as many.
pub(crate) fn digests_of<'spend>(
    transaction: &'spend Transaction,
    spent_outputs: &'spend [SpentOutput],
) -> Result<TransactionDigests<'spend>, InputRejection> {
    TransactionDigests::new(transaction, spent_outputs).map_err(|_mismatch| InputRejection {
        input_index: spent_outputs.len(),
        error: InputError::SpentOutputCount {
            input_count: transaction.inputs.len(),
            spent_output_count: spent_outputs.len(),
        },
    })
}

/// The transactions whose scripts are known to pass, wherever a node keeps them: a [`ScriptExecutionCache`], or one behind
/// the lock of a node, taken for each question rather than for a whole template.
pub trait KnownScripts {
    /// Whether the scripts of `wtxid` passed under `rules`.
    fn have_passed(&self, wtxid: Wtxid, rules: ScriptFlags) -> bool;
}

impl KnownScripts for ScriptExecutionCache {
    fn have_passed(&self, wtxid: Wtxid, rules: ScriptFlags) -> bool {
        self.contains(wtxid, rules)
    }
}

/// The budget of a cache unless told otherwise: 16 MiB, about 115,000 transactions.
pub const DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// The generations an eviction splits the cache's entries into: past its bound, the
/// oldest of them leaves (an eighth of the entries).
const GENERATIONS: usize = 8;
/// The standard library's table never fills more than seven eighths of its buckets.
const TABLE_LOAD_NUMERATOR: usize = 7;
/// See [`TABLE_LOAD_NUMERATOR`].
const TABLE_LOAD_DENOMINATOR: usize = 8;

/// What the cache keeps of one transaction: the rules its scripts passed under, and the
/// generation it entered in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedScripts {
    rules: ScriptFlags,
    generation: u32,
}

/// The bytes one bucket of the cache's table takes: its entry and its control byte.
const BUCKET_BYTES: usize = size_of::<(Wtxid, CachedScripts)>() + 1;

/// The transactions whose scripts passed under the rules of a block, at most
/// [`ScriptExecutionCache::capacity_entries`] of them.
#[derive(Debug, Clone)]
pub struct ScriptExecutionCache {
    verified: IdentifierMap<Wtxid, CachedScripts>,
    capacity_entries: usize,
    generation: u32,
    entries_in_generation: usize,
}

impl Default for ScriptExecutionCache {
    /// A cache of [`DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES`].
    fn default() -> ScriptExecutionCache {
        ScriptExecutionCache::with_budget(DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES)
    }
}

impl ScriptExecutionCache {
    /// An empty cache of [`DEFAULT_SCRIPT_EXECUTION_CACHE_BYTES`].
    #[must_use]
    pub fn new() -> ScriptExecutionCache {
        ScriptExecutionCache::default()
    }

    /// An empty cache whose table never takes more than `budget_bytes`: as many entries
    /// as the largest table that fits twice, the old table living beside the new one
    /// while it is rebuilt. The table has its whole size from the first entry; nothing is
    /// allocated before.
    #[must_use]
    pub fn with_budget(budget_bytes: usize) -> ScriptExecutionCache {
        ScriptExecutionCache {
            verified: IdentifierMap::default(),
            capacity_entries: capacity_for_budget(budget_bytes),
            generation: 0,
            entries_in_generation: 0,
        }
    }

    /// The most entries the cache holds.
    #[must_use]
    pub fn capacity_entries(&self) -> usize {
        self.capacity_entries
    }

    /// The entries it holds now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.verified.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
    }

    /// The bytes its table takes now, by the table's own count of buckets (an estimate of
    /// the allocation: entries and control bytes).
    #[must_use]
    pub fn table_bytes(&self) -> usize {
        table_bytes_for(self.verified.capacity())
    }

    /// Remembers that `wtxid`'s scripts pass under `rules`, in place of what it held for
    /// that transaction; past the bound, the oldest generation leaves first.
    pub fn insert(&mut self, wtxid: Wtxid, rules: ScriptFlags) {
        if self.capacity_entries == 0 {
            return;
        }
        let is_new = !self.verified.contains_key(&wtxid);
        if is_new {
            self.make_room();
        }
        self.advance_generation_when_full();
        let cached = CachedScripts {
            rules,
            generation: self.generation,
        };
        if let Some(held) = self.verified.get_mut(&wtxid) {
            // In its place: `insert` takes a free bucket before it looks for the key, and a full table
            // would double for a transaction it holds already.
            *held = cached;
        } else {
            self.verified.insert(wtxid, cached);
        }
        self.entries_in_generation = self.entries_in_generation.saturating_add(1);
    }

    /// True when `wtxid`'s scripts passed under `rules`.
    #[must_use]
    pub fn contains(&self, wtxid: Wtxid, rules: ScriptFlags) -> bool {
        self.verified
            .get(&wtxid)
            .is_some_and(|cached| cached.rules == rules)
    }

    /// The same, the entry erased when it is found: what a block that confirms the transaction
    /// does.
    pub fn take(&mut self, wtxid: Wtxid, rules: ScriptFlags) -> bool {
        if !self.contains(wtxid, rules) {
            return false;
        }
        self.verified.remove(&wtxid);
        true
    }

    /// Forgets `wtxid`, whatever rules it passed under; whether it was held.
    pub fn forget(&mut self, wtxid: &Wtxid) -> bool {
        self.verified.remove(wtxid).is_some()
    }

    /// Room for one more entry without the table growing: past the bound, the oldest
    /// generation leaves; when the table has no free bucket left, its erased buckets
    /// counting as taken until it is rebuilt, it is rebuilt at its fixed size.
    fn make_room(&mut self) {
        if self.verified.len() >= self.capacity_entries {
            self.evict_oldest_generation();
        }
        if self.verified.len() < self.verified.capacity() {
            return;
        }
        let kept = std::mem::take(&mut self.verified);
        let mut rebuilt = IdentifierMap::with_capacity_and_hasher(
            self.capacity_entries,
            IdentifierHashing::default(),
        );
        rebuilt.extend(kept);
        self.verified = rebuilt;
    }

    /// Opens a new generation once the current one holds its share of the bound.
    fn advance_generation_when_full(&mut self) {
        let generation_size = (self.capacity_entries / GENERATIONS).max(1);
        if self.entries_in_generation < generation_size {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        self.entries_in_generation = 0;
    }

    /// Lets the oldest generation still held go, at least one entry. The newest stays: a cache with
    /// room for one generation alone does not exist.
    fn evict_oldest_generation(&mut self) {
        let current = self.generation;
        let oldest_age = self
            .verified
            .values()
            .map(|cached| current.wrapping_sub(cached.generation))
            .max();
        let Some(oldest_age) = oldest_age else {
            return;
        };
        self.verified
            .retain(|_, cached| current.wrapping_sub(cached.generation) < oldest_age);
    }
}

/// The bytes a table able to hold `entry_capacity` entries takes: its buckets, a power of
/// two, at most seven eighths full.
fn table_bytes_for(entry_capacity: usize) -> usize {
    if entry_capacity == 0 {
        return 0;
    }
    let buckets = (entry_capacity.saturating_mul(TABLE_LOAD_DENOMINATOR) / TABLE_LOAD_NUMERATOR)
        .next_power_of_two();
    buckets.saturating_mul(BUCKET_BYTES)
}

/// The tables alive at once at most: the old one and the one it is rebuilt into.
const TABLES_WHILE_REBUILDING: usize = 2;

/// The most entries a cache of `budget_bytes` holds: the largest power-of-two table that
/// fits the budget twice ([`TABLES_WHILE_REBUILDING`]), at seven eighths full.
fn capacity_for_budget(budget_bytes: usize) -> usize {
    let table_budget_bytes = budget_bytes / TABLES_WHILE_REBUILDING;
    let largest_bucket_count = table_budget_bytes / BUCKET_BYTES;
    if largest_bucket_count < TABLE_LOAD_DENOMINATOR {
        return 0;
    }
    let buckets = 1_usize << largest_bucket_count.ilog2();
    buckets / TABLE_LOAD_DENOMINATOR * TABLE_LOAD_NUMERATOR
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wtxid, the rules, the generation, and the byte the table keeps of each bucket.
    #[test]
    fn derived_a_bucket_takes_41_bytes() {
        assert_eq!(BUCKET_BYTES, 32 + 4 + 4 + 1);
    }

    /// The buckets are a power of two, seven eighths full at most.
    #[test]
    fn derived_a_table_takes_the_buckets_that_hold_its_entries() {
        let buckets_for = |entry_capacity| table_bytes_for(entry_capacity) / BUCKET_BYTES;

        assert_eq!(buckets_for(0), 0);
        assert_eq!(buckets_for(7), 8);
        assert_eq!(buckets_for(14), 16);
        assert_eq!(buckets_for(114_688), 131_072);
    }

    /// Two tables of eight buckets at the least: one byte less holds nothing.
    #[test]
    fn breaking_a_budget_too_small_for_two_tables_holds_nothing() {
        let smallest_budget_bytes = 2 * 8 * BUCKET_BYTES;

        assert_eq!(capacity_for_budget(smallest_budget_bytes - 1), 0);
        assert_eq!(capacity_for_budget(smallest_budget_bytes), 7);
        assert_eq!(capacity_for_budget(2 * smallest_budget_bytes - 1), 7);
        assert_eq!(capacity_for_budget(2 * smallest_budget_bytes), 14);
    }
}
