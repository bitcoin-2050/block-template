// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which transactions a block takes: the chunks of the mempool, the best first, as long as they fit.

use std::collections::HashSet;
use std::sync::Arc;

use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds, is_final_lock_time};
use bitcoin2050_primitives::Transaction;
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_script::sigops::MAX_BLOCK_SIGOPS_COST;

use crate::TemplateError;
use crate::mempool::{ChunkSource, MempoolEntry, MiningChunk};
use crate::template::AssemblerOptions;
use crate::units::{Sats, SigopCost, WeightUnits};

/// After this many chunks refused in a row, a block nearly full is full.
const MAX_CONSECUTIVE_FAILURES: u32 = 1_000;
/// "Nearly full": within this many units of the limit.
const NEARLY_FULL_WEIGHT_UNITS: u64 = 4_000;
/// The most any block weighs (BIP141).
const HEAVIEST_BLOCK: WeightUnits = WeightUnits::new(MAX_BLOCK_WEIGHT_UNITS);
/// Fee rates are written in satoshis per 1,000 vbytes.
const VBYTES_PER_KILO_VBYTE: i128 = 1_000;

/// The place of the block a selection is for: what decides whether a lock time has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSlot {
    /// Its height.
    pub height: BlockHeight,
    /// The time lock times are compared with: the median time past of its parent (BIP113).
    pub lock_time_cutoff: UnixTimeSeconds,
}

/// The transactions taken, and what they add up to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// The transactions, in block order.
    pub entries: Vec<Arc<MempoolEntry>>,
    /// Their weight, with what is kept for the header and the coinbase.
    pub weight: WeightUnits,
    /// The cost of their signature operations, with what is kept for the coinbase.
    pub sigop_cost: SigopCost,
    /// Their fees.
    pub fees: Sats,
    /// The fee rate of each chunk taken, in order: what a fee estimator reads.
    pub chunk_fee_rates: Vec<ChunkFeeRate>,
}

/// The fee and the size that rank a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkFeeRate {
    /// The fee; negative when a node wants the chunk last.
    pub fee_sats: i64,
    /// The size, rounded up.
    pub virtual_size_vbytes: u64,
}

impl ChunkFeeRate {
    /// The rate of `chunk`.
    ///
    /// # Errors
    ///
    /// [`TemplateError::Overflow`] for a chunk of negative weight, which no transaction has.
    fn of_chunk(chunk: &MiningChunk) -> Result<ChunkFeeRate, TemplateError> {
        let weight_units = u64::try_from(chunk.fee_and_weight.weight_units())
            .map_err(|_negative| TemplateError::Overflow)?;
        Ok(ChunkFeeRate {
            fee_sats: chunk.fee_and_weight.fee_sats(),
            virtual_size_vbytes: WeightUnits::new(weight_units).virtual_size_vbytes(),
        })
    }

    fn is_below(self, minimum_sats_per_kilo_vbyte: u64) -> bool {
        let fee = i128::from(self.fee_sats).saturating_mul(VBYTES_PER_KILO_VBYTE);
        let least_fee = i128::from(minimum_sats_per_kilo_vbyte)
            .saturating_mul(i128::from(self.virtual_size_vbytes));
        fee < least_fee
    }
}

/// Takes the chunks of `mempool` for the block of `slot`, from the best fee rate down, each whole or
/// not at all, within the limits of `options`.
///
/// A chunk left out shuts out those after it in its cluster, which may spend its outputs. The
/// selection ends at the first chunk below the lowest fee rate, or when a block nearly full has
/// refused a thousand chunks in a row. A limit above that of the network counts as that of the network.
///
/// # Errors
///
/// [`TemplateError::InconsistentMempool`], or [`TemplateError::Overflow`].
pub fn select_transactions<Source: ChunkSource>(
    mempool: &Source,
    options: &AssemblerOptions,
    slot: BlockSlot,
) -> Result<Selection, TemplateError> {
    let options = &AssemblerOptions {
        max_weight: options.max_weight.min(HEAVIEST_BLOCK),
        ..*options
    };
    let mut selection = Selection::empty(options);
    let mut excluded_clusters = HashSet::new();
    let mut consecutive_failures: u32 = 0;
    for chunk in mempool.chunks_in_mining_order() {
        let chunk = chunk.map_err(TemplateError::InconsistentMempool)?;
        if excluded_clusters.contains(&chunk.cluster) {
            continue;
        }
        let fee_rate = ChunkFeeRate::of_chunk(&chunk)?;
        if fee_rate.is_below(options.min_fee_rate_sats_per_kilo_vbyte) {
            break;
        }
        let sums = ChunkSums::of_chunk(&chunk)?;
        if selection.has_room_for(sums, options) && is_final_chunk(&chunk, slot) {
            consecutive_failures = 0;
            selection.take(chunk, sums, fee_rate)?;
            continue;
        }
        if !chunk.is_last_of_its_cluster {
            excluded_clusters.insert(chunk.cluster);
        }
        consecutive_failures = consecutive_failures.saturating_add(1);
        if consecutive_failures > MAX_CONSECUTIVE_FAILURES && selection.is_nearly_full(options) {
            break;
        }
    }
    Ok(selection)
}

/// What the transactions of a chunk really add up to.
#[derive(Debug, Clone, Copy)]
struct ChunkSums {
    weight: WeightUnits,
    sigop_cost: SigopCost,
}

impl ChunkSums {
    fn of_chunk(chunk: &MiningChunk) -> Result<ChunkSums, TemplateError> {
        let mut sums = ChunkSums {
            weight: WeightUnits::ZERO,
            sigop_cost: SigopCost::ZERO,
        };
        for entry in &chunk.entries {
            sums = ChunkSums {
                weight: sums
                    .weight
                    .checked_add(entry.weight)
                    .ok_or(TemplateError::Overflow)?,
                sigop_cost: sums
                    .sigop_cost
                    .checked_add(entry.sigop_cost)
                    .ok_or(TemplateError::Overflow)?,
            };
        }
        Ok(sums)
    }
}

impl Selection {
    /// Nothing but what `options` keep for the header and the coinbase.
    pub(crate) fn empty(options: &AssemblerOptions) -> Selection {
        Selection {
            entries: Vec::new(),
            weight: options.reserved_weight,
            sigop_cost: options.coinbase_sigops_reserved,
            fees: Sats::ZERO,
            chunk_fee_rates: Vec::new(),
        }
    }

    /// Whether the block stays strictly below both limits with a chunk of `sums` more.
    fn has_room_for(&self, sums: ChunkSums, options: &AssemblerOptions) -> bool {
        let weight = self.weight.checked_add(sums.weight);
        let sigop_cost = self.sigop_cost.checked_add(sums.sigop_cost);
        let has_weight = weight.is_some_and(|weight| weight < options.max_weight);
        let has_sigops = sigop_cost.is_some_and(|cost| cost.value() < MAX_BLOCK_SIGOPS_COST);
        has_weight && has_sigops
    }

    fn is_nearly_full(&self, options: &AssemblerOptions) -> bool {
        self.weight.value().saturating_add(NEARLY_FULL_WEIGHT_UNITS) > options.max_weight.value()
    }

    fn take(
        &mut self,
        chunk: MiningChunk,
        sums: ChunkSums,
        fee_rate: ChunkFeeRate,
    ) -> Result<(), TemplateError> {
        self.weight = self
            .weight
            .checked_add(sums.weight)
            .ok_or(TemplateError::Overflow)?;
        self.sigop_cost = self
            .sigop_cost
            .checked_add(sums.sigop_cost)
            .ok_or(TemplateError::Overflow)?;
        for entry in chunk.entries {
            self.fees = self
                .fees
                .checked_add(entry.fee)
                .ok_or(TemplateError::Overflow)?;
            self.entries.push(entry);
        }
        self.chunk_fee_rates.push(fee_rate);
        Ok(())
    }
}

fn is_final_chunk(chunk: &MiningChunk, slot: BlockSlot) -> bool {
    chunk
        .entries
        .iter()
        .all(|entry| is_final(&entry.transaction, slot))
}

/// Whether the lock time of `transaction` has passed in the block of `slot`.
pub(crate) fn is_final(transaction: &Transaction, slot: BlockSlot) -> bool {
    let sequences = transaction.inputs.iter().map(|input| input.sequence);
    is_final_lock_time(
        transaction.lock_time,
        sequences,
        slot.height,
        slot.lock_time_cutoff,
    )
}
