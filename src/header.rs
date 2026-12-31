// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The header of a template: its version, its time, its difficulty.

use bitcoin2050_consensus::{
    BlockHeight, HeaderAncestry, HeaderContext, MAX_TIMEWARP_SECONDS, NetworkParameters,
    UnixTimeSeconds, expected_bits, median_time_past,
};
use bitcoin2050_primitives::{BlockHeader, MerkleRoot};

use crate::TemplateError;
use crate::chain::TemplateChain;
use crate::versionbits::compute_block_version;

/// The header of the block after the tip of `chain`, at the clock's `now` or at `minimum_time` if
/// the clock is late. Its nonce is zero, and so is its Merkle root: whoever mines it computes the
/// root with its own coinbase.
pub(crate) fn build_header<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    minimum_time: UnixTimeSeconds,
    now: UnixTimeSeconds,
) -> Result<BlockHeader, TemplateError> {
    let tip = chain.tip();
    let parent_height = BlockHeight::new(tip.height);
    let time_seconds = now.seconds().max(minimum_time.seconds());
    let time =
        u32::try_from(time_seconds).map_err(|_too_late| TemplateError::ClockOutOfRange { now })?;
    let context = HeaderContext {
        network: chain.network(),
        parent_height,
        ancestry: chain,
        current_time: now,
    };
    let bits = expected_bits(time, &context).map_err(|_missing| TemplateError::ChainContext)?;
    Ok(BlockHeader {
        version: compute_block_version(chain, parent_height)?,
        previous_block_hash: tip.block_hash,
        merkle_root: MerkleRoot::default(),
        time,
        bits,
        nonce: 0,
    })
}

/// The earliest time a miner may write in the block after `parent_height`: past the median time of
/// the blocks before it; at the first block of a period, at most ten minutes before its parent
/// (BIP94); at the last one, not before the first (BIP54).
///
/// # Errors
///
/// [`TemplateError::ChainContext`] when `ancestry` lacks a header.
pub fn minimum_time_after<Ancestry: HeaderAncestry + ?Sized>(
    network: &NetworkParameters,
    parent_height: BlockHeight,
    ancestry: &Ancestry,
) -> Result<UnixTimeSeconds, TemplateError> {
    let height = parent_height.next().ok_or(TemplateError::ChainContext)?;
    let context = HeaderContext {
        network,
        parent_height,
        ancestry,
        current_time: UnixTimeSeconds::new(0),
    };
    let median = median_time_past(&context).map_err(|_missing| TemplateError::ChainContext)?;
    let mut minimum = i64::from(median).saturating_add(1);
    let interval = network.difficulty_adjustment_interval_blocks().get();
    let position_in_period = height.value() % interval;
    if position_in_period == 0 {
        let parent_time = header_time(ancestry, parent_height)?;
        minimum = minimum.max(parent_time.saturating_sub(MAX_TIMEWARP_SECONDS));
    }
    if position_in_period == interval.saturating_sub(1) {
        let first_height = BlockHeight::new(height.value().saturating_sub(interval - 1));
        minimum = minimum.max(header_time(ancestry, first_height)?);
    }
    Ok(UnixTimeSeconds::new(minimum))
}

fn header_time<Ancestry: HeaderAncestry + ?Sized>(
    ancestry: &Ancestry,
    height: BlockHeight,
) -> Result<i64, TemplateError> {
    let ancestor = ancestry
        .header_at(height)
        .ok_or(TemplateError::ChainContext)?;
    Ok(i64::from(ancestor.time))
}
