// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a template needs to know of the chain it is built on.

use bitcoin2050_consensus::{
    BlockHeight, HeaderAncestry, HeaderContext, NetworkParameters, UnixTimeSeconds,
    median_time_past,
};
use bitcoin2050_primitives::OutPoint;
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::chain::ChainTip;

use crate::versionbits::Bip9Deployment;

/// The chain a template is built on: its rules, its headers and its unspent coins, as the node holds
/// them.
pub trait TemplateChain: HeaderAncestry {
    /// The rules of the network.
    fn network(&self) -> &'static NetworkParameters;

    /// The soft forks its miners may signal (BIP9). By default none.
    fn deployments(&self) -> &'static [Bip9Deployment] {
        &[]
    }

    /// The last block.
    fn tip(&self) -> ChainTip;

    /// The version of the header at `height`, if the chain holds it.
    fn version_at(&self, height: BlockHeight) -> Option<i32>;

    /// The unspent coin at `outpoint`, if any.
    fn unspent_coin(&self, outpoint: &OutPoint) -> Option<Coin>;

    /// Whether there is an unspent coin at `outpoint`.
    fn has_unspent_coin(&self, outpoint: &OutPoint) -> bool {
        self.unspent_coin(outpoint).is_some()
    }

    /// The median time past at `height`: that of the eleven blocks that end there. `None` past the
    /// tip.
    fn median_time_past_at(&self, height: BlockHeight) -> Option<UnixTimeSeconds> {
        let context = HeaderContext {
            network: self.network(),
            parent_height: height,
            ancestry: self,
            current_time: UnixTimeSeconds::new(0),
        };
        let median = median_time_past(&context).ok()?;
        Some(UnixTimeSeconds::new(i64::from(median)))
    }
}
