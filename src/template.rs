// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The template itself, and how it is made.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds, block_subsidy_sats};
use bitcoin2050_primitives::constants::{
    MAX_BLOCK_BASE_SIZE_BYTES, MIN_INPUT_SIZE_BYTES, MIN_OUTPUT_SIZE_BYTES,
    MIN_TRANSACTION_SIZE_BYTES,
};
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, Transaction, Txid, Witness, weight_units_from_sizes,
};
use bitcoin2050_script::{ScriptFlags, SignatureVerifier};

use crate::TemplateError;
use crate::chain::TemplateChain;
use crate::coinbase::{
    COMMITMENT_WEIGHT_UNITS, build_coinbase, claim, commit_to_witnesses, witness_commitment_script,
};
use crate::header::{build_header, minimum_time_after};
use crate::mempool::{ChunkSource, MempoolEntry};
use crate::payouts::sigop_cost_of;
use crate::script_checks::KnownScripts;
use crate::selection::{BlockSlot, Selection, select_transactions};
use crate::units::{Sats, SigopCost, WeightUnits};
use crate::validity::{
    BlockChecker, ScriptRunCounts, ScriptsLeft, ValidityError, header_and_count_bytes,
};

/// No block holds more transactions: the smallest has one input and one output.
const MOST_TRANSACTIONS_IN_A_BLOCK: usize = MAX_BLOCK_BASE_SIZE_BYTES
    / (MIN_TRANSACTION_SIZE_BYTES + MIN_INPUT_SIZE_BYTES + MIN_OUTPUT_SIZE_BYTES);

/// The limits of a template, and what it holds besides the coinbase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssemblerOptions {
    /// Weight kept for the header, the number of transactions and the coinbase. [`TemplateBuilder::build`]
    /// keeps what its own coinbase takes when this is less.
    pub reserved_weight: WeightUnits,
    /// Cost of signature operations kept for the coinbase, and no less than its own either.
    pub coinbase_sigops_reserved: SigopCost,
    /// The most the block weighs. No block weighs more than 4,000,000: above, that is the limit.
    pub max_weight: WeightUnits,
    /// The lowest fee rate taken, in satoshis per 1,000 vbytes.
    pub min_fee_rate_sats_per_kilo_vbyte: u64,
    /// Whether transactions are taken.
    pub contents: TemplateContents,
}

/// Whether a template takes transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateContents {
    /// The best chunks of the mempool.
    FromMempool,
    /// The coinbase alone: what a pool can send at once, while the full template is made.
    CoinbaseOnly,
}

impl AssemblerOptions {
    /// A full block, any transaction that pays, and 2,000 vbytes kept for the coinbase: what nodes do
    /// unless told otherwise.
    pub const DEFAULT: AssemblerOptions = AssemblerOptions {
        reserved_weight: WeightUnits::new(8_000),
        coinbase_sigops_reserved: SigopCost::new(400),
        max_weight: WeightUnits::new(4_000_000),
        min_fee_rate_sats_per_kilo_vbyte: 1,
        contents: TemplateContents::FromMempool,
    };
}

impl AssemblerOptions {
    /// These options, with no less kept than the header, the number of transactions and `coinbase` take, once
    /// it commits to the witnesses: the block made with them is never too heavy, whatever they said.
    fn with_room_for_its_own(self, coinbase: &Transaction) -> AssemblerOptions {
        let framing_bytes = header_and_count_bytes(MOST_TRANSACTIONS_IN_A_BLOCK);
        let framing_weight_units = weight_units_from_sizes(framing_bytes, framing_bytes);
        let coinbase_weight_units = coinbase
            .weight_units()
            .saturating_add(COMMITMENT_WEIGHT_UNITS);
        let own_weight =
            WeightUnits::new(framing_weight_units.saturating_add(coinbase_weight_units));
        let own_sigop_cost = SigopCost::new(sigop_cost_of(coinbase));
        AssemblerOptions {
            reserved_weight: self.reserved_weight.max(own_weight),
            coinbase_sigops_reserved: self.coinbase_sigops_reserved.max(own_sigop_cost),
            ..self
        }
    }
}

impl Default for AssemblerOptions {
    fn default() -> AssemblerOptions {
        AssemblerOptions::DEFAULT
    }
}

/// The template asked for.
#[derive(Debug, Clone, Copy)]
pub struct TemplateRequest<'request> {
    /// The clock, in Unix time.
    pub now: UnixTimeSeconds,
    /// The script the coinbase pays: the miner's, or any one if the miner makes its own coinbase.
    pub coinbase_output_script: &'request [u8],
    /// Its limits.
    pub options: AssemblerOptions,
}

/// A block ready to be mined, but for its proof of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTemplate {
    /// The header, its nonce and its Merkle root at zero: the miner computes the root with its own
    /// coinbase.
    pub header: BlockHeader,
    /// The height of the block.
    pub height: BlockHeight,
    /// The earliest time the header may carry.
    pub minimum_time: UnixTimeSeconds,
    /// The coinbase, with its commitment.
    pub coinbase: Transaction,
    /// The transactions after the coinbase, in block order.
    pub transactions: Vec<Arc<MempoolEntry>>,
    /// What the coinbase may claim: the subsidy and the fees.
    pub coinbase_value: Sats,
    /// The script of the output that commits to the witnesses.
    pub witness_commitment_script: Vec<u8>,
    /// The fees of the transactions.
    pub fees: Sats,
    /// The weight counted while they were chosen, with what was kept.
    pub selection_weight: WeightUnits,
    /// The cost of signature operations counted while they were chosen, with what was kept.
    pub selection_sigop_cost: SigopCost,
}

impl BlockTemplate {
    /// The whole block, coinbase first, with its Merkle root. Only the nonce is left to find.
    ///
    /// Change the coinbase or the header before, in the template: what a block commits to is computed here. To pay
    /// several scripts, use [`BlockTemplate::pay`]; if you change the coinbase by hand, ask
    /// [`TemplateBuilder::check`] whether the block is still valid.
    #[must_use]
    pub fn to_block(&self) -> Block {
        let chosen = self.transactions.iter();
        let transactions = std::iter::once(self.coinbase.clone())
            .chain(chosen.map(|entry| Transaction::clone(&entry.transaction)))
            .collect();
        let mut block = Block {
            header: self.header,
            transactions,
        };
        block.header.merkle_root = block.compute_merkle_root().root();
        block
    }

    /// What links the coinbase to the Merkle root: the hash beside its own at each level of the tree, the lowest first.
    /// Whoever has it computes the root of any coinbase, with one hash a level and no transaction.
    #[must_use]
    pub fn coinbase_branch(&self) -> Vec<Hash256> {
        let txids = self.transactions.iter();
        let mut level: Vec<Hash256> = txids
            .map(|entry| *entry.identifiers.txid.as_hash())
            .collect();
        let mut branch = Vec::new();
        while let Some((beside_the_coinbase, others)) = level.split_first() {
            branch.push(*beside_the_coinbase);
            level = hash_pairs(others);
        }
        branch
    }
}

/// The level above `level` in a Merkle tree: a last hash alone is paired with itself.
fn hash_pairs(level: &[Hash256]) -> Vec<Hash256> {
    let mut pairs = Vec::with_capacity(level.len().div_ceil(2));
    for pair in level.chunks(2) {
        let (Some(left), Some(right)) = (pair.first(), pair.last()) else {
            continue;
        };
        let mut both = [0; 2 * HASH_BYTES];
        let (left_half, right_half) = both.split_at_mut(HASH_BYTES);
        left_half.copy_from_slice(left.as_bytes());
        right_half.copy_from_slice(right.as_bytes());
        pairs.push(both);
    }
    Hash256::double_sha256_many(&pairs)
}

/// The size of a hash.
const HASH_BYTES: usize = 32;
/// From so many transactions, what can be done beside the rest is, on a thread of its own: below, a thread costs more than
/// it spares.
pub(crate) const TRANSACTIONS_WORTH_A_THREAD: usize = 500;

/// How long each step took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssemblyTimings {
    /// Choosing the transactions.
    pub selection: Duration,
    /// Making the coinbase and the header, then checking the block.
    pub validity: Duration,
}

/// A template, and how it was made.
#[derive(Debug, Clone)]
pub struct BuiltTemplate {
    /// The template. It passed every rule of a block but its proof of work.
    pub template: BlockTemplate,
    /// Its [`BlockTemplate::coinbase_branch`], made while the block was checked.
    pub coinbase_branch: Vec<Hash256>,
    /// The fee rate of each chunk taken, in order.
    pub chunk_fee_rates: Vec<crate::selection::ChunkFeeRate>,
    /// The scripts run to check it, and those already known to pass.
    pub scripts: ScriptRunCounts,
    /// How long it took.
    pub timings: AssemblyTimings,
}

/// Makes templates on the tip of a chain, and checks those of others.
#[derive(Clone, Copy)]
pub struct TemplateBuilder<'node, Chain: ?Sized> {
    chain: &'node Chain,
    verifier: &'node SignatureVerifier,
    known_scripts: &'node dyn KnownScripts,
}

impl<Chain: ?Sized> fmt::Debug for TemplateBuilder<'_, Chain> {
    /// It holds what you gave it, and nothing of its own.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TemplateBuilder")
            .finish_non_exhaustive()
    }
}

impl<'node, Chain: TemplateChain + ?Sized> TemplateBuilder<'node, Chain> {
    /// Builds on `chain`; the scripts `known_scripts` has seen pass are not run again.
    #[must_use]
    pub fn new(
        chain: &'node Chain,
        verifier: &'node SignatureVerifier,
        known_scripts: &'node dyn KnownScripts,
    ) -> TemplateBuilder<'node, Chain> {
        TemplateBuilder {
            chain,
            verifier,
            known_scripts,
        }
    }

    /// The rules that the scripts of the next block obey: those to verify a transaction under, for
    /// [`ScriptExecutionCache::insert`](crate::script_checks::ScriptExecutionCache::insert) to spare it here.
    ///
    /// # Errors
    ///
    /// [`TemplateError::ChainContext`] when no height follows that of the tip.
    pub fn script_rules(&self) -> Result<ScriptFlags, TemplateError> {
        let parent_height = BlockHeight::new(self.chain.tip().height);
        let height = parent_height.next().ok_or(TemplateError::ChainContext)?;
        // The hash of a block matters for two old ones alone: no block still to be mined.
        let unknown_hash = BlockHash::default();
        let network = self.chain.network().network();
        Ok(ScriptFlags::for_block(network, height, &unknown_hash))
    }

    /// The best block that can be made now with the transactions of `mempool`, checked as any block
    /// is: a miner never works on an invalid one.
    ///
    /// The fee of each entry is taken as the mempool gives it. One above the real fee is refused, by the
    /// name of its transaction. One below it still makes a valid block, whose coinbase claims that much
    /// less: it is given, for a miner to have a block, and [`Self::check`] names the entry.
    ///
    /// # Errors
    ///
    /// [`TemplateError`].
    pub fn build<Source: ChunkSource>(
        &self,
        mempool: &Source,
        request: &TemplateRequest<'_>,
    ) -> Result<BuiltTemplate, TemplateError> {
        self.build_from(self.choose(mempool, request)?, request.now)
    }

    /// The same block, from the transactions that [`Self::choose`] took on this very tip, at the clock's `now`: the
    /// mempool is not read any more. A node whose mempool is behind a lock gives it back between the two, a third of the
    /// way.
    ///
    /// # Errors
    ///
    /// [`TemplateError`]; [`ValidityError::NotOnTip`] when a block came since they were chosen.
    pub fn build_from(
        &self,
        chosen: ChosenBlock,
        now: UnixTimeSeconds,
    ) -> Result<BuiltTemplate, TemplateError> {
        if chosen.parent != self.chain.tip().block_hash {
            return Err(TemplateError::Invalid(ValidityError::NotOnTip));
        }
        let selection_time = chosen.selection_time;
        let selected = Instant::now();
        let chunk_fee_rates = chosen.selection.chunk_fee_rates.clone();
        let template = assemble(self.chain, chosen, now)?;
        let (scripts, coinbase_branch) = self.check_and_link(&template, now)?;
        Ok(BuiltTemplate {
            template,
            coinbase_branch,
            chunk_fee_rates,
            scripts,
            timings: AssemblyTimings {
                selection: selection_time,
                validity: selected.elapsed(),
            },
        })
    }

    /// Checks `template`, just assembled, and makes its branch meanwhile.
    fn check_and_link(
        &self,
        template: &BlockTemplate,
        now: UnixTimeSeconds,
    ) -> Result<(ScriptRunCounts, Vec<Hash256>), TemplateError> {
        let check = || {
            let checked = self.checker_at(now).check_just_assembled(template);
            checked.map_err(TemplateError::Invalid)
        };
        if template.transactions.len() < TRANSACTIONS_WORTH_A_THREAD {
            return Ok((check()?, template.coinbase_branch()));
        }
        std::thread::scope(|scope| {
            let linking = std::thread::Builder::new()
                .name("coinbase-branch".to_owned())
                .spawn_scoped(scope, || template.coinbase_branch());
            let scripts = check()?;
            // No thread to be had, or one that panicked: the branch is made here.
            let branch = linking.ok().and_then(|linking| linking.join().ok());
            Ok((
                scripts,
                branch.unwrap_or_else(|| template.coinbase_branch()),
            ))
        })
    }

    /// The transactions of `mempool` for the block after the tip, as `request` asks: what [`Self::build_from`] makes a
    /// template of. No coin is read yet, and nothing is checked.
    ///
    /// # Errors
    ///
    /// [`TemplateError::InconsistentMempool`], [`TemplateError::Overflow`], or [`TemplateError::ChainContext`].
    pub fn choose<Source: ChunkSource>(
        &self,
        mempool: &Source,
        request: &TemplateRequest<'_>,
    ) -> Result<ChosenBlock, TemplateError> {
        let started = Instant::now();
        let slot = next_block_slot(self.chain)?;
        let coinbase = build_coinbase(slot.height, Sats::ZERO, request.coinbase_output_script);
        let options = request.options.with_room_for_its_own(&coinbase);
        Ok(ChosenBlock {
            parent: self.chain.tip().block_hash,
            height: slot.height,
            selection: select_for(mempool, &options, slot)?,
            coinbase,
            selection_time: started.elapsed(),
        })
    }

    /// The transaction that made [`Self::build`] refuse with `refusal`, for the same `mempool` and the same
    /// `request`: the one to take out before you build again. `None` when no transaction is at fault.
    ///
    /// # Errors
    ///
    /// [`TemplateError`]: the transactions cannot be chosen again.
    pub fn refused_transaction<Source: ChunkSource>(
        &self,
        mempool: &Source,
        request: &TemplateRequest<'_>,
        refusal: &ValidityError,
    ) -> Result<Option<Txid>, TemplateError> {
        // The coinbase comes first in the block, and is not one of those chosen.
        let Some(chosen_position) = refusal.position().and_then(|place| place.checked_sub(1))
        else {
            return Ok(None);
        };
        let chosen = self.choose(mempool, request)?;
        let refused = chosen.selection.entries.get(chosen_position);
        Ok(refused.map(|entry| entry.identifiers.txid))
    }

    /// Checks `template`, made by anyone, as nodes check a block, but for its proof of work and its
    /// Merkle root, at the clock's `now`.
    ///
    /// Nothing the template says is believed. Its height must be the one after the tip. The txids,
    /// the weights, the fees and the costs of signature operations are computed from its
    /// transactions, and what it says of itself is then compared with them:
    /// [`BlockTemplate::selection_weight`] and [`BlockTemplate::selection_sigop_cost`], which hold
    /// what was kept for the coinbase, must be no less than the sums.
    ///
    /// # Errors
    ///
    /// The first rule it breaks, a failing script after every other rule; then the first thing it says
    /// wrongly ([`ValidityError::WrongEntry`], [`ValidityError::WrongField`]).
    pub fn check(
        &self,
        template: &BlockTemplate,
        now: UnixTimeSeconds,
    ) -> Result<ScriptRunCounts, ValidityError> {
        self.checker_at(now).check_template(template)
    }

    /// Checks `block`, made by anyone, as [`Self::check`] does, and its Merkle root too: for a block
    /// that comes without a template, as mining software proposes one (BIP23). Its proof of work is
    /// not looked at, nor the signature that a signet asks for in its place (BIP325).
    ///
    /// # Errors
    ///
    /// The first rule it breaks, a failing script after every other rule.
    pub fn check_block(
        &self,
        block: &Block,
        now: UnixTimeSeconds,
    ) -> Result<ScriptRunCounts, ValidityError> {
        self.checker_at(now).check_block(block)
    }

    /// Checks `block` as [`Self::check_block`] does, but for its Merkle root: whoever mines it has
    /// still to make it.
    ///
    /// # Errors
    ///
    /// The first rule it breaks, a failing script after every other rule.
    pub fn check_unfinished_block(
        &self,
        block: &Block,
        now: UnixTimeSeconds,
    ) -> Result<ScriptRunCounts, ValidityError> {
        self.checker_at(now).check_unfinished_block(block)
    }

    /// Checks `block` as [`Self::check_unfinished_block`] does, but for its scripts: those not known to pass are given back with
    /// the coins they spend. A node then lets its chain go on, and has several threads run them ([`ScriptsLeft::run`]).
    ///
    /// # Errors
    ///
    /// The first rule it breaks, scripts apart.
    pub fn check_all_but_scripts(
        &self,
        block: &Block,
        now: UnixTimeSeconds,
    ) -> Result<ScriptsLeft, ValidityError> {
        self.checker_at(now).check_all_but_scripts(block)
    }

    fn checker_at(&self, now: UnixTimeSeconds) -> BlockChecker<'node, Chain> {
        BlockChecker {
            chain: self.chain,
            known_scripts: self.known_scripts,
            verifier: self.verifier,
            now,
        }
    }
}

/// The slot of the block after the tip of `chain`.
///
/// # Errors
///
/// [`TemplateError::ChainContext`] when the chain lacks a header.
pub fn next_block_slot<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
) -> Result<BlockSlot, TemplateError> {
    let parent_height = BlockHeight::new(chain.tip().height);
    let height = parent_height.next().ok_or(TemplateError::ChainContext)?;
    let lock_time_cutoff = chain
        .median_time_past_at(parent_height)
        .ok_or(TemplateError::ChainContext)?;
    Ok(BlockSlot {
        height,
        lock_time_cutoff,
    })
}

/// The transactions of `mempool` that `options` ask for in the block of `slot`.
fn select_for<Source: ChunkSource>(
    mempool: &Source,
    options: &AssemblerOptions,
    slot: BlockSlot,
) -> Result<Selection, TemplateError> {
    match options.contents {
        TemplateContents::FromMempool => select_transactions(mempool, options, slot),
        TemplateContents::CoinbaseOnly => Ok(Selection::empty(options)),
    }
}

/// The transactions chosen for a block ([`TemplateBuilder::choose`]), and the coinbase that they left room for: it claims
/// nothing yet.
#[derive(Debug, Clone)]
pub struct ChosenBlock {
    /// The block they were chosen to follow: on any other, their height is wrong.
    parent: BlockHash,
    height: BlockHeight,
    selection: Selection,
    coinbase: Transaction,
    selection_time: Duration,
}

impl ChosenBlock {
    /// The transactions, in block order, the coinbase apart.
    #[must_use]
    pub fn transactions(&self) -> &[Arc<MempoolEntry>] {
        &self.selection.entries
    }
}

/// The reward in the coinbase, its commitment, and the header around the selection.
fn assemble<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    chosen: ChosenBlock,
    now: UnixTimeSeconds,
) -> Result<BlockTemplate, TemplateError> {
    let ChosenBlock {
        height,
        selection,
        mut coinbase,
        ..
    } = chosen;
    let subsidy = Sats::new(block_subsidy_sats(height, chain.network()));
    let coinbase_value = subsidy
        .checked_add(selection.fees)
        .ok_or(TemplateError::Overflow)?;
    claim(&mut coinbase, coinbase_value);
    let witness_commitment_script = witness_commitment_script(&selection.entries);
    commit_to_witnesses(&mut coinbase, witness_commitment_script.clone());
    let takes_witnesses = height >= chain.network().segwit_height();
    if let (false, Some(input)) = (takes_witnesses, coinbase.inputs.first_mut()) {
        // Before the block from which witnesses are allowed, that of the coinbase would be refused too.
        input.witness = Witness::default();
    }
    let parent_height = BlockHeight::new(chain.tip().height);
    let minimum_time = minimum_time_after(chain.network(), parent_height, chain)?;
    Ok(BlockTemplate {
        header: build_header(chain, minimum_time, now)?,
        height,
        minimum_time,
        coinbase,
        transactions: selection.entries,
        coinbase_value,
        witness_commitment_script,
        fees: selection.fees,
        selection_weight: selection.weight,
        selection_sigop_cost: selection.sigop_cost,
    })
}
