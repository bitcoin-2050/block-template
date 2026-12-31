// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The mempool, as the template sees it: chunks of transactions, the best first.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use bitcoin2050_mempool_cluster::{FeeAndWeight, FeeRateError};
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_primitives::{DecodeError, Transaction, TransactionIdentifiers, Txid};
use bitcoin2050_script::sigops::{legacy_sigop_count, transaction_sigop_cost};
use bitcoin2050_script::{ScriptFlags, SpentOutput};

use crate::chunk_entries::ChunkEntries;
use crate::graph::ClusterId;
use crate::units::{Sats, SigopCost, WeightUnits};

/// What one unit of [`MempoolEntry::sigop_cost`] weighs in the order of a block, unless a node is told
/// otherwise (`-bytespersigop`).
pub const WEIGHT_UNITS_PER_SIGOP: u64 = 20;

/// A transaction that waits to be mined, with everything a template reads of it. What is large is
/// shared: a template never copies a transaction.
///
/// The template is built on these values without computing them again: they come from your own
/// mempool. A fee above the real one makes an invalid block, and is refused; one below it is lost, and
/// [`TemplateBuilder::check`](crate::template::TemplateBuilder::check) finds it: in a template made by
/// somebody else, none of these values is believed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolEntry {
    /// The transaction.
    pub transaction: Arc<Transaction>,
    /// Its bytes with their witnesses, as received: the template serves them as they are.
    pub raw_bytes: Arc<Vec<u8>>,
    /// Its txid and wtxid.
    pub identifiers: TransactionIdentifiers,
    /// What it pays: its inputs less its outputs.
    pub fee: Sats,
    /// Its weight.
    pub weight: WeightUnits,
    /// What its signature operations cost, with those of the scripts it spends
    /// ([`transaction_sigop_cost`]).
    pub sigop_cost: SigopCost,
}

impl MempoolEntry {
    /// The entry of a transaction, from its bytes as a node gives them, witnesses included. `spent_outputs` are
    /// the outputs it spends, in the order of its inputs: from the chain, or from another transaction that waits.
    ///
    /// Its scripts are not run, and its inputs are not looked for: the template does both.
    ///
    /// # Errors
    ///
    /// [`EntryError`] when the bytes are not one transaction, or do not go with `spent_outputs`.
    pub fn from_bytes(
        raw_bytes: Vec<u8>,
        spent_outputs: &[SpentOutput],
    ) -> Result<MempoolEntry, EntryError> {
        let transaction = Transaction::decode_exact(&raw_bytes).map_err(EntryError::Bytes)?;
        let count_error = EntryError::SpentOutputCount {
            inputs: transaction.inputs.len(),
            spent_outputs: spent_outputs.len(),
        };
        if transaction.inputs.len() != spent_outputs.len() {
            return Err(count_error);
        }
        let spent_scripts = spent_outputs
            .iter()
            .map(|output| output.script_pubkey.as_slice());
        let sigop_cost = transaction_sigop_cost(
            &transaction,
            legacy_sigop_count(&transaction),
            spent_scripts,
            ScriptFlags::POST_TAPROOT,
        )
        .map_err(|_same_count| count_error)?;
        Ok(MempoolEntry {
            fee: fee_of(&transaction, spent_outputs)?,
            weight: WeightUnits::new(transaction.weight_units()),
            sigop_cost: SigopCost::new(sigop_cost),
            identifiers: transaction.identifiers(),
            transaction: Arc::new(transaction),
            raw_bytes: Arc::new(raw_bytes),
        })
    }

    /// Its fee and its sigop-adjusted weight, for
    /// [`TransactionGraph::add_transaction`](crate::graph::TransactionGraph::add_transaction).
    ///
    /// A block has room for so many bytes, and for so many signature operations. Nodes put both on one
    /// scale: a transaction weighs its bytes, or [`WEIGHT_UNITS_PER_SIGOP`] for each operation if that is
    /// more.
    ///
    /// # Errors
    ///
    /// [`FeeRateError`] when it weighs more than a whole block: none can hold it.
    pub fn fee_and_weight(&self) -> Result<FeeAndWeight, FeeRateError> {
        let sigop_weight_units = self
            .sigop_cost
            .value()
            .saturating_mul(WEIGHT_UNITS_PER_SIGOP);
        let adjusted_weight_units = self.weight.value().max(sigop_weight_units);
        let as_signed = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        if adjusted_weight_units > MAX_BLOCK_WEIGHT_UNITS {
            return Err(FeeRateError::WeightOutOfRange {
                weight_units: as_signed(adjusted_weight_units),
            });
        }
        FeeAndWeight::transaction(
            as_signed(self.fee.value()),
            as_signed(adjusted_weight_units),
        )
    }
}

/// What the inputs hold, less what the outputs pay.
fn fee_of(transaction: &Transaction, spent_outputs: &[SpentOutput]) -> Result<Sats, EntryError> {
    let spent_sats = spent_outputs.iter().map(|output| output.amount_sats);
    let paid_sats = transaction.outputs.iter().map(|output| output.value.0);
    let input_sats: i128 = spent_sats.map(i128::from).sum();
    let output_sats: i128 = paid_sats.map(i128::from).sum();
    let fee_sats = u64::try_from(input_sats - output_sats);
    fee_sats
        .map(Sats::new)
        .map_err(|_| EntryError::OutputsAboveInputs {
            input_sats,
            output_sats,
        })
}

/// Why bytes and the outputs they spend do not make a [`MempoolEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryError {
    /// The bytes are not one whole transaction.
    Bytes(DecodeError),
    /// As many outputs are needed as the transaction has inputs.
    SpentOutputCount {
        /// The inputs of the transaction.
        inputs: usize,
        /// The outputs given.
        spent_outputs: usize,
    },
    /// The transaction pays more than it spends: no block can hold it, or the outputs given are not its own.
    OutputsAboveInputs {
        /// The sum of the outputs given.
        input_sats: i128,
        /// The sum of what it pays.
        output_sats: i128,
    },
}

impl fmt::Display for EntryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryError::Bytes(error) => write!(formatter, "not a transaction: {error}"),
            EntryError::SpentOutputCount {
                inputs,
                spent_outputs,
            } => write!(
                formatter,
                "the transaction has {inputs} inputs, and {spent_outputs} spent outputs were given"
            ),
            EntryError::OutputsAboveInputs {
                input_sats,
                output_sats,
            } => write!(
                formatter,
                "the transaction pays {output_sats} sat and spends {input_sats}"
            ),
        }
    }
}

impl Error for EntryError {}

/// Transactions of one cluster to take together or leave together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiningChunk {
    /// The transactions, parents before children.
    pub entries: ChunkEntries,
    /// The fee and the weight that rank it. They are not always the sums of its entries: a node may
    /// prefer a transaction, and counts more weight for one with many signature operations.
    pub fee_and_weight: FeeAndWeight,
    /// The cluster it comes from.
    pub cluster: ClusterId,
    /// Whether no chunk of its cluster comes after it.
    pub is_last_of_its_cluster: bool,
}

/// A chunk names a transaction the mempool does not hold: a fault of the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingEntry {
    /// The transaction.
    pub txid: Txid,
}

impl fmt::Display for MissingEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the mempool does not hold {}", self.txid)
    }
}

impl Error for MissingEntry {}

/// A mempool a template can be made from.
///
/// [`TransactionGraph::mining_chunks`](crate::graph::TransactionGraph::mining_chunks) gives the chunks
/// of a mempool that keeps its transactions in such a graph.
pub trait ChunkSource {
    /// Every chunk, from the best fee rate to the lowest, those of one cluster in their order.
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>>;
}

/// No mempool, no transaction.
impl<Source: ChunkSource> ChunkSource for Option<&Source> {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        self.iter()
            .flat_map(|source| source.chunks_in_mining_order())
    }
}
