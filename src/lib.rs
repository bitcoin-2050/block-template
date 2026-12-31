// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The next block to mine: the transactions that pay the most, a coinbase, a header, and the
//! certainty that nodes will accept the whole.
//!
//! You bring the chain ([`TemplateChain`]) and the waiting transactions ([`ChunkSource`]).
//! [`TemplateBuilder::build`] chooses among them, builds the block and checks it as nodes check one
//! they receive; only the proof of work is left to make. [`graph::TransactionGraph`] keeps waiting
//! transactions in the order they should be mined, whoever depends on whom.
//!
//! - [`template_json`] writes the answer to `getblocktemplate` that mining software reads;
//! - [`script_checks::ScriptExecutionCache`] spares the scripts that already passed;
//! - [`versionbits`] signals soft forks (BIP9).
//!
//! A block commits to its witnesses. On a chain of yours where segwit is not active yet, its coinbase
//! has no witness, which the older rules would refuse.
//!
//! No input or output. A block of 500 transactions or more is assembled with the help of two more threads,
//! over before the call returns; [`ScriptsLeft::run`] starts as many as you say. The clock is read to time the
//! steps, never to decide.

#![warn(missing_debug_implementations)]

pub mod chain;
mod chunk_entries;
pub mod coinbase;
pub mod graph;
mod header;
pub mod identifier_tables;
pub mod json;
pub mod mempool;
mod payouts;
pub mod script_checks;
pub mod selection;
pub mod template;
pub mod template_json;
pub mod units;
mod validity;
pub mod versionbits;

use std::fmt;

use bitcoin2050_consensus::UnixTimeSeconds;

/// What [`TemplateChain::unspent_coin`] gives, from `bitcoin2050-utxo-store`.
pub use bitcoin2050_utxo_store::Coin;
/// What [`TemplateChain::tip`] gives, from `bitcoin2050-validation`.
pub use bitcoin2050_validation::chain::ChainTip;
pub use chain::TemplateChain;
pub use chunk_entries::ChunkEntries;
pub use header::minimum_time_after;
pub use mempool::{
    ChunkSource, EntryError, MempoolEntry, MiningChunk, MissingEntry, WEIGHT_UNITS_PER_SIGOP,
};
pub use payouts::{Payout, PayoutError};
pub use template::{
    AssemblerOptions, BlockTemplate, BuiltTemplate, ChosenBlock, TemplateBuilder, TemplateContents,
    TemplateRequest,
};
pub use validity::{EntryField, ScriptRunCounts, ScriptsLeft, TemplateField, ValidityError};

/// Why no template could be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    /// The chain lacks a header: a fault of the chain.
    ChainContext,
    /// The mempool does not hold a transaction it names.
    InconsistentMempool(MissingEntry),
    /// A sum overflowed: a fee or a weight that no transaction can have.
    Overflow,
    /// The clock does not fit in a header: it is not in seconds, or it is past the year 2106.
    ClockOutOfRange {
        /// What [`TemplateRequest::now`] said.
        now: UnixTimeSeconds,
    },
    /// The template is not a valid block: a transaction that should not have been in the mempool, which
    /// [`TemplateBuilder::refused_transaction`] names, or a script to pay that no block has room for.
    Invalid(ValidityError),
}

impl fmt::Display for TemplateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TemplateError::ChainContext => write!(formatter, "the chain lacks a header"),
            TemplateError::InconsistentMempool(missing) => write!(formatter, "{missing}"),
            TemplateError::Overflow => write!(formatter, "a fee or a weight out of range"),
            TemplateError::ClockOutOfRange { now } => write!(
                formatter,
                "the clock says {}, which no header can hold: it is read in seconds since 1970, not in milliseconds",
                now.seconds()
            ),
            TemplateError::Invalid(error) => write!(formatter, "invalid template: {error}"),
        }
    }
}

impl std::error::Error for TemplateError {}

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
