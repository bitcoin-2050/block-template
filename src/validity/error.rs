// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a block, or a template of it, is refused.

use std::fmt;

use bitcoin2050_consensus::{BlockHeight, HeaderCheckError};
use bitcoin2050_primitives::OutPoint;
use bitcoin2050_validation::check::TransactionFault;
use bitcoin2050_validation::verify::{InputRejection, TransactionVerifyFault};

use crate::units::Sats;

/// Why a block is not valid, or what a template says wrongly of itself. Each rule names the reason
/// nodes give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidityError {
    /// It does not build on the tip (`inconclusive-not-best-prevblk`).
    NotOnTip,
    /// The template is not for the height after the tip. Every rule reads that height, so none is
    /// checked under another.
    Height {
        /// What the template says.
        stated: BlockHeight,
        /// The height after the tip.
        expected: BlockHeight,
    },
    /// Its header has another Merkle root than its transactions (`bad-txnmrklroot`).
    MerkleRoot,
    /// Transactions repeated so that the Merkle root is the same (`bad-txns-duplicate`,
    /// CVE-2012-2459).
    RepeatedTransactions,
    /// It holds nothing, or is too large without its witnesses (`bad-blk-length`).
    BlockLength,
    /// Its first transaction is not a coinbase (`bad-cb-missing`).
    MissingCoinbase,
    /// A coinbase after the first position (`bad-cb-multiple`).
    SecondCoinbase {
        /// Its position.
        position: usize,
    },
    /// A transaction is invalid by itself (`bad-txns-…`).
    Transaction {
        /// Its position in the block.
        position: usize,
        /// The rule it breaks.
        fault: TransactionFault,
    },
    /// Too many signature operations in its scripts (`bad-blk-sigops`).
    LegacySigopCount,
    /// Too many signature operations, with those of the scripts it spends (`bad-blk-sigops`).
    SigopCost,
    /// Its header breaks a rule of its place in the chain (`bad-diffbits`, `time-too-old`…).
    Header(HeaderCheckError),
    /// The lock time of a transaction has not passed (`bad-txns-nonfinal`).
    NonFinal {
        /// Its position in the block.
        position: usize,
    },
    /// The coinbase does not start with the height (`bad-cb-height`).
    CoinbaseHeight,
    /// The witness of the coinbase is not one item of 32 bytes (`bad-witness-nonce-size`).
    WitnessNonceSize,
    /// The commitment is not that of the witnesses (`bad-witness-merkle-match`).
    WitnessCommitment,
    /// A witness in a block that commits to none (`unexpected-witness`).
    UnexpectedWitness,
    /// It weighs too much (`bad-blk-weight`).
    Weight,
    /// An output it creates is already unspent in the chain (`bad-txns-BIP30`).
    Bip30 {
        /// The position of the transaction in the block.
        position: usize,
    },
    /// An input spends no unspent coin (`bad-txns-inputs-missingorspent`).
    MissingInput {
        /// The position of the transaction in the block.
        position: usize,
        /// The output it names.
        outpoint: OutPoint,
    },
    /// The maturity, the amounts or the relative locks of a transaction are wrong (`bad-txns-…`).
    Inputs {
        /// Its position in the block.
        position: usize,
        /// The rule it breaks.
        fault: TransactionVerifyFault,
    },
    /// A script fails (`block-script-verify-flag-failed`).
    Scripts {
        /// The position of the transaction in the block.
        position: usize,
        /// The input, and the rule its scripts break.
        rejection: InputRejection,
    },
    /// The coinbase claims more than the subsidy and the fees (`bad-cb-amount`).
    CoinbaseAmount {
        /// What it claims.
        claimed: Sats,
        /// What it may.
        allowed: Sats,
    },
    /// The template says something false of one of its transactions. Its block is valid, unless it is a fee that
    /// the coinbase claims and the transaction does not pay.
    WrongEntry {
        /// The position of the transaction in the block.
        position: usize,
        /// What is false.
        field: EntryField,
    },
    /// The block is valid, but the template says something false of it.
    WrongField(TemplateField),
    /// The chain lacks a header or a time: a fault of the chain, not a verdict.
    ChainContext,
}

/// What a template says of each of its transactions
/// ([`MempoolEntry`](crate::mempool::MempoolEntry)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryField {
    /// Its bytes.
    RawBytes,
    /// Its txid and wtxid.
    Identifiers,
    /// Its fee.
    Fee,
    /// Its weight.
    Weight,
    /// The cost of its signature operations.
    SigopCost,
}

/// What a template says of the whole block ([`BlockTemplate`](crate::template::BlockTemplate)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateField {
    /// The earliest time of the header.
    MinimumTime,
    /// The fees.
    Fees,
    /// What the coinbase may claim.
    CoinbaseValue,
    /// The script that commits to the witnesses.
    WitnessCommitmentScript,
    /// The weight, less than that of the transactions.
    SelectionWeight,
    /// The cost of signature operations, less than that of the transactions.
    SelectionSigopCost,
}

impl EntryField {
    const fn name(self) -> &'static str {
        match self {
            EntryField::RawBytes => "bytes",
            EntryField::Identifiers => "txid and wtxid",
            EntryField::Fee => "fee",
            EntryField::Weight => "weight",
            EntryField::SigopCost => "cost of signature operations",
        }
    }
}

impl TemplateField {
    const fn name(self) -> &'static str {
        match self {
            TemplateField::MinimumTime => "earliest time",
            TemplateField::Fees => "fees",
            TemplateField::CoinbaseValue => "coinbase value",
            TemplateField::WitnessCommitmentScript => "witness commitment",
            TemplateField::SelectionWeight => "weight",
            TemplateField::SelectionSigopCost => "cost of signature operations",
        }
    }
}

impl ValidityError {
    /// The transaction at fault, by its position in the block; `None` when the fault is that of the block.
    #[must_use]
    pub const fn position(&self) -> Option<usize> {
        match self {
            ValidityError::SecondCoinbase { position }
            | ValidityError::Transaction { position, .. }
            | ValidityError::NonFinal { position }
            | ValidityError::Bip30 { position }
            | ValidityError::MissingInput { position, .. }
            | ValidityError::Inputs { position, .. }
            | ValidityError::Scripts { position, .. }
            | ValidityError::WrongEntry { position, .. } => Some(*position),
            ValidityError::NotOnTip
            | ValidityError::Height { .. }
            | ValidityError::MerkleRoot
            | ValidityError::RepeatedTransactions
            | ValidityError::BlockLength
            | ValidityError::MissingCoinbase
            | ValidityError::LegacySigopCount
            | ValidityError::SigopCost
            | ValidityError::Header(_)
            | ValidityError::CoinbaseHeight
            | ValidityError::WitnessNonceSize
            | ValidityError::WitnessCommitment
            | ValidityError::UnexpectedWitness
            | ValidityError::Weight
            | ValidityError::CoinbaseAmount { .. }
            | ValidityError::WrongField(_)
            | ValidityError::ChainContext => None,
        }
    }

    /// The reason nodes give when they refuse a block for this rule; `None` when it is no verdict on
    /// the block: what a template says beside it, or a chain that lacks a header.
    #[must_use]
    pub fn reject_reason(&self) -> Option<String> {
        let reason = match self {
            ValidityError::NotOnTip => "inconclusive-not-best-prevblk",
            ValidityError::MerkleRoot => "bad-txnmrklroot",
            ValidityError::RepeatedTransactions => "bad-txns-duplicate",
            ValidityError::BlockLength => "bad-blk-length",
            ValidityError::MissingCoinbase => "bad-cb-missing",
            ValidityError::SecondCoinbase { .. } => "bad-cb-multiple",
            ValidityError::Transaction { fault, .. } => fault.reject_reason(),
            ValidityError::LegacySigopCount | ValidityError::SigopCost => "bad-blk-sigops",
            ValidityError::Header(HeaderCheckError::Invalid(violation)) => {
                return Some(violation.reject_reason());
            }
            ValidityError::NonFinal { .. } => "bad-txns-nonfinal",
            ValidityError::CoinbaseHeight => "bad-cb-height",
            ValidityError::WitnessNonceSize => "bad-witness-nonce-size",
            ValidityError::WitnessCommitment => "bad-witness-merkle-match",
            ValidityError::UnexpectedWitness => "unexpected-witness",
            ValidityError::Weight => "bad-blk-weight",
            ValidityError::Bip30 { .. } => "bad-txns-BIP30",
            ValidityError::MissingInput { .. } => "bad-txns-inputs-missingorspent",
            ValidityError::Inputs { fault, .. } => fault.reject_reason(),
            ValidityError::Scripts { .. } => "block-script-verify-flag-failed",
            ValidityError::CoinbaseAmount { .. } => "bad-cb-amount",
            ValidityError::Header(HeaderCheckError::Context(_))
            | ValidityError::Height { .. }
            | ValidityError::WrongEntry { .. }
            | ValidityError::WrongField(_)
            | ValidityError::ChainContext => return None,
        };
        Some(reason.to_owned())
    }
}

impl fmt::Display for ValidityError {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per variant, each its message: splitting the match would scatter them"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidityError::NotOnTip => write!(formatter, "it does not build on the tip"),
            ValidityError::Height { stated, expected } => write!(
                formatter,
                "the template is for height {stated}, the block after the tip is at {expected}"
            ),
            ValidityError::MerkleRoot => {
                write!(formatter, "the Merkle root is not that of its transactions")
            }
            ValidityError::RepeatedTransactions => {
                write!(
                    formatter,
                    "transactions repeated under the same Merkle root"
                )
            }
            ValidityError::BlockLength => {
                write!(formatter, "empty, or too large without its witnesses")
            }
            ValidityError::MissingCoinbase => {
                write!(formatter, "its first transaction is not a coinbase")
            }
            ValidityError::SecondCoinbase { position } => {
                write!(formatter, "transaction {position} is a second coinbase")
            }
            ValidityError::Transaction { position, fault } => {
                write!(formatter, "transaction {position}: {fault}")
            }
            ValidityError::LegacySigopCount => {
                write!(formatter, "too many signature operations in its scripts")
            }
            ValidityError::SigopCost => write!(formatter, "too many signature operations"),
            ValidityError::Header(HeaderCheckError::Invalid(violation)) => {
                write!(formatter, "its header: {}", violation.explanation())
            }
            ValidityError::Header(HeaderCheckError::Context(missing)) => {
                write!(formatter, "its header, without a verdict: {missing}")
            }
            ValidityError::NonFinal { position } => {
                write!(
                    formatter,
                    "the lock time of transaction {position} has not passed"
                )
            }
            ValidityError::CoinbaseHeight => {
                write!(formatter, "the coinbase does not start with the height")
            }
            ValidityError::WitnessNonceSize => write!(
                formatter,
                "the coinbase witness is not one item of 32 bytes"
            ),
            ValidityError::WitnessCommitment => {
                write!(formatter, "the coinbase commits to other witnesses")
            }
            ValidityError::UnexpectedWitness => {
                write!(formatter, "witnesses in a block that commits to none")
            }
            ValidityError::Weight => write!(formatter, "it weighs too much"),
            ValidityError::Bip30 { position } => write!(
                formatter,
                "transaction {position} creates an unspent output again"
            ),
            ValidityError::MissingInput { position, outpoint } => write!(
                formatter,
                "transaction {position} spends {}:{}, which is not unspent",
                outpoint.txid, outpoint.output_index
            ),
            ValidityError::Inputs { position, fault } => {
                write!(formatter, "transaction {position}: {fault}")
            }
            ValidityError::Scripts {
                position,
                rejection,
            } => write!(formatter, "transaction {position}, {rejection}"),
            ValidityError::CoinbaseAmount { claimed, allowed } => write!(
                formatter,
                "the coinbase claims {claimed}, not {allowed} at most"
            ),
            ValidityError::WrongEntry { position, field } => write!(
                formatter,
                "the template gives transaction {position} a {} that is not its own",
                field.name()
            ),
            ValidityError::WrongField(field) => write!(
                formatter,
                "the {} of the template is not that of its block",
                field.name()
            ),
            ValidityError::ChainContext => {
                write!(formatter, "the chain lacks a header or a time")
            }
        }
    }
}

impl std::error::Error for ValidityError {}
