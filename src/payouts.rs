// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A reward shared between several scripts: the room its coinbase needs, then the coinbase itself.
//!
//! A full block has room for a coinbase of a few outputs and no more. A pool that pays a hundred addresses says so
//! before the transactions are chosen ([`AssemblerOptions::with_room_for`]), and then shares the reward
//! ([`BlockTemplate::pay`]), which refuses a coinbase that would make the block invalid.

use std::fmt;

use bitcoin2050_primitives::constants::{MAX_BLOCK_WEIGHT_UNITS, WITNESS_SCALE_FACTOR};
use bitcoin2050_primitives::{
    SerializedAmount, Transaction, TransactionEncoding, TransactionOutput, weight_units_from_sizes,
};
use bitcoin2050_script::sigops::{MAX_BLOCK_SIGOPS_COST, legacy_sigop_count};
use bitcoin2050_validation::check::TransactionFault;

use crate::template::{AssemblerOptions, BlockTemplate};
use crate::units::{Sats, SigopCost, WeightUnits};
use crate::validity::{check_coinbase_alone, header_and_count_bytes, starts_with_its_height};

/// One share of a reward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payout {
    /// The script of the address paid.
    pub script: Vec<u8>,
    /// What it receives.
    pub amount: Sats,
}

/// Why a reward cannot be shared so. The template is left as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutError {
    /// The shares do not add up to the reward: above it the block is invalid, and below it the rest is lost for ever.
    NotTheReward {
        /// What the shares add up to.
        shared: Sats,
        /// The reward, [`BlockTemplate::coinbase_value`].
        reward: Sats,
    },
    /// No block can hold this coinbase: you made its script longer than 100 bytes, for instance.
    Coinbase {
        /// The rule it breaks.
        fault: TransactionFault,
    },
    /// The script of the coinbase does not start with the height of the block any more.
    CoinbaseHeight,
    /// The block would weigh too much: ask for more room before the transactions are chosen.
    TooHeavy {
        /// What it would weigh.
        weight: WeightUnits,
    },
    /// The block would hold too many signature operations: ask for more room before the transactions are chosen.
    TooManySigops {
        /// Their cost.
        cost: SigopCost,
    },
}

impl fmt::Display for PayoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        const ADVICE: &str = "build it with `AssemblerOptions::with_room_for` these scripts";
        match self {
            PayoutError::NotTheReward { shared, reward } => write!(
                formatter,
                "the shares add up to {shared}, and the reward is {reward}"
            ),
            PayoutError::Coinbase { fault } => write!(
                formatter,
                "no block can hold this coinbase: {fault} ({})",
                fault.reject_reason()
            ),
            PayoutError::CoinbaseHeight => write!(
                formatter,
                "the script of the coinbase does not start with the height of the block: add your bytes after it"
            ),
            PayoutError::TooHeavy { weight } => write!(
                formatter,
                "the block would weigh {} units, and {MAX_BLOCK_WEIGHT_UNITS} are allowed: {ADVICE}",
                weight.value()
            ),
            PayoutError::TooManySigops { cost } => write!(
                formatter,
                "the signature operations of the block would cost {}, and {MAX_BLOCK_SIGOPS_COST} are allowed: {ADVICE}",
                cost.value()
            ),
        }
    }
}

impl std::error::Error for PayoutError {}

impl AssemblerOptions {
    /// These options, with the room that a coinbase needs to pay each of `scripts` besides what they keep already.
    #[must_use]
    pub fn with_room_for<Script: AsRef<[u8]>>(
        self,
        scripts: impl IntoIterator<Item = Script>,
    ) -> AssemblerOptions {
        let outputs = scripts.into_iter().map(|script| TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: script.as_ref().into(),
        });
        let paying = Transaction {
            version: 0,
            inputs: Vec::new(),
            outputs: outputs.collect(),
            lock_time: 0,
        };
        let weight = weight_without_witness(&paying);
        let sigop_cost = sigop_cost_of(&paying);
        AssemblerOptions {
            reserved_weight: WeightUnits::new(self.reserved_weight.value().saturating_add(weight)),
            coinbase_sigops_reserved: SigopCost::new(
                self.coinbase_sigops_reserved
                    .value()
                    .saturating_add(sigop_cost),
            ),
            ..self
        }
    }
}

impl BlockTemplate {
    /// Shares the reward between `payouts`, in their order, in place of what the coinbase pays now. The output that
    /// commits to the witnesses stays, after them, and so does the script of the coinbase: write in it first, if you
    /// sign your blocks, since its size and what it weighs are judged here.
    ///
    /// # Errors
    ///
    /// [`PayoutError`]: the block would be refused, or a part of the reward lost. Nothing is changed.
    pub fn pay(&mut self, payouts: &[Payout]) -> Result<(), PayoutError> {
        let shared = sum_of(payouts);
        if shared != self.coinbase_value {
            return Err(PayoutError::NotTheReward {
                shared,
                reward: self.coinbase_value,
            });
        }
        let mut coinbase = self.coinbase.clone();
        coinbase.outputs = payouts.iter().map(output_of).collect();
        coinbase.outputs.push(TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: self.witness_commitment_script.as_slice().into(),
        });

        check_coinbase_alone(&coinbase, self.height)
            .map_err(|fault| PayoutError::Coinbase { fault })?;
        if !starts_with_its_height(&coinbase, self.height) {
            return Err(PayoutError::CoinbaseHeight);
        }
        let weight = self.weight_with(&coinbase);
        if weight.value() > MAX_BLOCK_WEIGHT_UNITS {
            return Err(PayoutError::TooHeavy { weight });
        }
        let cost = self.sigop_cost_with(&coinbase);
        if cost.value() > MAX_BLOCK_SIGOPS_COST {
            return Err(PayoutError::TooManySigops { cost });
        }
        self.coinbase = coinbase;
        Ok(())
    }

    /// The weight of the block with `coinbase`.
    fn weight_with(&self, coinbase: &Transaction) -> WeightUnits {
        let framing_bytes = header_and_count_bytes(self.transactions.len());
        let mut weight = weight_units_from_sizes(framing_bytes, framing_bytes);
        weight = weight.saturating_add(coinbase.weight_units());
        for entry in &self.transactions {
            weight = weight.saturating_add(entry.weight.value());
        }
        WeightUnits::new(weight)
    }

    /// The cost of the signature operations of the block with `coinbase`.
    fn sigop_cost_with(&self, coinbase: &Transaction) -> SigopCost {
        let mut cost = sigop_cost_of(coinbase);
        for entry in &self.transactions {
            cost = cost.saturating_add(entry.sigop_cost.value());
        }
        SigopCost::new(cost)
    }
}

fn sum_of(payouts: &[Payout]) -> Sats {
    let mut sum: u64 = 0;
    for payout in payouts {
        sum = sum.saturating_add(payout.amount.value());
    }
    Sats::new(sum)
}

/// The output that pays `payout`. No share is above the reward, which fits.
fn output_of(payout: &Payout) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(i64::try_from(payout.amount.value()).unwrap_or(i64::MAX)),
        script_pubkey: payout.script.as_slice().into(),
    }
}

fn weight_without_witness(transaction: &Transaction) -> u64 {
    let size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    let size_bytes = u64::try_from(size_bytes).unwrap_or(u64::MAX);
    size_bytes.saturating_mul(WITNESS_SCALE_FACTOR)
}

/// What the signature operations of a coinbase cost: it spends no script.
pub(crate) fn sigop_cost_of(transaction: &Transaction) -> u64 {
    u64::from(legacy_sigop_count(transaction)).saturating_mul(WITNESS_SCALE_FACTOR)
}
