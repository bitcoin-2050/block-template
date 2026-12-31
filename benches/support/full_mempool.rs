// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A mempool of any size, always the same: transactions of one or two inputs and two outputs, at
//! fee rates drawn between the lowest and a hundred times more, one input in three from another
//! transaction that waits. Their scripts passed when they arrived, as in a node.

use std::collections::VecDeque;

use bitcoin2050_primitives::{OutPoint, Transaction};

use crate::support::{COINBASE_VALUE_SATS, TestNode, output_of, spend};

/// Outputs of each transaction that makes the coins of the chain.
const COINS_PER_COINBASE: usize = 100;
const COIN_SATS: i64 = COINBASE_VALUE_SATS / 100;
/// An output worth less is not spent before it is mined: a fee takes up to 14,000 satoshis.
const SMALLEST_SPENT_SATS: i64 = 100_000;
/// One transaction in this many has two inputs.
const TWO_INPUTS_ODDS: u64 = 4;
/// One input in this many spends a transaction that waits.
const WAITING_PARENT_ODDS: u64 = 3;
/// The outputs that may be spent before they are mined: those of the last transactions.
const RECENT_OUTPUT_COUNT: usize = 1_000;
const HIGHEST_FEE_RATE_SATS_PER_VBYTE: u64 = 100;
/// The size of an input and of two outputs, near enough to set a fee.
const USUAL_SIZE_VBYTES: u64 = 140;

/// `SplitMix64` (Steele, Lea and Flood, 2014): the same draws on every machine.
struct SeededRandom(u64);

impl SeededRandom {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % bound
    }
}

/// An output nobody spends yet.
#[derive(Clone, Copy)]
struct UnspentOutput {
    outpoint: OutPoint,
    value_sats: i64,
}

/// Makes the transactions, one after the other.
pub(crate) struct TransactionMaker {
    random: SeededRandom,
    /// The coins of the chain, in the order they are spent.
    coins: Vec<UnspentOutput>,
    /// The outputs of the last transactions, the oldest first.
    recent_outputs: VecDeque<UnspentOutput>,
}

/// A node whose mempool holds `transaction_count` transactions, and what makes the next ones.
pub(crate) fn node_with_mempool(transaction_count: usize) -> (TestNode, TransactionMaker) {
    // Two inputs at most each: twice as many coins are always enough.
    let coinbase_count = (transaction_count * 2).div_ceil(COINS_PER_COINBASE);
    let mut node = TestNode::with_spendable_coinbases(coinbase_count);
    let mut splits = Vec::with_capacity(coinbase_count);
    let mut coins = Vec::with_capacity(coinbase_count * COINS_PER_COINBASE);
    for coinbase in &node.chain.coinbases[..coinbase_count] {
        let split = spend(&[*coinbase], &[COIN_SATS; COINS_PER_COINBASE]);
        coins.extend(outputs_of(&split));
        splits.push(split);
    }
    node.chain.mine(&splits);
    let mut maker = TransactionMaker {
        random: SeededRandom(0x2050),
        coins,
        recent_outputs: VecDeque::new(),
    };
    for _ in 0..transaction_count {
        node.offer(&maker.next_transaction()).unwrap();
    }
    (node, maker)
}

impl TransactionMaker {
    /// The next transaction, valid once those before it wait in the mempool.
    pub(crate) fn next_transaction(&mut self) -> Transaction {
        let has_two_inputs = self.random.below(TWO_INPUTS_ODDS) == 0;
        let input_count = if has_two_inputs { 2 } else { 1 };
        let spent: Vec<UnspentOutput> = (0..input_count).map(|_| self.next_input()).collect();
        let spent_sats: i64 = spent.iter().map(|output| output.value_sats).sum();
        let fee_rate = 1 + self.random.below(HIGHEST_FEE_RATE_SATS_PER_VBYTE);
        let fee_sats = i64::try_from(fee_rate * USUAL_SIZE_VBYTES).unwrap();
        let outpoints: Vec<OutPoint> = spent.iter().map(|output| output.outpoint).collect();
        let transaction = spend(&outpoints, &[(spent_sats - fee_sats) / 2; 2]);
        let mut outputs = outputs_of(&transaction);
        outputs.retain(|output| output.value_sats >= SMALLEST_SPENT_SATS);
        self.recent_outputs.extend(outputs);
        let surplus = self
            .recent_outputs
            .len()
            .saturating_sub(RECENT_OUTPUT_COUNT);
        self.recent_outputs.drain(..surplus);
        transaction
    }

    fn next_input(&mut self) -> UnspentOutput {
        let recent_count = u64::try_from(self.recent_outputs.len()).unwrap();
        if recent_count > 0 && self.random.below(WAITING_PARENT_ODDS) == 0 {
            let position = usize::try_from(self.random.below(recent_count)).unwrap();
            return self.recent_outputs.remove(position).unwrap();
        }
        self.coins.pop().unwrap()
    }
}

fn outputs_of(transaction: &Transaction) -> Vec<UnspentOutput> {
    let mut outputs = Vec::with_capacity(transaction.outputs.len());
    for (output_index, output) in (0..).zip(&transaction.outputs) {
        outputs.push(UnspentOutput {
            outpoint: output_of(transaction, output_index),
            value_sats: output.value.0,
        });
    }
    outputs
}
