// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! When a transaction is taken, and when the search for one that fits ends: each limit, met exactly
//! then passed by one.

mod support;

use std::cell::Cell;
use std::sync::Arc;

use bitcoin2050_block_template::graph::ClusterId;
use bitcoin2050_block_template::selection::{Selection, select_transactions};
use bitcoin2050_block_template::template::next_block_slot;
use bitcoin2050_block_template::units::{SigopCost, WeightUnits};
use bitcoin2050_block_template::{
    AssemblerOptions, ChunkSource, MempoolEntry, MiningChunk, MissingEntry,
};
use bitcoin2050_primitives::Transaction;
use support::{COINBASE_VALUE_SATS, TestNode, replace_transaction, spend};

/// The weight and the signature operations kept for the header and the coinbase.
const RESERVED: AssemblerOptions = AssemblerOptions::DEFAULT;
/// The cost of signature operations that a block may not pass.
const MAX_SIGOP_COST: u64 = 80_000;
/// Chunks refused in a row after which a block nearly full is full.
const FAILURES_ALLOWED: usize = 1_000;
/// Below the final sequence: the lock time counts.
const LOCK_TIME_SEQUENCE: u32 = 0xffff_fffe;
/// A block with less room than this is nearly full.
const NEARLY_FULL_WEIGHT_UNITS: u64 = 4_000;

/// Chunks of one transaction each, written by hand, and how many of them were asked for.
struct HandMadeChunks {
    chunks: Vec<MiningChunk>,
    asked: Cell<usize>,
}

impl HandMadeChunks {
    fn new(chunks: Vec<MiningChunk>) -> HandMadeChunks {
        HandMadeChunks {
            chunks,
            asked: Cell::new(0),
        }
    }
}

impl ChunkSource for HandMadeChunks {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        self.chunks.iter().map(|chunk| {
            self.asked.set(self.asked.get() + 1);
            Ok(chunk.clone())
        })
    }
}

/// A node with one transaction in its mempool, and the chunk of that transaction.
fn node_and_chunk() -> (TestNode, MiningChunk) {
    let mut node = TestNode::with_spendable_coinbases(1);
    node.offer_independent(1);
    let mut chunks = node.mempool.chunks_in_mining_order();
    let chunk = chunks.next().unwrap().unwrap();
    drop(chunks);
    (node, chunk)
}

/// `chunk`, its transaction changed by `change`.
fn changed(chunk: &MiningChunk, change: impl FnOnce(&mut MempoolEntry)) -> MiningChunk {
    let mut entry = chunk.entries[0].as_ref().clone();
    change(&mut entry);
    MiningChunk {
        entries: Arc::new(entry).into(),
        ..chunk.clone()
    }
}

fn selected(node: &TestNode, source: &impl ChunkSource, options: &AssemblerOptions) -> Selection {
    let slot = next_block_slot(&node.chain).unwrap();
    select_transactions(source, options, slot).unwrap()
}

/// 96 vbytes that pay 960 satoshis: 10,000 for 1,000 vbytes.
#[test]
fn passing_a_chunk_at_the_lowest_fee_rate_is_taken() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let transaction = spend(&[node.chain.coinbases[0]], &[COINBASE_VALUE_SATS - 960]);
    node.offer(&transaction).unwrap();
    let taken_from = |min_fee_rate_sats_per_kilo_vbyte| {
        let options = AssemblerOptions {
            min_fee_rate_sats_per_kilo_vbyte,
            ..AssemblerOptions::DEFAULT
        };
        selected(&node, &node.mempool, &options).entries.len()
    };

    assert_eq!(taken_from(10_000), 1);
    assert_eq!(taken_from(10_001), 0);
}

/// The block stays strictly below the limit of its signature operations too.
#[test]
fn breaking_a_transaction_that_reaches_the_sigop_limit_exactly_waits() {
    let (node, chunk) = node_and_chunk();
    let room = MAX_SIGOP_COST - RESERVED.coinbase_sigops_reserved.value();
    let taken_with = |sigop_cost| {
        let costly = changed(&chunk, |entry| {
            entry.sigop_cost = SigopCost::new(sigop_cost);
        });
        let source = HandMadeChunks::new(vec![costly]);
        selected(&node, &source, &RESERVED).entries.len()
    };

    assert_eq!(taken_with(room), 0);
    assert_eq!(taken_with(room - 1), 1);
}

/// How many transactions are taken, and how many chunks are looked at, when `refused_count` chunks too
/// heavy come before one that fits, in a block that may weigh `room` more than what is reserved.
fn search_past(refused_count: usize, room: u64) -> (usize, usize) {
    let (node, light) = node_and_chunk();
    let heavy = changed(&light, |entry| entry.weight = WeightUnits::new(room));
    let mut chunks = vec![heavy; refused_count];
    chunks.push(light);
    let source = HandMadeChunks::new(chunks);
    let options = AssemblerOptions {
        max_weight: WeightUnits::new(RESERVED.reserved_weight.value() + room),
        ..RESERVED
    };
    let taken = selected(&node, &source, &options).entries.len();
    (taken, source.asked.get())
}

/// After a thousand refusals in a row, the next one ends the search in a block nearly full: what is
/// left to win is not worth going through a whole mempool.
#[test]
fn breaking_a_block_nearly_full_gives_up_after_a_thousand_refusals() {
    let nearly_full = NEARLY_FULL_WEIGHT_UNITS - 1;

    let refused = search_past(FAILURES_ALLOWED + 5, nearly_full);

    assert_eq!(refused, (0, FAILURES_ALLOWED + 1));
}

#[test]
fn passing_a_thousand_refusals_do_not_end_the_search() {
    let nearly_full = NEARLY_FULL_WEIGHT_UNITS - 1;

    let found = search_past(FAILURES_ALLOWED, nearly_full);

    assert_eq!(found, (1, FAILURES_ALLOWED + 1));
}

/// With room for more, the search goes on to the last chunk.
#[test]
fn neutral_a_block_with_room_never_gives_up() {
    let found = search_past(3 * FAILURES_ALLOWED, NEARLY_FULL_WEIGHT_UNITS);

    assert_eq!(found, (1, 3 * FAILURES_ALLOWED + 1));
}

/// A mempool that may be there or not gives what it holds when it is.
#[test]
fn inverse_a_mempool_that_is_there_gives_its_transactions() {
    let (node, _chunk) = node_and_chunk();

    let through_an_option = selected(&node, &Some(&node.mempool), &RESERVED);

    assert_eq!(through_an_option.entries.len(), 1);
    assert_eq!(through_an_option, selected(&node, &node.mempool, &RESERVED));
}

/// With what is kept for the header and the coinbase.
#[test]
fn derived_the_sums_are_those_of_the_transactions_taken() {
    let (node, chunk) = node_and_chunk();
    let entry = Arc::clone(&chunk.entries[0]);

    let selection = selected(&node, &node.mempool, &RESERVED);

    let weight = RESERVED.reserved_weight.value() + entry.weight.value();
    let sigop_cost = RESERVED.coinbase_sigops_reserved.value() + entry.sigop_cost.value();
    assert_eq!(selection.weight.value(), weight);
    assert_eq!(selection.sigop_cost.value(), sigop_cost);
    assert_eq!(selection.fees, entry.fee);
}

/// A chunk goes in whole: one transaction that has to wait holds back the one beside it.
#[test]
fn breaking_one_locked_transaction_holds_its_whole_chunk_back() {
    let (node, mut chunk) = node_and_chunk();
    let slot = next_block_slot(&node.chain).unwrap();
    let locked = changed(&chunk, |entry| {
        let mut transaction = Transaction::clone(&entry.transaction);
        transaction.inputs[0].sequence = LOCK_TIME_SEQUENCE;
        transaction.lock_time = slot.height.value();
        replace_transaction(entry, transaction);
    });
    let both = chunk.entries.into_iter().chain(locked.entries);
    chunk.entries = both.collect();
    let of_two = HandMadeChunks::new(vec![chunk]);

    let taken = select_transactions(&of_two, &RESERVED, slot).unwrap();

    assert_eq!(taken.entries, []);
}

/// No block weighs more than 4,000,000: a higher limit chooses what that one does.
#[test]
fn neutral_a_limit_above_that_of_the_network_chooses_the_same() {
    /// Four of them, and what is kept, stay below 4,000,000: five do not.
    const FOUR_FIT: u64 = 900_000;
    let (node, chunk) = node_and_chunk();
    let slot = next_block_slot(&node.chain).unwrap();
    let mut chunks = Vec::new();
    for number in 0..10 {
        let mut heavy = changed(&chunk, |entry| entry.weight = WeightUnits::new(FOUR_FIT));
        heavy.cluster = ClusterId::new(number);
        chunks.push(heavy);
    }
    let many = HandMadeChunks::new(chunks);
    let limited_to = |max_weight_units| AssemblerOptions {
        max_weight: WeightUnits::new(max_weight_units),
        ..RESERVED
    };

    let of_the_network = select_transactions(&many, &limited_to(4_000_000), slot).unwrap();

    assert_eq!(of_the_network.entries.len(), 4);
    for above in [4_000_001, 5_000_000, u64::MAX] {
        let chosen = select_transactions(&many, &limited_to(above), slot).unwrap();
        assert_eq!(chosen, of_the_network);
    }
}
