// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Adds and removes transactions as the input says, then checks what every template relies on: each
//! transaction in one chunk, no child before its parent, no chunk before a better one of its cluster.
#![no_main]

use std::collections::{HashMap, HashSet};

use bitcoin2050_block_template::graph::TransactionGraph;
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::{Hash256, Txid};
use libfuzzer_sys::fuzz_target;

/// One step: what it does, two transactions it names, a fee.
const STEP_BYTES: usize = 4;
/// The transactions the steps draw from.
const TRANSACTION_COUNT: u8 = 24;
const WEIGHT_UNITS: i64 = 400;

fuzz_target!(|input: &[u8]| {
    let mut graph = TransactionGraph::new();
    let mut parents_of: HashMap<Txid, Vec<Txid>> = HashMap::new();
    let (steps, _incomplete) = input.as_chunks::<STEP_BYTES>();
    for [action, first, second, fee] in steps.iter().copied() {
        let txid = txid_of(first);
        if action % 4 == 0 {
            assert!(graph.remove_transactions(&[txid]).is_ok());
            forget(&mut parents_of, txid);
        } else {
            add(&mut graph, &mut parents_of, txid, txid_of(second), fee);
        }
        check_order(&graph, &parents_of);
    }
});

fn txid_of(number: u8) -> Txid {
    Txid::from_hash(Hash256::from_bytes([number % TRANSACTION_COUNT; 32]))
}

/// `txid` is mined or gone: those that spend it wait for nobody, even when it comes back.
fn forget(parents_of: &mut HashMap<Txid, Vec<Txid>>, txid: Txid) {
    parents_of.remove(&txid);
    for parents in parents_of.values_mut() {
        parents.retain(|parent| *parent != txid);
    }
}

/// Adds `txid` as a child of `parent` when it can be one: as in a mempool, a transaction never spends
/// one that came after it.
fn add(
    graph: &mut TransactionGraph,
    parents_of: &mut HashMap<Txid, Vec<Txid>>,
    txid: Txid,
    parent: Txid,
    fee: u8,
) {
    let Ok(fee_and_weight) = FeeAndWeight::transaction(i64::from(fee), WEIGHT_UNITS) else {
        return;
    };
    let has_parent = parent != txid && parents_of.contains_key(&parent);
    let parents = if has_parent { vec![parent] } else { Vec::new() };
    if graph
        .add_transaction(txid, fee_and_weight, &parents)
        .is_ok()
    {
        parents_of.insert(txid, parents);
    }
}

fn check_order(graph: &TransactionGraph, parents_of: &HashMap<Txid, Vec<Txid>>) {
    let mut placed: HashSet<Txid> = HashSet::new();
    let mut next_chunk_of = HashMap::new();
    for key in graph.chunks_in_mining_order() {
        let next_chunk = next_chunk_of.entry(key.cluster()).or_insert(0_usize);
        assert_eq!(key.chunk_index(), *next_chunk);
        *next_chunk = next_chunk.saturating_add(1);
        let chunk = graph
            .cluster(key.cluster())
            .and_then(|cluster| cluster.chunks().get(key.chunk_index()));
        for txid in chunk.map_or(&[][..], |chunk| chunk.transactions.as_slice()) {
            for parent in parents_of.get(txid).into_iter().flatten() {
                assert!(placed.contains(parent));
            }
            assert!(placed.insert(*txid));
        }
    }
    assert_eq!(placed.len(), parents_of.len());
    assert_eq!(placed.len(), graph.transaction_count());
}
