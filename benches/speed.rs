// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The time a miner waits, on one thread but for the full block, which two more help: `cargo bench --bench speed`, under a minute.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a benchmark whose template is refused must stop, not measure nothing"
)]

#[path = "support/full_mempool.rs"]
mod full_mempool;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "support/timed.rs"]
mod timed;

use std::time::Duration;

use bitcoin2050_block_template::graph::TransactionGraph;
use bitcoin2050_block_template::json::JsonWriter;
use bitcoin2050_block_template::template_json::{
    ChainTemplateFields, ResponseContext, write_template_result,
};
use bitcoin2050_block_template::units::WeightUnits;
use bitcoin2050_block_template::versionbits::gbt_status;
use bitcoin2050_block_template::{AssemblerOptions, BlockTemplate, TemplateContents};
use bitcoin2050_consensus::BlockHeight;
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::{Transaction, TransactionEncoding, Txid, weight_units_from_sizes};
use full_mempool::{TransactionMaker, node_with_mempool};
use support::{TestNode, template_txids};
use timed::{print_line, time_of};

const MEMPOOL_TRANSACTION_COUNT: usize = 100_000;
const ARRIVING_TRANSACTION_COUNT: usize = 10;
/// What a block must weigh to be called full here.
const FULL_BLOCK_WEIGHT: WeightUnits = WeightUnits::new(3_990_000);
/// Room for the answer about a full block.
const JSON_CAPACITY_BYTES: usize = 8 << 20;
const COINBASE_ONLY: AssemblerOptions = AssemblerOptions {
    contents: TemplateContents::CoinbaseOnly,
    ..AssemblerOptions::DEFAULT
};

/// A transaction as the graph takes it.
struct ArrivingTransaction {
    txid: Txid,
    fee_and_weight: FeeAndWeight,
    parents: Vec<Txid>,
}

fn main() {
    let (mut node, mut maker) = node_with_mempool(MEMPOOL_TRANSACTION_COUNT);
    let arriving = arriving_transactions(&node, &mut maker);
    let full_block = node.build();
    assert!(full_block.selection_weight >= FULL_BLOCK_WEIGHT);
    println!(
        "| {} transactions in the full block | Time |",
        template_txids(&full_block).len()
    );
    println!("| --- | ---: |");
    print_line(
        &format!("A full block from a mempool of {MEMPOOL_TRANSACTION_COUNT} transactions"),
        vec![Some(&mut || {
            building_time(&node, AssemblerOptions::DEFAULT)
        })],
    );
    print_line(
        "A block with its coinbase alone, to send at once",
        vec![Some(&mut || building_time(&node, COINBASE_ONLY))],
    );
    print_line(
        "Write the answer to `getblocktemplate`",
        vec![Some(&mut || answering_time(&node, &full_block))],
    );
    let graph = &mut node.mempool.graph;
    print_line(
        "Put ten more transactions in order",
        vec![Some(&mut || adding_time(graph, &arriving))],
    );
}

/// The next transactions, one after the other: some spend one that waits.
fn arriving_transactions(
    node: &TestNode,
    maker: &mut TransactionMaker,
) -> Vec<ArrivingTransaction> {
    let mut arriving: Vec<ArrivingTransaction> = Vec::new();
    while arriving.len() < ARRIVING_TRANSACTION_COUNT {
        let transaction = maker.next_transaction();
        let spends_another_new_one = transaction.inputs.iter().any(|input| {
            let spent_txid = input.previous_output.txid;
            arriving.iter().any(|earlier| earlier.txid == spent_txid)
        });
        if !spends_another_new_one {
            arriving.push(as_the_graph_takes_it(node, &transaction));
        }
    }
    assert!(arriving.iter().any(|new| !new.parents.is_empty()));
    arriving
}

fn as_the_graph_takes_it(node: &TestNode, transaction: &Transaction) -> ArrivingTransaction {
    let mut parents: Vec<Txid> = Vec::new();
    for input in &transaction.inputs {
        let parent = input.previous_output.txid;
        if node.mempool.entries.contains_key(&parent) && !parents.contains(&parent) {
            parents.push(parent);
        }
    }
    let spent_outputs = node.spent_outputs(transaction);
    let spent_sats: u64 = spent_outputs.iter().map(|output| output.amount_sats).sum();
    let paid_sats: i64 = transaction
        .outputs
        .iter()
        .map(|output| output.value.0)
        .sum();
    let fee_sats = i64::try_from(spent_sats).unwrap() - paid_sats;
    let base_size = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    let total_size = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
    let weight_units = i64::try_from(weight_units_from_sizes(base_size, total_size)).unwrap();
    ArrivingTransaction {
        txid: transaction.txid(),
        fee_and_weight: FeeAndWeight::transaction(fee_sats, weight_units).unwrap(),
        parents,
    }
}

/// Choosing the transactions, building the block and checking it; the scripts passed before.
fn building_time(node: &TestNode, options: AssemblerOptions) -> Duration {
    let (elapsed, built) = time_of(|| node.try_build(options));
    let built = built.unwrap();
    assert_eq!(built.scripts.run, 0);
    assert_eq!(built.scripts.from_cache, built.template.transactions.len());
    elapsed
}

fn answering_time(node: &TestNode, template: &BlockTemplate) -> Duration {
    let (elapsed, json) = time_of(|| {
        let context = ResponseContext {
            gbt_status: &gbt_status(&node.chain, BlockHeight::new(node.chain.tip_height()))
                .unwrap(),
            client_rules: &["segwit"],
            transactions_updated: 0,
            current_time: node.chain.now().seconds(),
        };
        let mut json = JsonWriter::with_capacity(JSON_CAPACITY_BYTES);
        write_template_result(
            &mut json,
            template,
            &context,
            ChainTemplateFields::default(),
        );
        json.into_bytes()
    });
    assert_eq!(json.last(), Some(&b'}'));
    elapsed
}

/// Adding `arriving` to the graph, which stays in its best order; they are removed afterwards.
fn adding_time(graph: &mut TransactionGraph, arriving: &[ArrivingTransaction]) -> Duration {
    let (elapsed, ()) = time_of(|| {
        for new in arriving {
            graph
                .add_transaction(new.txid, new.fee_and_weight, &new.parents)
                .unwrap();
        }
    });
    let txids: Vec<Txid> = arriving.iter().map(|new| new.txid).collect();
    graph.remove_transactions(&txids).unwrap();
    assert_eq!(graph.transaction_count(), MEMPOOL_TRANSACTION_COUNT);
    elapsed
}
