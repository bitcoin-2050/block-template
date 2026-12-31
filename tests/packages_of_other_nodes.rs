// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The mempools that nodes check their own templates with: which transactions are taken, and in what order, when a child pays for its
//! parent and when the operator changes what a transaction counts for. Where they come from is in the `NOTICE` file at the root.

mod support;

use bitcoin2050_block_template::AssemblerOptions;
use bitcoin2050_block_template::graph::TransactionGraph;
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::{Hash256, OutPoint, Transaction, Txid};
use support::{COINBASE_VALUE_SATS, TestNode, output_of, spend, template_txids};

const COIN_SATS: i64 = 100_000_000;
const LOW_FEE_SATS: i64 = 1_000;
const MEDIUM_FEE_SATS: i64 = 10_000;
const HIGH_FEE_SATS: i64 = 50_000;
/// Outputs enough for a transaction of about four thousand bytes: a fee of one satoshi for a thousand is then more than its rounding.
const OUTPUTS_OF_A_BULKY_TRANSACTION: usize = 90;

/// The transactions that wait, and what each one counts for beside its fee.
struct Mempool {
    node: TestNode,
    given: Vec<(Transaction, i64)>,
}

impl Mempool {
    fn new() -> Mempool {
        Mempool {
            node: TestNode::with_spendable_coinbases(4),
            given: Vec::new(),
        }
    }

    fn coinbase(&self, place: usize) -> OutPoint {
        self.node.chain.coinbases[place]
    }

    /// A transaction that spends `spent`, of `worth_sats`, to one output and pays `fee_sats`; it counts for `raised_sats` more.
    fn offer(
        &mut self,
        spent: OutPoint,
        worth_sats: i64,
        fee_sats: i64,
        raised_sats: i64,
    ) -> Transaction {
        let transaction = spend(&[spent], &[worth_sats - fee_sats]);
        self.offer_whole(&transaction, raised_sats);
        transaction
    }

    fn offer_whole(&mut self, transaction: &Transaction, raised_sats: i64) {
        self.node.offer(transaction).unwrap();
        self.given.push((transaction.clone(), raised_sats));
        let mut graph = TransactionGraph::new();
        for (given, raised) in &self.given {
            let entry = &self.node.mempool.entries[&given.txid()];
            let fee_sats = i64::try_from(entry.fee.value()).unwrap() + raised;
            let weight_units = i64::try_from(entry.weight.value()).unwrap();
            let counted = FeeAndWeight::transaction(fee_sats, weight_units).unwrap();
            let parents: Vec<Txid> = given
                .inputs
                .iter()
                .map(|input| input.previous_output.txid)
                .filter(|parent| self.node.mempool.entries.contains_key(parent))
                .collect();
            graph
                .add_transaction(given.txid(), counted, &parents)
                .unwrap();
        }
        self.node.mempool.graph = graph;
    }

    fn template(&self) -> Vec<Txid> {
        template_txids(&self.node.build())
    }
}

/// A child of a high fee takes its parent of a low one before a medium one; what pays less than a satoshi for a thousand virtual bytes with
/// its child waits, and is taken as soon as they pay it.
#[test]
fn passing_a_package_goes_by_what_it_pays_together() {
    let mut mempool = Mempool::new();
    let parent = mempool.offer(mempool.coinbase(0), COINBASE_VALUE_SATS, LOW_FEE_SATS, 0);
    let medium = mempool.offer(mempool.coinbase(1), COINBASE_VALUE_SATS, MEDIUM_FEE_SATS, 0);
    let left_sats = COINBASE_VALUE_SATS - LOW_FEE_SATS;
    let high = mempool.offer(output_of(&parent, 0), left_sats, HIGH_FEE_SATS, 0);
    let first_three = [&parent, &high, &medium].map(Transaction::txid);
    assert_eq!(mempool.template(), first_three);

    let built = mempool.node.try_build(AssemblerOptions::DEFAULT).unwrap();
    let fees: Vec<i64> = built
        .chunk_fee_rates
        .iter()
        .map(|chunk| chunk.fee_sats)
        .collect();
    assert_eq!(fees, [LOW_FEE_SATS + HIGH_FEE_SATS, MEDIUM_FEE_SATS]);

    let free = mempool.offer(output_of(&high, 0), left_sats - HIGH_FEE_SATS, 0, 0);
    assert_eq!(mempool.template(), first_three);
    let too_low = mempool.offer(output_of(&free, 0), left_sats - HIGH_FEE_SATS, 0, 0);
    assert_eq!(mempool.template(), first_three);

    // The same child, for two satoshis more.
    mempool.given.pop();
    mempool.node.mempool.entries.remove(&too_low.txid());
    let mut without_it = Mempool::new();
    for (given, raised_sats) in &mempool.given {
        without_it.offer_whole(given, *raised_sats);
    }
    let enough = without_it.offer(output_of(&free, 0), left_sats - HIGH_FEE_SATS, 2, 0);
    let mut every_one = first_three.to_vec();
    every_one.extend([free.txid(), enough.txid()]);
    assert_eq!(without_it.template(), every_one);
}

/// A bulky parent that pays nothing holds back its child, until another child pays for it.
#[test]
fn inverse_a_second_child_that_pays_for_the_parent_brings_the_first_one_too() {
    let mut mempool = Mempool::new();
    let filler_sats = 1_000;
    let filler_count = i64::try_from(OUTPUTS_OF_A_BULKY_TRANSACTION).unwrap();
    let first_sats = COINBASE_VALUE_SATS - COIN_SATS - filler_count * filler_sats;
    let mut values = vec![first_sats, COIN_SATS];
    values.extend(vec![filler_sats; OUTPUTS_OF_A_BULKY_TRANSACTION]);
    let free = spend(&[mempool.coinbase(2)], &values);
    mempool.offer_whole(&free, 0);
    // One satoshi: what a transaction of this size alone has to pay.
    let low = mempool.offer(output_of(&free, 0), first_sats, 1, 0);
    assert_eq!(mempool.template(), []);

    let paying = mempool.offer(output_of(&free, 1), COIN_SATS, MEDIUM_FEE_SATS, 0);

    assert_eq!(
        mempool.template(),
        [&free, &paying, &low].map(Transaction::txid)
    );
}

/// What the operator adds to a transaction or takes from it moves it alone: a free grandchild of two raised ones still waits.
#[test]
fn derived_what_the_operator_adds_to_a_transaction_does_not_count_for_its_children() {
    let mut mempool = Mempool::new();
    let raised = mempool.offer(mempool.coinbase(0), COINBASE_VALUE_SATS, 0, 5 * COIN_SATS);
    let parent = mempool.offer(mempool.coinbase(1), COINBASE_VALUE_SATS, LOW_FEE_SATS, 0);
    let lowered_sats = -5 * COIN_SATS;
    mempool.offer(
        mempool.coinbase(2),
        COINBASE_VALUE_SATS,
        MEDIUM_FEE_SATS,
        lowered_sats,
    );
    let left_sats = COINBASE_VALUE_SATS - LOW_FEE_SATS;
    let raised_child = mempool.offer(
        output_of(&parent, 0),
        left_sats,
        LOW_FEE_SATS,
        2 * COIN_SATS,
    );
    let free_parent = mempool.offer(mempool.coinbase(3), COINBASE_VALUE_SATS, 0, 10 * COIN_SATS);
    let free_child = mempool.offer(
        output_of(&free_parent, 0),
        COINBASE_VALUE_SATS,
        0,
        COIN_SATS,
    );
    mempool.offer(output_of(&free_child, 0), COINBASE_VALUE_SATS, 0, 0);

    let expected = [&free_parent, &raised, &parent, &raised_child, &free_child];
    assert_eq!(mempool.template(), expected.map(Transaction::txid));
}

/// Four transactions in a chain, added one by one: a child that pays more than those before it is mined with them. Once the children have left,
/// the first one is alone again.
#[test]
fn neutral_a_chain_is_cut_where_its_children_pay_less() {
    const WEIGHT_UNITS: i64 = 10;
    let chain = [1, 2, 3, 4].map(|number| Txid::from_hash(Hash256::from_bytes([number; 32])));
    let [first, second, third, fourth] = chain;
    let known: [(i64, Vec<Vec<Txid>>); 4] = [
        (2, vec![vec![first]]),
        (1, vec![vec![first], vec![second]]),
        (2, vec![vec![first], vec![second, third]]),
        (4, vec![vec![first, second, third, fourth]]),
    ];
    let mut graph = TransactionGraph::new();
    let chunks_of = |known_graph: &TransactionGraph| -> Vec<Vec<Txid>> {
        let cluster = known_graph.cluster_of(&first).unwrap();
        let chunks = known_graph.cluster(cluster).unwrap().chunks();
        chunks
            .iter()
            .map(|chunk| chunk.transactions.clone())
            .collect()
    };
    for (place, (fee_sats, chunks)) in known.into_iter().enumerate() {
        let counted = FeeAndWeight::transaction(fee_sats, WEIGHT_UNITS).unwrap();
        let parents = &chain[place.saturating_sub(1)..place];
        graph
            .add_transaction(chain[place], counted, parents)
            .unwrap();
        assert_eq!(chunks_of(&graph), chunks, "{place}");
    }
    graph.remove_transactions(&chain[1..]).unwrap();
    assert_eq!(chunks_of(&graph), [[first]]);
}
