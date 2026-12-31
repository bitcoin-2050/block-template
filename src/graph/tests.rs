// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The limits of a cluster, the order of the chunks, and what a removal leaves.

use bitcoin2050_mempool_cluster::{
    FeeAndWeight, FeeRateError, GraphError, MAX_CLUSTER_TRANSACTIONS,
};
use bitcoin2050_primitives::{Hash256, Txid};

use super::{
    ChunkKey, ClusterLimits, GraphTransaction, MAX_CLUSTER_WEIGHT_UNITS, TransactionGraph,
    TransactionGraphError,
};
use crate::identifier_tables::IdentifierSet;

fn txid(byte: u8) -> Txid {
    Txid::from_hash(Hash256::from_bytes([byte; 32]))
}

fn light() -> FeeAndWeight {
    paying(1_000)
}

/// A transaction of 100 vbytes that pays `fee_sats`.
fn paying(fee_sats: i64) -> FeeAndWeight {
    FeeAndWeight::transaction(fee_sats, 400).unwrap()
}

/// The transactions of each chunk, in the order they should be mined.
fn mining_order(graph: &TransactionGraph) -> Vec<Vec<Txid>> {
    let mut order = Vec::new();
    for key in graph.chunks_in_mining_order() {
        let cluster = graph.cluster(key.cluster()).unwrap();
        order.push(cluster.chunks()[key.chunk_index()].transactions.clone());
    }
    order
}

#[test]
fn passing_the_default_limits_are_64_transactions_and_101_kvb() {
    let limits = ClusterLimits::default();

    assert_eq!(limits, ClusterLimits::DEFAULT);
    assert!(!limits.are_exceeded_by(64, 404_000));
}

#[test]
fn breaking_one_transaction_or_one_weight_unit_more_exceeds_them() {
    let limits = ClusterLimits::DEFAULT;

    assert!(limits.are_exceeded_by(65, 404_000));
    assert!(limits.are_exceeded_by(64, 404_001));
}

#[test]
fn neutral_a_graph_with_default_limits_takes_what_new_takes() {
    assert_eq!(TransactionGraph::new().limits(), ClusterLimits::DEFAULT);
    assert_eq!(
        TransactionGraph::with_limits(ClusterLimits::DEFAULT).limits(),
        TransactionGraph::new().limits()
    );
}

/// The configured limit is the graph's: a child that a default graph takes, a graph
/// limited to one transaction per cluster refuses, and leaves unchanged.
#[test]
fn inverse_a_graph_limited_to_one_transaction_refuses_the_child_a_default_graph_takes() {
    let mut limited =
        TransactionGraph::with_limits(ClusterLimits::new(1, MAX_CLUSTER_WEIGHT_UNITS));
    let mut default_graph = TransactionGraph::new();
    limited.add_transaction(txid(1), light(), &[]).unwrap();
    default_graph
        .add_transaction(txid(1), light(), &[])
        .unwrap();

    let refused = limited.add_transaction(txid(2), light(), &[txid(1)]);
    let taken = default_graph.add_transaction(txid(2), light(), &[txid(1)]);

    assert_eq!(
        refused,
        Err(TransactionGraphError::ClusterTooLarge {
            transaction_count: 2,
            weight_units: 800,
            limits: limited.limits(),
        })
    );
    assert_eq!(limited.transaction_count(), 1);
    assert_eq!(
        limited.limits(),
        ClusterLimits::new(1, MAX_CLUSTER_WEIGHT_UNITS)
    );
    assert_eq!(taken, Ok(()));
}

/// A count above what a cluster can ever hold is capped.
#[test]
fn derived_a_count_above_the_structural_maximum_is_capped() {
    let limits = ClusterLimits::new(MAX_CLUSTER_TRANSACTIONS + 10, MAX_CLUSTER_WEIGHT_UNITS);

    assert_eq!(limits, ClusterLimits::DEFAULT);
}

#[test]
fn passing_a_child_joins_the_cluster_of_its_parent() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();
    graph.add_transaction(txid(2), light(), &[txid(1)]).unwrap();

    assert_eq!(graph.cluster_of(&txid(1)), graph.cluster_of(&txid(2)));
    assert_eq!(graph.children_of(&txid(1)), &[txid(2)]);
    assert_eq!(graph.weight_units_of(&txid(2)), 400);
}

#[test]
fn breaking_the_sixty_fifth_transaction_of_a_cluster_is_refused() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();
    for number in 2..=64 {
        graph
            .add_transaction(txid(number), light(), &[txid(number - 1)])
            .unwrap();
    }
    let order_before = mining_order(&graph);

    let refusal = graph.add_transaction(txid(65), light(), &[txid(64)]);

    assert_eq!(
        refusal,
        Err(TransactionGraphError::ClusterTooLarge {
            transaction_count: 65,
            weight_units: 65 * 400,
            limits: ClusterLimits::DEFAULT,
        })
    );
    assert_eq!(mining_order(&graph), order_before);
    assert_eq!(graph.children_of(&txid(64)), &[]);
}

#[test]
fn breaking_an_unknown_parent_or_a_second_time_is_refused() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();

    let twice = graph.add_transaction(txid(1), light(), &[]);
    let orphan = graph.add_transaction(txid(2), light(), &[txid(9)]);

    let already_present = TransactionGraphError::AlreadyPresent { txid: txid(1) };
    let unknown_parent = TransactionGraphError::UnknownParent { txid: txid(9) };
    assert_eq!(twice, Err(already_present));
    assert_eq!(orphan, Err(unknown_parent));
    assert_eq!(graph.transaction_count(), 1);
}

#[test]
fn neutral_unrelated_transactions_keep_their_own_clusters() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();
    let cluster_before = graph.cluster_of(&txid(1));

    graph.add_transaction(txid(2), light(), &[]).unwrap();

    assert_eq!(graph.cluster_of(&txid(1)), cluster_before);
    assert_ne!(graph.cluster_of(&txid(2)), cluster_before);
}

#[test]
fn neutral_removing_an_unknown_transaction_changes_nothing() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();
    let order_before = mining_order(&graph);

    graph.remove_transactions(&[txid(9)]).unwrap();

    assert_eq!(mining_order(&graph), order_before);
}

/// The parent of two children leaves: they no longer have anything in common.
#[test]
fn inverse_removing_a_parent_leaves_its_children_apart() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();
    graph
        .add_transaction(txid(2), paying(2_000), &[txid(1)])
        .unwrap();
    graph
        .add_transaction(txid(3), paying(3_000), &[txid(1)])
        .unwrap();

    graph.remove_transactions(&[txid(1)]).unwrap();

    assert_ne!(graph.cluster_of(&txid(2)), graph.cluster_of(&txid(3)));
    assert_eq!(mining_order(&graph), vec![vec![txid(3)], vec![txid(2)]]);
}

#[test]
fn inverse_removing_everything_leaves_an_empty_graph() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();
    graph.add_transaction(txid(2), light(), &[txid(1)]).unwrap();

    graph.remove_transactions(&[txid(1), txid(2)]).unwrap();

    assert_eq!(graph.transaction_count(), 0);
    assert_eq!(graph.chunks_in_mining_order().count(), 0);
}

/// A parent mined, then back when its block is disconnected: its child, held all along, is no longer
/// linked to it, and follows it again once added again.
#[test]
fn derived_a_parent_that_comes_back_needs_its_child_added_again() {
    let mut graph = TransactionGraph::new();
    let (parent, child) = (txid(1), txid(2));
    graph.add_transaction(parent, paying(100), &[]).unwrap();
    graph
        .add_transaction(child, paying(20_000), &[parent])
        .unwrap();
    graph.remove_transactions(&[parent]).unwrap();
    graph.add_transaction(parent, paying(100), &[]).unwrap();
    assert_eq!(mining_order(&graph), vec![vec![child], vec![parent]]);

    graph.remove_transactions(&[child]).unwrap();
    graph
        .add_transaction(child, paying(20_000), &[parent])
        .unwrap();

    assert_eq!(mining_order(&graph), vec![vec![parent, child]]);
}

/// A child that pays for its parent: one chunk at the rate of both, ahead of a transaction that pays
/// more than the parent but less than the pair.
#[test]
fn derived_a_child_that_pays_for_its_parent_is_mined_with_it() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), paying(100), &[]).unwrap();
    graph.add_transaction(txid(3), paying(5_000), &[]).unwrap();
    graph
        .add_transaction(txid(2), paying(20_000), &[txid(1)])
        .unwrap();

    let order = mining_order(&graph);

    assert_eq!(order, vec![vec![txid(1), txid(2)], vec![txid(3)]]);
}

/// A parent that pays more than its child goes without it: two chunks of one cluster, each with its
/// place, its fee and its weight.
#[test]
fn derived_a_child_that_pays_less_is_a_chunk_of_its_own() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), paying(3_000), &[]).unwrap();
    graph
        .add_transaction(txid(2), paying(1_000), &[txid(1)])
        .unwrap();

    let keys: Vec<ChunkKey> = graph.chunks_in_mining_order().copied().collect();

    assert_eq!(mining_order(&graph), vec![vec![txid(1)], vec![txid(2)]]);
    let places: Vec<usize> = keys.iter().map(ChunkKey::chunk_index).collect();
    let totals: Vec<FeeAndWeight> = keys.iter().map(ChunkKey::fee_and_weight).collect();
    assert_eq!(places, [0, 1]);
    assert_eq!(totals, [paying(3_000), paying(1_000)]);
    assert!(keys[0] < keys[1]);
}

/// The child keeps the parent that stays: it is still mined with it, and never before it.
#[test]
fn neutral_removing_one_of_two_parents_leaves_the_child_with_the_other() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), paying(100), &[]).unwrap();
    graph.add_transaction(txid(2), paying(100), &[]).unwrap();
    graph
        .add_transaction(txid(3), paying(20_000), &[txid(1), txid(2)])
        .unwrap();

    graph.remove_transactions(&[txid(1)]).unwrap();

    assert_eq!(mining_order(&graph), vec![vec![txid(2), txid(3)]]);
    assert_eq!(graph.cluster_of(&txid(2)), graph.cluster_of(&txid(3)));
}

/// The parent keeps the child that stays: neither can be mined as if the other were not there.
#[test]
fn neutral_removing_one_of_two_children_leaves_the_other_with_its_parent() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), paying(100), &[]).unwrap();
    for child in [2, 3] {
        graph
            .add_transaction(txid(child), paying(20_000), &[txid(1)])
            .unwrap();
    }

    graph.remove_transactions(&[txid(2)]).unwrap();

    assert_eq!(graph.children_of(&txid(1)), &[txid(3)]);
    assert_eq!(graph.cluster_of(&txid(1)), graph.cluster_of(&txid(3)));
    assert_eq!(mining_order(&graph), vec![vec![txid(1), txid(3)]]);
}

#[test]
fn derived_a_transaction_refused_says_why() {
    let name = "07".repeat(32);
    let cases = [
        (
            TransactionGraphError::ClusterTooLarge {
                transaction_count: 65,
                weight_units: 26_000,
                limits: ClusterLimits::DEFAULT,
            },
            "65 transactions that depend on each other, 26000 weight units in all: the limits are 64 transactions and 404000 weight units".to_owned(),
        ),
        (
            TransactionGraphError::ClusterTooLarge {
                transaction_count: 1,
                weight_units: 860_217,
                limits: ClusterLimits::new(1, 5_000),
            },
            "a transaction of 860217 weight units, alone: the limit is 5000".to_owned(),
        ),
        (
            TransactionGraphError::AlreadyPresent { txid: txid(7) },
            format!("{name} is already in the graph"),
        ),
        (
            TransactionGraphError::UnknownParent { txid: txid(7) },
            format!("parent {name} is not in the graph"),
        ),
        (
            TransactionGraphError::FeeRate(FeeRateError::WeightOutOfRange { weight_units: 0 }),
            FeeRateError::WeightOutOfRange { weight_units: 0 }.to_string(),
        ),
        (
            TransactionGraphError::Graph(GraphError::PositionOutOfRange { index: 64 }),
            GraphError::PositionOutOfRange { index: 64 }.to_string(),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
    }
}

/// The same fee and the same weight: the smaller txid first, whatever order they came in.
#[test]
fn derived_equal_chunks_are_mined_in_the_order_of_their_txids() {
    let mut graph = TransactionGraph::new();
    for number in [3, 1, 2] {
        graph.add_transaction(txid(number), light(), &[]).unwrap();
    }

    let order = mining_order(&graph);

    assert_eq!(order, vec![vec![txid(1)], vec![txid(2)], vec![txid(3)]]);
}

/// `count` transactions, each spending the one before it, the fees going up and down.
fn chain_of(count: usize) -> Vec<GraphTransaction> {
    let mut chain: Vec<GraphTransaction> = Vec::new();
    for number in 0..count {
        let place = i64::try_from(number).unwrap();
        chain.push(GraphTransaction {
            txid: txid(u8::try_from(200 - number).unwrap()),
            fee_and_weight: paying(1_000 + (place * 7_919) % 5_000),
            parents: chain.last().map(|parent| parent.txid).into_iter().collect(),
        });
    }
    chain
}

/// A peer pays nothing for a change that is refused: the work it asks for must not grow with the
/// square of its cluster.
#[test]
fn breaking_a_cluster_made_at_once_is_put_in_order_once() {
    let chain = chain_of(MAX_CLUSTER_TRANSACTIONS);

    let graph = TransactionGraph::of_transactions(ClusterLimits::DEFAULT, chain).unwrap();

    assert_eq!(graph.linearization_count, 1);
}

#[test]
fn breaking_a_cluster_too_large_is_refused_before_any_is_put_in_order() {
    let mut transactions = chain_of(MAX_CLUSTER_TRANSACTIONS + 1);
    transactions.push(GraphTransaction {
        txid: txid(255),
        fee_and_weight: light(),
        parents: Vec::new(),
    });

    let refused = TransactionGraph::of_transactions(ClusterLimits::DEFAULT, transactions);

    assert_eq!(
        refused.err(),
        Some(TransactionGraphError::ClusterTooLarge {
            transaction_count: 65,
            weight_units: 65 * 400,
            limits: ClusterLimits::DEFAULT,
        })
    );
}

#[test]
fn breaking_a_transaction_given_before_its_parent_is_refused() {
    let mut transactions = chain_of(2);
    transactions.reverse();

    let refused = TransactionGraph::of_transactions(ClusterLimits::DEFAULT, transactions);

    let parent = txid(200);
    assert_eq!(
        refused.err(),
        Some(TransactionGraphError::UnknownParent { txid: parent })
    );
}

#[test]
fn breaking_a_transaction_given_twice_is_refused() {
    let mut transactions = chain_of(1);
    transactions.extend(chain_of(1));
    let twice = transactions[0].txid;

    let refused = TransactionGraph::of_transactions(ClusterLimits::DEFAULT, transactions);

    assert_eq!(
        refused.err(),
        Some(TransactionGraphError::AlreadyPresent { txid: twice })
    );
}

#[test]
fn neutral_a_graph_made_at_once_is_the_one_made_one_by_one() {
    let mut transactions = chain_of(20);
    // Another cluster, and a transaction that spends two of the first.
    transactions.push(GraphTransaction {
        txid: txid(3),
        fee_and_weight: paying(9_000),
        parents: vec![txid(200), txid(190)],
    });
    transactions.push(GraphTransaction {
        txid: txid(4),
        fee_and_weight: light(),
        parents: Vec::new(),
    });
    let mut one_by_one = TransactionGraph::new();
    for added in &transactions {
        one_by_one
            .add_transaction(added.txid, added.fee_and_weight, &added.parents)
            .unwrap();
    }

    let at_once = TransactionGraph::of_transactions(ClusterLimits::DEFAULT, transactions).unwrap();

    assert_eq!(mining_order(&at_once), mining_order(&one_by_one));
}

/// A block takes one transaction out of each of a hundred clusters: what stays is in the order that
/// a graph made without them has.
#[test]
fn derived_a_block_leaves_the_order_of_what_stays() {
    let mut graph = TransactionGraph::new();
    let mut without = TransactionGraph::new();
    let mut mined = Vec::new();
    for number in 0..100 {
        let (parent, child) = (txid(number), txid(number + 100));
        let child_fee = 1_000 + i64::from(number) * 37;
        graph.add_transaction(parent, light(), &[]).unwrap();
        graph
            .add_transaction(child, paying(child_fee), &[parent])
            .unwrap();
        without
            .add_transaction(child, paying(child_fee), &[])
            .unwrap();
        mined.push(parent);
    }

    graph.remove_transactions(&mined).unwrap();

    assert_eq!(mining_order(&graph), mining_order(&without));
}

/// The chunks as a template reads them: their transactions, their fee and weight, whether they end their cluster.
fn placed<'graph>(
    chunks: impl Iterator<Item = super::PlacedChunk<'graph>>,
) -> Vec<(Vec<Txid>, FeeAndWeight, bool)> {
    let as_read = |chunk: super::PlacedChunk<'_>| {
        let transactions = chunk.transactions.to_vec();
        (
            transactions,
            chunk.key.fee_and_weight(),
            chunk.is_last_of_its_cluster,
        )
    };
    chunks.map(as_read).collect()
}

/// A number after another, the same on every run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, bound: u64) -> u64 {
        // The steps of a 64-bit xorshift.
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// `count` transactions, each spending up to two of those before it, and those of them a block takes, with every
/// transaction they spend.
fn random_graph(numbers: &mut Numbers, count: u8) -> (TransactionGraph, IdentifierSet<Txid>) {
    let mut graph = TransactionGraph::new();
    let mut leaving = IdentifierSet::default();
    for number in 1..=count {
        let mut parents = Vec::new();
        for _ in 0..numbers.below(3) {
            let parent = u8::try_from(numbers.below(u64::from(number))).unwrap();
            if parent > 0 && !parents.contains(&txid(parent)) {
                parents.push(txid(parent));
            }
        }
        let fee_sats = i64::try_from(100 * (1 + numbers.below(20))).unwrap();
        let added = graph.add_transaction(txid(number), paying(fee_sats), &parents);
        let is_mined = numbers.below(2) == 0;
        if added.is_ok() && is_mined && parents.iter().all(|parent| leaving.contains(parent)) {
            leaving.insert(txid(number));
        }
    }
    (graph, leaving)
}

/// What a graph says it would be without some transactions is what it is once they are removed.
#[test]
fn derived_the_graph_without_a_block_is_the_graph_that_the_block_leaves() {
    let mut numbers = Numbers(0x2050);
    for _ in 0..1_000 {
        let (mut graph, leaving) = random_graph(&mut numbers, 60);
        let removed: Vec<Txid> = leaving.iter().copied().collect();
        let foretold = placed(graph.without(&leaving).unwrap().placed_chunks());

        graph.remove_transactions(&removed).unwrap();

        assert_eq!(foretold, placed(graph.placed_chunks()));
    }
}

/// Two graphs with one history name their clusters alike, and tell of them in one order, though the tables of each have
/// secrets of their own: here ten clusters of different sizes lose the parent that held their children together.
#[test]
fn derived_a_removal_is_told_the_same_on_every_run() {
    let children_of_family = |family: u8| (1..=family).map(move |child| 16 * family + child);
    let after_a_removal = || {
        let mut graph = TransactionGraph::new();
        let mut parents = Vec::new();
        for family in 2..=11 {
            let parent = txid(16 * family);
            graph.add_transaction(parent, light(), &[]).unwrap();
            for child in children_of_family(family) {
                let added = graph.add_transaction(txid(child), light(), &[parent]);
                added.unwrap();
            }
            parents.push(parent);
        }
        let changes = graph.remove_transactions(&parents).unwrap();
        let children = (2..=11).flat_map(children_of_family);
        let names: Vec<_> = children
            .map(|child| graph.cluster_of(&txid(child)).unwrap())
            .collect();
        (changes, names)
    };
    let (changes, names) = after_a_removal();

    assert_eq!(changes.gone.len(), 10);
    assert_eq!(changes.made.len(), names.len());
    assert_eq!(after_a_removal(), (changes, names));
}

/// Asked what it would be, a graph does not change.
#[test]
fn neutral_a_graph_asked_what_a_block_would_leave_stays_as_it_is() {
    let (graph, leaving) = random_graph(&mut Numbers(7), 60);
    let before = placed(graph.placed_chunks());

    let without = graph.without(&leaving).unwrap();

    assert_ne!(placed(without.placed_chunks()), before);
    assert_eq!(placed(graph.placed_chunks()), before);
}

/// The clusters made apart never share a name with those that stay: a template that leaves a chunk out would
/// otherwise leave out those of a stranger.
#[test]
fn breaking_no_two_clusters_of_the_graph_without_a_block_share_a_name() {
    let mut numbers = Numbers(11);
    for _ in 0..200 {
        let (graph, leaving) = random_graph(&mut numbers, 60);
        let without = graph.without(&leaving).unwrap();
        let mut ended = Vec::new();
        for chunk in without
            .placed_chunks()
            .filter(|chunk| chunk.is_last_of_its_cluster)
        {
            assert!(!ended.contains(&chunk.key.cluster()), "{:?}", chunk.key);
            ended.push(chunk.key.cluster());
        }
    }
}

/// The clusters a removal takes and makes, as whoever counts their memory hears of them.
#[test]
fn passing_a_removal_tells_the_clusters_it_took_and_made() {
    let mut graph = TransactionGraph::new();
    graph.add_transaction(txid(1), light(), &[]).unwrap();
    graph.add_transaction(txid(2), light(), &[txid(1)]).unwrap();
    graph.add_transaction(txid(3), light(), &[txid(1)]).unwrap();
    graph.add_transaction(txid(4), light(), &[]).unwrap();

    let changes = graph.remove_transactions(&[txid(1), txid(4)]).unwrap();

    let counts = |shapes: &[super::ClusterShape]| -> Vec<usize> {
        shapes.iter().map(|shape| shape.transaction_count).collect()
    };
    assert_eq!(counts(&changes.gone), [3, 1]);
    assert_eq!(counts(&changes.made), [1, 1]);
}

/// Both ways to make a graph count a parent once, named for each of its outputs spent.
#[test]
fn inverse_a_graph_made_at_once_counts_a_parent_named_twice_once() {
    let family = |parents: &[Txid]| {
        vec![
            GraphTransaction {
                txid: txid(1),
                fee_and_weight: light(),
                parents: Vec::new(),
            },
            GraphTransaction {
                txid: txid(2),
                fee_and_weight: light(),
                parents: parents.to_vec(),
            },
        ]
    };

    let mut at_once =
        TransactionGraph::of_transactions(ClusterLimits::DEFAULT, family(&[txid(1), txid(1)]))
            .unwrap();

    assert_eq!(at_once.children_of(&txid(1)), [txid(2)]);
    at_once.remove_transactions(&[txid(2)]).unwrap();
    assert_eq!(at_once.children_of(&txid(1)), []);
}

/// Nodes compare the largest txid of two equal chunks (`m_main_max_chunk_fallback`), not the smallest.
#[test]
fn derived_equal_chunks_are_ranked_by_their_largest_txid() {
    let mut graph = TransactionGraph::new();
    for (parent, child) in [(1, 9), (3, 5)] {
        graph.add_transaction(txid(parent), paying(0), &[]).unwrap();
        graph
            .add_transaction(txid(child), paying(2_000), &[txid(parent)])
            .unwrap();
    }

    assert_eq!(
        mining_order(&graph),
        [vec![txid(3), txid(5)], vec![txid(1), txid(9)]]
    );
}

/// The weight that ranks equal chunks starts again at each new rate (`m_main_equal_feerate_chunk_prefix_size`).
#[test]
fn derived_a_dearer_chunk_before_does_not_count_in_the_rank_of_equals() {
    let mut graph = TransactionGraph::new();
    let one_sat_per_unit = |units| FeeAndWeight::transaction(units, units).unwrap();
    graph.add_transaction(txid(1), paying(4_000), &[]).unwrap();
    graph
        .add_transaction(txid(2), one_sat_per_unit(400), &[txid(1)])
        .unwrap();
    graph
        .add_transaction(txid(3), one_sat_per_unit(600), &[])
        .unwrap();

    assert_eq!(mining_order(&graph), [[txid(1)], [txid(2)], [txid(3)]]);
}

/// The refusal names the limit that is broken.
#[test]
fn derived_a_graph_that_takes_no_transaction_says_so() {
    let mut graph = TransactionGraph::with_limits(ClusterLimits::new(0, i64::MAX));

    let refusal = graph.add_transaction(txid(1), light(), &[]).unwrap_err();

    assert_eq!(
        refusal.to_string(),
        "a transaction, alone: the limits of this graph let in none"
    );
}

/// The total of a cluster has the type of a transaction, up to sixty-four times its bounds: neither way to make a
/// graph takes it for one, and the graph stays as it was.
#[test]
fn breaking_the_total_of_a_cluster_is_no_transaction() {
    let heaviest_transaction = 4_194_303;
    let total = FeeAndWeight::set_total(1, heaviest_transaction + 1).unwrap();
    let refusal = TransactionGraphError::FeeRate(FeeRateError::WeightOutOfRange {
        weight_units: heaviest_transaction + 1,
    });
    let without_limit = ClusterLimits::new(MAX_CLUSTER_TRANSACTIONS, i64::MAX);
    let mut graph = TransactionGraph::with_limits(without_limit);
    graph.add_transaction(txid(1), light(), &[]).unwrap();

    let added = graph.add_transaction(txid(2), total, &[txid(1)]);
    let alone = GraphTransaction {
        txid: txid(2),
        fee_and_weight: total,
        parents: Vec::new(),
    };
    let at_once = TransactionGraph::of_transactions(without_limit, vec![alone]);

    assert_eq!(added, Err(refusal.clone()));
    assert_eq!(at_once.unwrap_err(), refusal);
    assert_eq!(mining_order(&graph), [[txid(1)]]);
    assert_eq!(graph.children_of(&txid(1)), []);
}
