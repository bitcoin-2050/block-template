// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The transactions of a mempool as a graph: who spends whom, the clusters they form, the best order of
//! each cluster (`bitcoin2050-mempool-cluster`), and every chunk in the order it should be mined.
//!
//! A cluster is put in order as soon as it changes: a template finds everything ready.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use bitcoin2050_mempool_cluster::{
    ClusterTransaction, DependencyGraph, FallbackOrder, FeeAndWeight, FeeRateError, GraphError,
    LinearizeError, Linearizer, MAX_CLUSTER_TRANSACTIONS, TransactionPosition, TransactionSet,
    compare_fee_rates,
};
use bitcoin2050_primitives::Txid;

use crate::chunk_entries::ChunkEntries;
use crate::identifier_tables::{IdentifierMap, IdentifierSet};
use crate::mempool::{MempoolEntry, MiningChunk, MissingEntry};

/// The most a cluster weighs unless told otherwise: 101,000 vbytes.
pub const MAX_CLUSTER_WEIGHT_UNITS: i64 = 101 * 1_000 * 4;

/// The limits of a cluster. The rule is written here only: a mempool asks the same of a
/// transaction before it takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterLimits {
    /// The most transactions a cluster holds, never above [`MAX_CLUSTER_TRANSACTIONS`].
    max_transactions: usize,
    /// The heaviest a cluster is, in sigop-adjusted weight units.
    max_weight_units: i64,
}

impl ClusterLimits {
    /// What nodes allow unless told otherwise: 64 transactions, 101,000 vbytes.
    pub const DEFAULT: ClusterLimits = ClusterLimits {
        max_transactions: MAX_CLUSTER_TRANSACTIONS,
        max_weight_units: MAX_CLUSTER_WEIGHT_UNITS,
    };

    /// Limits of `max_transactions`, at most [`MAX_CLUSTER_TRANSACTIONS`], and `max_weight_units`.
    #[must_use]
    pub fn new(max_transactions: usize, max_weight_units: i64) -> ClusterLimits {
        ClusterLimits {
            max_transactions: max_transactions.min(MAX_CLUSTER_TRANSACTIONS),
            max_weight_units,
        }
    }

    /// Whether a cluster of `transaction_count` transactions weighing `weight_units` breaks
    /// these limits.
    #[must_use]
    pub fn are_exceeded_by(&self, transaction_count: usize, weight_units: i64) -> bool {
        transaction_count > self.max_transactions || weight_units > self.max_weight_units
    }
}

impl Default for ClusterLimits {
    fn default() -> ClusterLimits {
        ClusterLimits::DEFAULT
    }
}

/// A cluster's name, stable while the cluster does not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClusterId(u64);

impl ClusterId {
    /// The cluster numbered `number`, for a mempool that numbers its clusters itself.
    #[must_use]
    pub const fn new(number: u64) -> ClusterId {
        ClusterId(number)
    }
}

/// Where a chunk stands in mining order: the higher fee rate first; at equal fee rate, the smaller
/// sum of the chunks of its cluster at this rate, up to this one; then the one whose largest txid
/// is the smaller, compared byte by byte. Every node with the same transactions has the same
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkKey {
    fee_and_weight: FeeAndWeight,
    equal_fee_rate_prefix_weight_units: i64,
    largest_txid: Txid,
    cluster: ClusterId,
    chunk_index: usize,
}

impl ChunkKey {
    /// The chunk's cluster.
    #[must_use]
    pub fn cluster(&self) -> ClusterId {
        self.cluster
    }

    /// The chunk's place in its cluster's chunks.
    #[must_use]
    pub fn chunk_index(&self) -> usize {
        self.chunk_index
    }

    /// The chunk's total fee and sigop-adjusted weight.
    #[must_use]
    pub fn fee_and_weight(&self) -> FeeAndWeight {
        self.fee_and_weight
    }
}

impl Ord for ChunkKey {
    fn cmp(&self, other: &Self) -> Ordering {
        let higher_rate_first = compare_fee_rates(other.fee_and_weight, self.fee_and_weight);
        higher_rate_first
            .then(
                self.equal_fee_rate_prefix_weight_units
                    .cmp(&other.equal_fee_rate_prefix_weight_units),
            )
            .then(self.largest_txid.cmp(&other.largest_txid))
            .then(self.cluster.cmp(&other.cluster))
            .then(self.chunk_index.cmp(&other.chunk_index))
            .then(
                self.fee_and_weight
                    .fee_sats()
                    .cmp(&other.fee_and_weight.fee_sats()),
            )
            .then(
                self.fee_and_weight
                    .weight_units()
                    .cmp(&other.fee_and_weight.weight_units()),
            )
    }
}

impl PartialOrd for ChunkKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// One chunk of a cluster: a run of its linearization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterChunk {
    /// Its transactions, in linearization order.
    pub transactions: Vec<Txid>,
    /// Where it stands in mining order.
    pub key: ChunkKey,
}

/// A cluster: its linearization, cut into chunks of decreasing fee rate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    chunks: Vec<ClusterChunk>,
}

impl Cluster {
    /// The chunks, from the first mined.
    #[must_use]
    pub fn chunks(&self) -> &[ClusterChunk] {
        &self.chunks
    }

    /// Its transactions, in linearization order.
    pub fn linearization(&self) -> impl Iterator<Item = Txid> + '_ {
        self.chunks
            .iter()
            .flat_map(|chunk| chunk.transactions.iter().copied())
    }
}

impl Cluster {
    /// How many transactions it has.
    #[must_use]
    pub fn transaction_count(&self) -> usize {
        self.chunks
            .iter()
            .map(|chunk| chunk.transactions.len())
            .sum()
    }

    fn shape(&self) -> ClusterShape {
        ClusterShape {
            transaction_count: self.transaction_count(),
            chunk_count: self.chunks.len(),
        }
    }
}

/// The size of a cluster, for whoever counts the memory of its mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterShape {
    /// Its transactions.
    pub transaction_count: usize,
    /// Its chunks.
    pub chunk_count: usize,
}

/// What a change did to the clusters of a graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterChanges {
    /// Those that are no more.
    pub gone: Vec<ClusterShape>,
    /// Those made of what stays of them.
    pub made: Vec<ClusterShape>,
}

/// Why the graph refuses a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionGraphError {
    /// The cluster would exceed the limits.
    ClusterTooLarge {
        /// Transactions it would hold.
        transaction_count: usize,
        /// Its sigop-adjusted weight.
        weight_units: i64,
        /// The limits of the graph.
        limits: ClusterLimits,
    },
    /// The transaction is already in the graph.
    AlreadyPresent {
        /// The transaction.
        txid: Txid,
    },
    /// A parent named is not in the graph.
    UnknownParent {
        /// The parent.
        txid: Txid,
    },
    /// The fee or the weight is not that of a transaction: a weight of zero has no fee rate, and the order
    /// would be lost.
    FeeRate(FeeRateError),
    /// The graph of a cluster was refused: a fault of this module.
    Graph(GraphError),
    /// A cluster could not be put in order.
    Linearize(LinearizeError),
}

impl fmt::Display for TransactionGraphError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransactionGraphError::ClusterTooLarge {
                transaction_count: 1,
                weight_units,
                limits,
            } if limits.max_transactions > 0 => write!(
                formatter,
                "a transaction of {weight_units} weight units, alone: the limit is {}",
                limits.max_weight_units
            ),
            TransactionGraphError::ClusterTooLarge {
                transaction_count: 1,
                ..
            } => write!(
                formatter,
                "a transaction, alone: the limits of this graph let in none"
            ),
            TransactionGraphError::ClusterTooLarge {
                transaction_count,
                weight_units,
                limits,
            } => write!(
                formatter,
                "{transaction_count} transactions that depend on each other, {weight_units} weight units in all: \
                 the limits are {} transactions and {} weight units",
                limits.max_transactions, limits.max_weight_units
            ),
            TransactionGraphError::AlreadyPresent { txid } => {
                write!(formatter, "{txid} is already in the graph")
            }
            TransactionGraphError::UnknownParent { txid } => {
                write!(formatter, "parent {txid} is not in the graph")
            }
            TransactionGraphError::FeeRate(error) => write!(formatter, "{error}"),
            TransactionGraphError::Graph(error) => write!(formatter, "{error}"),
            TransactionGraphError::Linearize(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for TransactionGraphError {}

/// One transaction's place in the graph.
#[derive(Debug, Clone)]
struct GraphNode {
    fee_and_weight: FeeAndWeight,
    parents: Vec<Txid>,
    children: Vec<Txid>,
    cluster: ClusterId,
}

/// A transaction to put in a graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphTransaction {
    /// Its identifier, by which the others name it.
    pub txid: Txid,
    /// Its fee and sigop-adjusted weight.
    pub fee_and_weight: FeeAndWeight,
    /// The transactions of the graph whose outputs it spends. One named for each output spent counts once.
    pub parents: Vec<Txid>,
}

/// The mempool's transactions as a graph of clusters.
#[derive(Debug, Default)]
pub struct TransactionGraph {
    nodes: IdentifierMap<Txid, GraphNode>,
    clusters: IdentifierMap<ClusterId, Cluster>,
    mining_order: BTreeSet<ChunkKey>,
    next_cluster_number: u64,
    linearizer: Linearizer,
    limits: ClusterLimits,
    /// How many times a cluster was put in order.
    #[cfg(test)]
    linearization_count: usize,
}

/// A chunk where it stands in the mining order.
#[derive(Debug, Clone, Copy)]
pub struct PlacedChunk<'graph> {
    /// Where it stands.
    pub key: &'graph ChunkKey,
    /// Its transactions, parents first.
    pub transactions: &'graph [Txid],
    /// Whether no other chunk of its cluster comes after it.
    pub is_last_of_its_cluster: bool,
}

/// A graph without some of its transactions, which has not changed ([`TransactionGraph::without`]).
#[derive(Debug)]
pub struct GraphWithout<'graph> {
    whole: &'graph TransactionGraph,
    /// The clusters the leaving belong to, none of whose chunks stands as it did.
    touched: IdentifierMap<ClusterId, usize>,
    /// What stays of them, in clusters of its own.
    regrouped: TransactionGraph,
}

impl GraphWithout<'_> {
    /// Every chunk, in mining order: those the whole graph will have once the leaving are removed.
    pub fn placed_chunks(&self) -> impl Iterator<Item = PlacedChunk<'_>> {
        let untouched = |chunk: &PlacedChunk<'_>| !self.touched.contains_key(&chunk.key.cluster);
        let mut as_before = self.whole.placed_chunks().filter(untouched).peekable();
        let mut regrouped = self.regrouped.placed_chunks().peekable();
        std::iter::from_fn(move || {
            let is_regrouped_next = match (as_before.peek(), regrouped.peek()) {
                (Some(first), Some(second)) => second.key < first.key,
                (None, _) => true,
                (_, None) => false,
            };
            if is_regrouped_next {
                regrouped.next()
            } else {
                as_before.next()
            }
        })
    }
}

impl TransactionGraph {
    /// An empty graph, with the default limits.
    #[must_use]
    pub fn new() -> TransactionGraph {
        TransactionGraph::default()
    }

    /// An empty graph whose clusters keep within `limits`.
    #[must_use]
    pub fn with_limits(limits: ClusterLimits) -> TransactionGraph {
        TransactionGraph {
            limits,
            ..TransactionGraph::default()
        }
    }

    /// The graph of `transactions`, each given after its parents, its clusters within `limits` and
    /// each put in order once. Added one by one, a cluster would be put in order at each: a mempool
    /// that tries a change apart before it takes it makes its trial graph here.
    ///
    /// # Errors
    ///
    /// [`TransactionGraphError`]; the limits are checked before any cluster is put in order.
    pub fn of_transactions(
        limits: ClusterLimits,
        transactions: Vec<GraphTransaction>,
    ) -> Result<TransactionGraph, TransactionGraphError> {
        let mut graph = TransactionGraph::with_limits(limits);
        graph.insert_all(transactions)?;
        Ok(graph)
    }

    /// Puts `transaction` in the graph beside its parents, in no cluster yet.
    fn insert_node(&mut self, transaction: GraphTransaction) -> Result<(), TransactionGraphError> {
        let GraphTransaction {
            txid,
            fee_and_weight,
            parents: named_parents,
        } = transaction;
        if self.nodes.contains_key(&txid) {
            return Err(TransactionGraphError::AlreadyPresent { txid });
        }
        check_one_transaction(fee_and_weight)?;
        let parents = each_once(&named_parents);
        for parent in &parents {
            let parent_node = self
                .nodes
                .get_mut(parent)
                .ok_or(TransactionGraphError::UnknownParent { txid: *parent })?;
            parent_node.children.push(txid);
        }
        let node = GraphNode {
            fee_and_weight,
            parents,
            children: Vec::new(),
            cluster: ClusterId(0),
        };
        self.nodes.insert(txid, node);
        Ok(())
    }

    /// The limits every cluster keeps within.
    #[must_use]
    pub fn limits(&self) -> ClusterLimits {
        self.limits
    }

    /// How many transactions the graph holds.
    #[must_use]
    pub fn transaction_count(&self) -> usize {
        self.nodes.len()
    }

    /// Every chunk, in mining order.
    pub fn chunks_in_mining_order(&self) -> impl Iterator<Item = &ChunkKey> {
        self.mining_order.iter()
    }

    /// Every chunk, in mining order, with its transactions: what a mempool gives a template
    /// ([`ChunkSource`](crate::mempool::ChunkSource)). `entry_of` finds a transaction of the mempool.
    pub fn mining_chunks<'graph>(
        &'graph self,
        entry_of: impl Fn(&Txid) -> Option<Arc<MempoolEntry>> + 'graph,
    ) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> + 'graph {
        let placed_chunks = self.mining_order.iter().filter_map(|key| {
            let cluster = self.clusters.get(&key.cluster)?;
            Some((key, cluster, cluster.chunks.get(key.chunk_index)?))
        });
        placed_chunks.map(move |(key, cluster, chunk)| {
            let txids = chunk.transactions.iter();
            let entries = txids.map(|txid| entry_of(txid).ok_or(MissingEntry { txid: *txid }));
            Ok(MiningChunk {
                entries: entries.collect::<Result<ChunkEntries, _>>()?,
                fee_and_weight: key.fee_and_weight,
                cluster: key.cluster,
                is_last_of_its_cluster: key.chunk_index.saturating_add(1) == cluster.chunks.len(),
            })
        })
    }

    /// The graph as it would be once `leaving` are removed, this one left as it is: what a block that is still
    /// being validated will leave to mine. Every cluster but those the leaving belong to is only read.
    ///
    /// # Errors
    ///
    /// Those of [`TransactionGraph::remove_transactions`].
    pub fn without(
        &self,
        leaving: &IdentifierSet<Txid>,
    ) -> Result<GraphWithout<'_>, TransactionGraphError> {
        let mut touched: IdentifierMap<ClusterId, usize> = IdentifierMap::default();
        for txid in leaving {
            let Some(node) = self.nodes.get(txid) else {
                continue;
            };
            let leaving_members = touched.entry(node.cluster).or_insert(0);
            *leaving_members = leaving_members.saturating_add(1);
        }
        let mut staying = Vec::new();
        for (cluster_id, leaving_members) in &touched {
            let Some(cluster) = self.clusters.get(cluster_id) else {
                continue;
            };
            if *leaving_members < cluster.transaction_count() {
                self.gather_staying(cluster, leaving, &mut staying);
            }
        }
        let mut regrouped = TransactionGraph::with_limits(self.limits);
        // Numbered after those of this graph: no two clusters of the whole share a name.
        regrouped.next_cluster_number = self.next_cluster_number;
        regrouped.insert_all(staying)?;
        Ok(GraphWithout {
            whole: self,
            touched,
            regrouped,
        })
    }

    /// Adds to `staying` the members of `cluster` that are not `leaving`, parents first, without those of their
    /// parents that leave.
    fn gather_staying(
        &self,
        cluster: &Cluster,
        leaving: &IdentifierSet<Txid>,
        staying: &mut Vec<GraphTransaction>,
    ) {
        for txid in cluster.linearization() {
            let Some(node) = self.nodes.get(&txid).filter(|_| !leaving.contains(&txid)) else {
                continue;
            };
            let parents = node.parents.iter().copied();
            staying.push(GraphTransaction {
                txid,
                fee_and_weight: node.fee_and_weight,
                parents: parents.filter(|parent| !leaving.contains(parent)).collect(),
            });
        }
    }

    /// Puts `transactions`, each given after its parents, in clusters that are each put in order once.
    fn insert_all(
        &mut self,
        transactions: Vec<GraphTransaction>,
    ) -> Result<(), TransactionGraphError> {
        let mut txids = Vec::with_capacity(transactions.len());
        for transaction in transactions {
            txids.push(transaction.txid);
            self.insert_node(transaction)?;
        }
        let components = self.connected_components(&txids);
        for members in &components {
            check_cluster_limits(members, &self.nodes, 0, self.limits)?;
        }
        self.replace_clusters(&[], &components)?;
        Ok(())
    }

    /// Every chunk, in mining order, with the transactions it holds.
    fn placed_chunks(&self) -> impl Iterator<Item = PlacedChunk<'_>> {
        self.mining_order.iter().filter_map(|key| {
            let cluster = self.clusters.get(&key.cluster)?;
            Some(PlacedChunk {
                key,
                transactions: &cluster.chunks.get(key.chunk_index)?.transactions,
                is_last_of_its_cluster: key.chunk_index.saturating_add(1) == cluster.chunks.len(),
            })
        })
    }

    /// The cluster named `cluster`.
    #[must_use]
    pub fn cluster(&self, cluster: ClusterId) -> Option<&Cluster> {
        self.clusters.get(&cluster)
    }

    /// The cluster holding `txid`.
    #[must_use]
    pub fn cluster_of(&self, txid: &Txid) -> Option<ClusterId> {
        self.nodes.get(txid).map(|node| node.cluster)
    }

    /// The sigop-adjusted weight of `txid`; nothing for one the graph does not hold.
    #[must_use]
    pub fn weight_units_of(&self, txid: &Txid) -> i64 {
        self.nodes
            .get(txid)
            .map_or(0, |node| node.fee_and_weight.weight_units())
    }

    /// The transactions that spend outputs of `txid` in the graph.
    #[must_use]
    pub fn children_of(&self, txid: &Txid) -> &[Txid] {
        self.nodes
            .get(txid)
            .map_or(&[], |node| node.children.as_slice())
    }

    /// Adds `txid`, which spends outputs of `parents` (all in the graph), merges the
    /// clusters it joins, and linearizes the result. A parent named for each output spent counts once.
    ///
    /// The graph knows who spends whom from `parents` alone. When a block is disconnected, a
    /// transaction may come back after some that spend it: remove those, add it, then add them
    /// again with their parents. Left as they are, they could be mined before it.
    ///
    /// # Errors
    ///
    /// [`TransactionGraphError`]; the graph is unchanged.
    pub fn add_transaction(
        &mut self,
        txid: Txid,
        fee_and_weight: FeeAndWeight,
        parents: &[Txid],
    ) -> Result<(), TransactionGraphError> {
        if self.nodes.contains_key(&txid) {
            return Err(TransactionGraphError::AlreadyPresent { txid });
        }
        let joined_clusters = self.clusters_of(parents)?;
        let mut members = vec![txid];
        for cluster in &joined_clusters {
            members.extend(self.members_of(*cluster));
        }
        let added_weight_units = fee_and_weight.weight_units();
        check_cluster_limits(&members, &self.nodes, added_weight_units, self.limits)?;
        self.insert_node(GraphTransaction {
            txid,
            fee_and_weight,
            parents: parents.to_vec(),
        })?;
        self.replace_clusters(&joined_clusters, &[members])?;
        Ok(())
    }

    /// Removes `removed`, splits every cluster it touched into its connected parts, and puts them
    /// in order: what a new block calls for.
    ///
    /// # Errors
    ///
    /// [`TransactionGraphError::Graph`] or [`TransactionGraphError::Linearize`].
    pub fn remove_transactions(
        &mut self,
        removed: &[Txid],
    ) -> Result<ClusterChanges, TransactionGraphError> {
        let mut nodes = Vec::with_capacity(removed.len());
        let mut left_by_cluster: IdentifierMap<ClusterId, usize> = IdentifierMap::default();
        for txid in removed {
            let Some(node) = self.nodes.remove(txid) else {
                continue;
            };
            let members_left = left_by_cluster.entry(node.cluster).or_insert_with(|| {
                let cluster = self.clusters.get(&node.cluster);
                cluster.map_or(0, Cluster::transaction_count)
            });
            *members_left = members_left.saturating_sub(1);
            nodes.push((*txid, node));
        }
        // A cluster that leaves whole, as most do, has nobody left to unlink or to put in order.
        let mut touched_clusters = Vec::with_capacity(left_by_cluster.len());
        let mut remaining = Vec::new();
        for (cluster, members_left) in &left_by_cluster {
            touched_clusters.push(*cluster);
            if *members_left > 0 {
                remaining.extend(self.members_of(*cluster));
            }
        }
        for (txid, node) in &nodes {
            let has_members_left = left_by_cluster
                .get(&node.cluster)
                .is_some_and(|members_left| *members_left > 0);
            if has_members_left {
                self.unlink(txid, node);
            }
        }
        // The clusters made next are numbered in this order: the same on every run.
        touched_clusters.sort_unstable();
        remaining.sort_unstable();
        let components = self.connected_components(&remaining);
        self.replace_clusters(&touched_clusters, &components)
    }

    fn unlink(&mut self, txid: &Txid, node: &GraphNode) {
        for parent in &node.parents {
            if let Some(parent_node) = self.nodes.get_mut(parent) {
                parent_node.children.retain(|child| child != txid);
            }
        }
        for child in &node.children {
            if let Some(child_node) = self.nodes.get_mut(child) {
                child_node.parents.retain(|parent| parent != txid);
            }
        }
    }

    fn clusters_of(&self, parents: &[Txid]) -> Result<Vec<ClusterId>, TransactionGraphError> {
        let mut clusters = Vec::new();
        for parent in parents {
            let node = self
                .nodes
                .get(parent)
                .ok_or(TransactionGraphError::UnknownParent { txid: *parent })?;
            if !clusters.contains(&node.cluster) {
                clusters.push(node.cluster);
            }
        }
        Ok(clusters)
    }

    /// The members of `cluster` that are still in the graph.
    fn members_of(&self, cluster: ClusterId) -> Vec<Txid> {
        let Some(cluster) = self.clusters.get(&cluster) else {
            return Vec::new();
        };
        cluster
            .linearization()
            .filter(|txid| self.nodes.contains_key(txid))
            .collect()
    }

    /// Splits `transactions` into the groups connected by spending inside the graph.
    fn connected_components(&self, transactions: &[Txid]) -> Vec<Vec<Txid>> {
        let mut assigned: IdentifierSet<Txid> = IdentifierSet::default();
        let mut components = Vec::new();
        for start in transactions {
            if !assigned.insert(*start) {
                continue;
            }
            let mut component = vec![*start];
            let mut position = 0;
            while let Some(txid) = component.get(position).copied() {
                position = position.saturating_add(1);
                for neighbour in self.neighbours(&txid) {
                    if assigned.insert(neighbour) {
                        component.push(neighbour);
                    }
                }
            }
            components.push(component);
        }
        components
    }

    fn neighbours(&self, txid: &Txid) -> Vec<Txid> {
        let Some(node) = self.nodes.get(txid) else {
            return Vec::new();
        };
        let mut neighbours = node.parents.clone();
        neighbours.extend_from_slice(&node.children);
        neighbours
    }

    /// Drops `old_clusters` and their chunks, then linearizes each of `new_members` as a
    /// new cluster.
    fn replace_clusters(
        &mut self,
        old_clusters: &[ClusterId],
        new_members: &[Vec<Txid>],
    ) -> Result<ClusterChanges, TransactionGraphError> {
        let mut changes = ClusterChanges::default();
        for cluster_id in old_clusters {
            let Some(cluster) = self.clusters.remove(cluster_id) else {
                continue;
            };
            changes.gone.push(cluster.shape());
            for chunk in &cluster.chunks {
                self.mining_order.remove(&chunk.key);
            }
        }
        for members in new_members {
            self.next_cluster_number = self.next_cluster_number.saturating_add(1);
            let cluster_id = ClusterId(self.next_cluster_number);
            let cluster = self.linearize_cluster(cluster_id, members)?;
            for chunk in &cluster.chunks {
                self.mining_order.insert(chunk.key);
            }
            for txid in members {
                if let Some(node) = self.nodes.get_mut(txid) {
                    node.cluster = cluster_id;
                }
            }
            changes.made.push(cluster.shape());
            self.clusters.insert(cluster_id, cluster);
        }
        Ok(changes)
    }

    /// The best order of `members`, ties broken by txid; then the place of each chunk in mining
    /// order.
    fn linearize_cluster(
        &mut self,
        cluster_id: ClusterId,
        members: &[Txid],
    ) -> Result<Cluster, TransactionGraphError> {
        #[cfg(test)]
        {
            self.linearization_count += 1;
        }
        let mut by_txid = members.to_vec();
        by_txid.sort_unstable();
        let graph = self.dependency_graph(&by_txid)?;
        let linearization = self
            .linearizer
            .linearize(&graph, &FallbackOrder::by_position())
            .map_err(TransactionGraphError::Linearize)?;
        let mut chunks = Vec::with_capacity(linearization.chunks.len());
        let mut order = linearization.mempool_order.iter();
        let mut previous_rate: Option<FeeAndWeight> = None;
        let mut prefix_weight_units: i64 = 0;
        for (chunk_index, chunk) in linearization.chunks.iter().enumerate() {
            let transactions: Vec<Txid> = order
                .by_ref()
                .take(chunk.transactions.count())
                .filter_map(|position| by_txid.get(position.index()).copied())
                .collect();
            let is_same_rate = previous_rate.is_some_and(|previous| {
                compare_fee_rates(chunk.fee_and_weight, previous) == Ordering::Equal
            });
            if !is_same_rate {
                prefix_weight_units = 0;
            }
            prefix_weight_units =
                prefix_weight_units.saturating_add(chunk.fee_and_weight.weight_units());
            previous_rate = Some(chunk.fee_and_weight);
            let largest_txid = transactions.iter().max().copied().unwrap_or_default();
            let key = ChunkKey {
                fee_and_weight: chunk.fee_and_weight,
                equal_fee_rate_prefix_weight_units: prefix_weight_units,
                largest_txid,
                cluster: cluster_id,
                chunk_index,
            };
            chunks.push(ClusterChunk { transactions, key });
        }
        Ok(Cluster { chunks })
    }

    /// The dependencies of `by_txid`: position `i` is the `i`-th smallest txid, so that ties are
    /// broken by txid.
    fn dependency_graph(&self, by_txid: &[Txid]) -> Result<DependencyGraph, TransactionGraphError> {
        let positions: IdentifierMap<Txid, TransactionPosition> = by_txid
            .iter()
            .enumerate()
            .filter_map(|(index, txid)| Some((*txid, TransactionPosition::new(index)?)))
            .collect();
        let mut cluster_transactions = Vec::with_capacity(by_txid.len());
        for txid in by_txid {
            let (Some(node), Some(position)) = (self.nodes.get(txid), positions.get(txid)) else {
                continue;
            };
            let parents = TransactionSet::from_positions(
                node.parents
                    .iter()
                    .filter_map(|parent| positions.get(parent).copied()),
            );
            cluster_transactions.push(ClusterTransaction {
                position: *position,
                fee_and_weight: node.fee_and_weight,
                parents,
            });
        }
        DependencyGraph::new(&cluster_transactions).map_err(TransactionGraphError::Graph)
    }
}

/// `fee_and_weight` within the bounds of one transaction. A total, or nothing at all, has the same type.
fn check_one_transaction(fee_and_weight: FeeAndWeight) -> Result<(), TransactionGraphError> {
    FeeAndWeight::transaction(fee_and_weight.fee_sats(), fee_and_weight.weight_units())
        .map(|_checked| ())
        .map_err(TransactionGraphError::FeeRate)
}

/// The cluster `members` would form, `added_weight_units` heavier than those of `nodes`, checked
/// against `limits`.
fn check_cluster_limits(
    members: &[Txid],
    nodes: &IdentifierMap<Txid, GraphNode>,
    added_weight_units: i64,
    limits: ClusterLimits,
) -> Result<(), TransactionGraphError> {
    let mut weight_units = added_weight_units;
    for txid in members {
        if let Some(node) = nodes.get(txid) {
            weight_units = weight_units.saturating_add(node.fee_and_weight.weight_units());
        }
    }
    let transaction_count = members.len();
    if limits.are_exceeded_by(transaction_count, weight_units) {
        return Err(TransactionGraphError::ClusterTooLarge {
            transaction_count,
            weight_units,
            limits,
        });
    }
    Ok(())
}

/// `txids` without the repeated ones, in the same order.
fn each_once(txids: &[Txid]) -> Vec<Txid> {
    let mut distinct = Vec::with_capacity(txids.len());
    for txid in txids {
        if !distinct.contains(txid) {
            distinct.push(*txid);
        }
    }
    distinct
}

#[cfg(test)]
mod tests;
