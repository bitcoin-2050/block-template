// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A regtest chain in memory, a mempool that keeps its transactions in a graph, and transactions
//! that spend `OP_TRUE` in a P2WSH: valid without a signature.
#![allow(dead_code, reason = "each test binary uses a part of it")]

use std::collections::HashMap;
use std::sync::Arc;

use bitcoin2050_block_template::coinbase::witness_commitment_script;
use bitcoin2050_block_template::graph::{TransactionGraph, TransactionGraphError};
use bitcoin2050_block_template::script_checks::{ScriptExecutionCache, verify_transaction_scripts};
use bitcoin2050_block_template::units::{Sats, SigopCost, WeightUnits};
use bitcoin2050_block_template::versionbits::{Bip9Deployment, REGTEST_TEST_DUMMY};
use bitcoin2050_block_template::{
    AssemblerOptions, BlockTemplate, BuiltTemplate, ChunkSource, MempoolEntry, MiningChunk,
    MissingEntry, ScriptRunCounts, TemplateBuilder, TemplateChain, TemplateError, TemplateRequest,
    ValidityError,
};
use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderAncestry, NetworkParameters, UnixTimeSeconds, height_push,
};
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, MerkleRoot, OutPoint, SerializedAmount, Sha256, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
    weight_units_from_sizes,
};
use bitcoin2050_script::sigops::{legacy_sigop_count, transaction_sigop_cost};
use bitcoin2050_script::{ScriptFlags, SignatureVerifier, SpentOutput, VerificationFlags};
use bitcoin2050_utxo_store::{Coin, is_unspendable};
use bitcoin2050_validation::chain::ChainTip;

/// `nBits` of every block of regtest.
pub(crate) const REGTEST_BITS: u32 = 0x207f_ffff;
/// The time of the genesis block of regtest.
pub(crate) const GENESIS_TIME: u32 = 1_296_688_602;
pub(crate) const BLOCK_INTERVAL_SECONDS: u32 = 600;
/// What each coinbase pays, and the subsidy of the first 150 blocks of regtest.
pub(crate) const COINBASE_VALUE_SATS: i64 = 5_000_000_000;
pub(crate) const SUBSIDY_SATS: u64 = 5_000_000_000;
pub(crate) const FEE_SATS: i64 = 1_000;
const FINAL_SEQUENCE: u32 = 0xffff_ffff;
/// A coinbase can be spent in the hundredth block after its own.
const BLOCKS_TO_MATURITY: usize = 100;
pub(crate) const OP_TRUE: u8 = 0x51;

/// A chain in memory. Its blocks are not checked: these tests are about the next one.
pub(crate) struct TestChain {
    pub(crate) network: &'static NetworkParameters,
    pub(crate) deployments: &'static [Bip9Deployment],
    pub(crate) headers: Vec<BlockHeader>,
    pub(crate) coins: HashMap<OutPoint, Coin>,
    /// The first output of each block after the genesis block.
    pub(crate) coinbases: Vec<OutPoint>,
    /// The headers below are lost.
    pub(crate) first_known_height: u32,
}

impl TestChain {
    /// `spendable_coinbases` blocks whose coinbases can be spent in the next block, and those that
    /// wait after them.
    pub(crate) fn with_spendable_coinbases(spendable_coinbases: usize) -> TestChain {
        let mut chain = TestChain::from_genesis();
        for _ in 0..spendable_coinbases + BLOCKS_TO_MATURITY - 1 {
            chain.mine(&[]);
        }
        chain
    }

    pub(crate) fn from_genesis() -> TestChain {
        TestChain {
            network: &NetworkParameters::REGTEST,
            deployments: &[REGTEST_TEST_DUMMY],
            headers: vec![header_at(BlockHash::default(), GENESIS_TIME)],
            coins: HashMap::new(),
            coinbases: Vec::new(),
            first_known_height: 0,
        }
    }

    pub(crate) fn tip_height(&self) -> u32 {
        u32::try_from(self.headers.len() - 1).unwrap()
    }

    /// Adds a block of `transactions` after a coinbase.
    pub(crate) fn mine(&mut self, transactions: &[Transaction]) {
        let height = self.tip_height() + 1;
        let tip = self.headers.last().unwrap();
        let header = header_at(tip.block_hash(), tip.time + BLOCK_INTERVAL_SECONDS);
        self.headers.push(header);
        let coinbase = coinbase(BlockHeight::new(height));
        self.coinbases.push(output_of(&coinbase, 0));
        self.connect(&coinbase, height);
        for transaction in transactions {
            self.connect(transaction, height);
        }
    }

    /// Adds a block that is already made.
    pub(crate) fn connect_block(&mut self, block: &Block) {
        self.headers.push(block.header);
        let height = self.tip_height();
        for transaction in &block.transactions {
            self.connect(transaction, height);
        }
    }

    fn connect(&mut self, transaction: &Transaction, height: u32) {
        for input in &transaction.inputs {
            self.coins.remove(&input.previous_output);
        }
        let is_coinbase = transaction.is_coinbase();
        for (output_index, output) in (0..).zip(&transaction.outputs) {
            if is_unspendable(&output.script_pubkey) {
                continue;
            }
            let coin = Coin {
                height,
                is_coinbase,
                amount_sats: u64::try_from(output.value.0).unwrap(),
                script_pubkey: output.script_pubkey.clone(),
            };
            self.coins
                .insert(output_of(transaction, output_index), coin);
        }
    }

    /// One second after the last block.
    pub(crate) fn now(&self) -> UnixTimeSeconds {
        UnixTimeSeconds::new(i64::from(self.headers.last().unwrap().time) + 1)
    }

    /// The rules of the next block, for the script cache.
    pub(crate) fn next_block_rules(&self) -> ScriptFlags {
        let height = BlockHeight::new(self.tip_height() + 1);
        ScriptFlags::for_block(self.network.network(), height, &BlockHash::default())
    }
}

fn header_at(previous_block_hash: BlockHash, time: u32) -> BlockHeader {
    BlockHeader {
        version: 0x2000_0000,
        previous_block_hash,
        merkle_root: MerkleRoot::default(),
        time,
        bits: REGTEST_BITS,
        nonce: 0,
    }
}

impl HeaderAncestry for TestChain {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        if height.value() < self.first_known_height {
            return None;
        }
        let position = usize::try_from(height.value()).ok()?;
        self.headers.get(position).map(AncestorHeader::from_header)
    }
}

impl TemplateChain for TestChain {
    fn network(&self) -> &'static NetworkParameters {
        self.network
    }

    fn deployments(&self) -> &'static [Bip9Deployment] {
        self.deployments
    }

    fn tip(&self) -> ChainTip {
        ChainTip {
            height: self.tip_height(),
            block_hash: self.headers.last().unwrap().block_hash(),
        }
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        let position = usize::try_from(height.value()).ok()?;
        self.headers.get(position).map(|header| header.version)
    }

    fn unspent_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
        self.coins.get(outpoint).cloned()
    }
}

/// A chain, the transactions that wait on it, and what builds a template of them.
pub(crate) struct TestNode {
    pub(crate) chain: TestChain,
    pub(crate) mempool: TestMempool,
    pub(crate) verifier: SignatureVerifier,
}

/// Transactions taken without any policy, and the scripts known to pass.
#[derive(Default)]
pub(crate) struct TestMempool {
    pub(crate) graph: TransactionGraph,
    pub(crate) entries: HashMap<Txid, Arc<MempoolEntry>>,
    pub(crate) script_cache: ScriptExecutionCache,
}

impl ChunkSource for TestMempool {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        self.graph
            .mining_chunks(|txid| self.entries.get(txid).map(Arc::clone))
    }
}

impl TestNode {
    pub(crate) fn with_spendable_coinbases(count: usize) -> TestNode {
        TestNode {
            chain: TestChain::with_spendable_coinbases(count),
            mempool: TestMempool::default(),
            verifier: SignatureVerifier::new(),
        }
    }

    /// Takes `transaction` into the mempool; its scripts must pass.
    pub(crate) fn offer(
        &mut self,
        transaction: &Transaction,
    ) -> Result<Txid, TransactionGraphError> {
        let rules = self.chain.next_block_rules();
        let spent_outputs = self.spent_outputs(transaction);
        verify_transaction_scripts(
            &self.verifier,
            transaction,
            &spent_outputs,
            VerificationFlags::STANDARD,
        )
        .unwrap();
        let entry = entry_of(transaction, &spent_outputs, rules);
        let txid = entry.identifiers.txid;
        self.add_to_graph(&entry)?;
        self.mempool
            .script_cache
            .insert(entry.identifiers.wtxid, rules);
        self.mempool.entries.insert(txid, Arc::new(entry));
        Ok(txid)
    }

    /// Takes `transaction`, whose scripts nobody runs, as a faulty mempool would.
    pub(crate) fn offer_unchecked(&mut self, transaction: &Transaction, fee: Sats) -> Txid {
        let mut entry = entry_of(transaction, &[], self.chain.next_block_rules());
        entry.fee = fee;
        self.add_to_graph(&entry).unwrap();
        let txid = entry.identifiers.txid;
        self.mempool.entries.insert(txid, Arc::new(entry));
        txid
    }

    fn add_to_graph(&mut self, entry: &MempoolEntry) -> Result<(), TransactionGraphError> {
        let mut parents = Vec::new();
        for input in &entry.transaction.inputs {
            let parent = input.previous_output.txid;
            if self.mempool.entries.contains_key(&parent) && !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        let fee_sats = i64::try_from(entry.fee.value()).unwrap();
        let weight_units = i64::try_from(entry.weight.value()).unwrap();
        let fee_and_weight = FeeAndWeight::transaction(fee_sats, weight_units).unwrap();
        self.mempool
            .graph
            .add_transaction(entry.identifiers.txid, fee_and_weight, &parents)
    }

    /// The outputs `transaction` spends, in the chain or in the mempool.
    pub(crate) fn spent_outputs(&self, transaction: &Transaction) -> Vec<SpentOutput> {
        let mut spent_outputs = Vec::new();
        for input in &transaction.inputs {
            let outpoint = input.previous_output;
            if let Some(coin) = self.chain.coins.get(&outpoint) {
                spent_outputs.push(SpentOutput {
                    amount_sats: coin.amount_sats,
                    script_pubkey: coin.script_pubkey.to_vec(),
                });
                continue;
            }
            let parent = self.mempool.entries.get(&outpoint.txid).unwrap();
            let output_index = usize::try_from(outpoint.output_index).unwrap();
            let output = &parent.transaction.outputs[output_index];
            spent_outputs.push(SpentOutput {
                amount_sats: u64::try_from(output.value.0).unwrap(),
                script_pubkey: output.script_pubkey.to_vec(),
            });
        }
        spent_outputs
    }

    pub(crate) fn builder(&self) -> TemplateBuilder<'_, TestChain> {
        TemplateBuilder::new(&self.chain, &self.verifier, &self.mempool.script_cache)
    }

    pub(crate) fn try_build(
        &self,
        options: AssemblerOptions,
    ) -> Result<BuiltTemplate, TemplateError> {
        let request = TemplateRequest {
            now: self.chain.now(),
            coinbase_output_script: &[OP_TRUE],
            options,
        };
        self.builder().build(&self.mempool, &request)
    }

    /// The transaction that made [`Self::try_build`] refuse.
    pub(crate) fn refused_transaction(&self, refusal: &ValidityError) -> Option<Txid> {
        let request = TemplateRequest {
            now: self.chain.now(),
            coinbase_output_script: &[OP_TRUE],
            options: AssemblerOptions::DEFAULT,
        };
        self.builder()
            .refused_transaction(&self.mempool, &request, refusal)
            .unwrap()
    }

    pub(crate) fn build(&self) -> BlockTemplate {
        self.try_build(AssemblerOptions::DEFAULT).unwrap().template
    }

    pub(crate) fn check(&self, template: &BlockTemplate) -> Result<ScriptRunCounts, ValidityError> {
        self.builder().check(template, self.chain.now())
    }

    /// `count` transactions that nothing ties; the one at `index` pays `index + 1` times
    /// [`FEE_SATS`].
    pub(crate) fn offer_independent(&mut self, count: usize) -> Vec<Txid> {
        let mut txids = Vec::new();
        for index in 0..count {
            let fee_sats = FEE_SATS * i64::try_from(index + 1).unwrap();
            let coinbase = self.chain.coinbases[index];
            let transaction = spend(&[coinbase], &[COINBASE_VALUE_SATS - fee_sats]);
            txids.push(self.offer(&transaction).unwrap());
        }
        txids
    }
}

/// Puts `transaction` in `entry`, with what can be said of it without the coins it spends.
pub(crate) fn replace_transaction(entry: &mut MempoolEntry, transaction: Transaction) {
    entry.identifiers = transaction.identifiers();
    entry.weight = weight_of(&transaction);
    entry.raw_bytes = Arc::new(transaction.encode(TransactionEncoding::WithWitness));
    entry.transaction = Arc::new(transaction);
}

fn weight_of(transaction: &Transaction) -> WeightUnits {
    let base_size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    let total_size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
    WeightUnits::new(weight_units_from_sizes(base_size_bytes, total_size_bytes))
}

/// The entry of `transaction`; when `spent_outputs` is empty, its fee is zero, and its cost that of its own scripts.
fn entry_of(
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    rules: ScriptFlags,
) -> MempoolEntry {
    let input_sats: u64 = spent_outputs.iter().map(|output| output.amount_sats).sum();
    let output_sats: i64 = transaction
        .outputs
        .iter()
        .map(|output| output.value.0)
        .sum();
    let fee_sats = input_sats.saturating_sub(u64::try_from(output_sats).unwrap());
    let raw_bytes = transaction.encode(TransactionEncoding::WithWitness);
    let spent_scripts = spent_outputs
        .iter()
        .map(|output| output.script_pubkey.as_slice());
    let legacy_count = legacy_sigop_count(transaction);
    let sigop_cost = if spent_outputs.is_empty() {
        u64::from(legacy_count) * WITNESS_SCALE_FACTOR
    } else {
        transaction_sigop_cost(transaction, legacy_count, spent_scripts, rules).unwrap()
    };
    MempoolEntry {
        transaction: Arc::new(transaction.clone()),
        identifiers: transaction.identifiers(),
        fee: Sats::new(fee_sats),
        weight: weight_of(transaction),
        sigop_cost: SigopCost::new(sigop_cost),
        raw_bytes: Arc::new(raw_bytes),
    }
}

/// `OP_0` and the SHA-256 of `witness_script` (BIP141).
pub(crate) fn p2wsh(witness_script: &[u8]) -> Vec<u8> {
    let mut script_pubkey = vec![0x00, 0x20];
    script_pubkey.extend_from_slice(&Sha256::digest(witness_script));
    script_pubkey
}

/// A coinbase that pays the P2WSH of `OP_TRUE`.
pub(crate) fn coinbase(height: BlockHeight) -> Transaction {
    let mut script_sig = height_push(height);
    script_sig.push(0x00);
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: FINAL_SEQUENCE,
            witness: Witness::default(),
        }],
        outputs: vec![output(COINBASE_VALUE_SATS)],
        lock_time: 0,
    }
}

fn output(value_sats: i64) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(value_sats),
        script_pubkey: p2wsh(&[OP_TRUE]).into(),
    }
}

/// Spends `outpoints`, each the P2WSH of `OP_TRUE`, into one such output per value.
pub(crate) fn spend(outpoints: &[OutPoint], output_values_sats: &[i64]) -> Transaction {
    let mut inputs = Vec::new();
    for outpoint in outpoints {
        inputs.push(TransactionInput {
            previous_output: *outpoint,
            script_sig: Vec::new(),
            sequence: FINAL_SEQUENCE,
            witness: Witness::from_items(vec![vec![OP_TRUE]]),
        });
    }
    Transaction {
        version: 2,
        inputs,
        outputs: output_values_sats.iter().copied().map(output).collect(),
        lock_time: 0,
    }
}

pub(crate) fn output_of(transaction: &Transaction, output_index: u32) -> OutPoint {
    OutPoint {
        txid: transaction.txid(),
        output_index,
    }
}

/// Commits the coinbase of `template` to its witnesses, as whoever changes one must.
pub(crate) fn commit_again(template: &mut BlockTemplate) {
    let script = witness_commitment_script(&template.transactions);
    let commitment = template.coinbase.outputs.last_mut().unwrap();
    commitment.script_pubkey = script.clone().into();
    template.witness_commitment_script = script;
}

/// The txids of a template after its coinbase, in order.
pub(crate) fn template_txids(template: &BlockTemplate) -> Vec<Txid> {
    template
        .transactions
        .iter()
        .map(|entry| entry.identifiers.txid)
        .collect()
}
