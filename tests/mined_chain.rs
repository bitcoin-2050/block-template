// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blocks mined from templates, one on the other from the genesis block, then judged as any chain is:
//! a rule the template forgot would show here.

mod support;

use std::num::NonZeroUsize;

use bitcoin2050_block_template::{AssemblerOptions, BlockTemplate, TemplateChain, TemplateRequest};
use bitcoin2050_consensus::{
    AncestorHeader, BlockContext, BlockHeight, ChainParameters, HeaderContext, UnixTimeSeconds,
    check_contextual_block, check_header, check_proof_of_work,
};
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, OutPoint, SerializedAmount, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_validation::chain::{BlockBatch, ChainError, ChainValidator};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{PipelineOptions, ScriptVerifier, UndoRetention};
use support::{FEE_SATS, TestNode, p2wsh, spend};

const PARAMETERS: &ChainParameters = &ChainParameters::REGTEST;
/// Enough for the first coinbases to be spent, and for a deployment to start.
const BLOCK_COUNT: u32 = 150;
const COINBASE_MATURITY_BLOCKS: u32 = 100;
/// What the coinbase of the genesis block says, after the bits and a number.
const GENESIS_HEADLINE: &[u8] =
    b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
const GENESIS_PUBLIC_KEY: &str = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb6\
                                  49f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f";
const OP_CHECKSIG: u8 = 0xac;

/// The genesis block of regtest, written from what it says.
fn genesis_block() -> Block {
    let mut script_sig = vec![0x04, 0xff, 0xff, 0x00, 0x1d, 0x01, 0x04];
    script_sig.push(u8::try_from(GENESIS_HEADLINE.len()).unwrap());
    script_sig.extend_from_slice(GENESIS_HEADLINE);
    let mut script_pubkey = vec![65];
    for position in (0..GENESIS_PUBLIC_KEY.len()).step_by(2) {
        let digits = &GENESIS_PUBLIC_KEY[position..position + 2];
        script_pubkey.push(u8::from_str_radix(digits, 16).unwrap());
    }
    script_pubkey.push(OP_CHECKSIG);
    let coinbase = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: 0xffff_ffff,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(support::COINBASE_VALUE_SATS),
            script_pubkey: script_pubkey.into(),
        }],
        lock_time: 0,
    };
    let mut block = Block {
        header: BlockHeader {
            version: 1,
            previous_block_hash: BlockHash::default(),
            merkle_root: coinbase_root(&coinbase),
            time: support::GENESIS_TIME,
            bits: support::REGTEST_BITS,
            nonce: 0,
        },
        transactions: vec![coinbase],
    };
    block.header.nonce = 2;
    block
}

/// The Merkle root of a block of one transaction is its txid.
fn coinbase_root(coinbase: &Transaction) -> bitcoin2050_primitives::MerkleRoot {
    bitcoin2050_primitives::compute_merkle_root(&[coinbase.txid()]).root()
}

/// The work a miner does: the Merkle root of its coinbase and the others, then nonces.
fn mine(template: &BlockTemplate) -> Block {
    let mut block = template.to_block();
    while check_proof_of_work(&block.header, PARAMETERS.consensus()).is_err() {
        block.header.nonce += 1;
    }
    block
}

/// Mines [`BLOCK_COUNT`] blocks from templates. Once a coinbase can be spent, two transactions, the
/// second spending the first, wait for each block.
fn mined_chain() -> Vec<Block> {
    let mut node = TestNode::with_spendable_coinbases(0);
    node.chain = support::TestChain::from_genesis();
    let genesis = genesis_block();
    node.chain.headers = vec![genesis.header];
    let mut blocks = vec![genesis];
    for height in 1..=BLOCK_COUNT {
        offer_two_spends(&mut node, &blocks, height);
        let request = TemplateRequest {
            now: node.chain.now(),
            coinbase_output_script: &p2wsh(&[support::OP_TRUE]),
            options: AssemblerOptions::DEFAULT,
        };
        let built = node.builder().build(&node.mempool, &request).unwrap();
        let block = mine(&built.template);
        let mined: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
        node.mempool.graph.remove_transactions(&mined).unwrap();
        node.mempool.entries.clear();
        node.chain.connect_block(&block);
        blocks.push(block);
    }
    blocks
}

fn offer_two_spends(node: &mut TestNode, blocks: &[Block], height: u32) {
    let Some(spendable_height) = height.checked_sub(COINBASE_MATURITY_BLOCKS) else {
        return;
    };
    if spendable_height == 0 {
        return;
    }
    let coinbase = &blocks[usize::try_from(spendable_height).unwrap()].transactions[0];
    let value_sats = coinbase.outputs[0].value.0 - FEE_SATS;
    let parent = spend(&[support::output_of(coinbase, 0)], &[value_sats]);
    let child = spend(&[support::output_of(&parent, 0)], &[value_sats - FEE_SATS]);
    node.offer(&parent).unwrap();
    node.offer(&child).unwrap();
}

/// Validates `blocks`, the genesis block first, and gives the number of coins they leave.
fn validate(blocks: &[Block]) -> Result<usize, ChainError> {
    let encoding = TransactionEncoding::WithWitness;
    let verifier = ScriptVerifier::new();
    let mut validator = ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &blocks[0].encode(encoding),
        PARAMETERS,
        &verifier,
        PipelineOptions::with_threads(NonZeroUsize::new(3).unwrap()),
    )?;
    let mut batch = BlockBatch::starting_at(1);
    for block in &blocks[1..] {
        batch.push(block.encode(encoding)).unwrap();
    }
    validator.validate_batch(&batch.into(), UndoRetention::Discard)?;
    Ok(validator.finish()?.set.coin_count())
}

/// Each header in its place, and the rules that a block alone cannot show.
fn check_places(blocks: &[Block]) {
    let network = PARAMETERS.consensus();
    let ancestry: Vec<AncestorHeader> = blocks
        .iter()
        .map(|block| AncestorHeader::from_header(&block.header))
        .collect();
    let mut node = TestNode::with_spendable_coinbases(0);
    node.chain.headers = blocks.iter().map(|block| block.header).collect();
    for (parent_height, block) in (0_u32..).zip(&blocks[1..]) {
        let parent_height = BlockHeight::new(parent_height);
        let height = parent_height.next().unwrap();
        let block_time = UnixTimeSeconds::new(i64::from(block.header.time));
        let header_context = HeaderContext {
            network,
            parent_height,
            ancestry: ancestry.as_slice(),
            current_time: block_time,
        };
        check_header(&block.header, &header_context).unwrap();
        let block_context = BlockContext {
            network,
            height,
            block_time,
            parent_median_time_past: node.chain.median_time_past_at(parent_height),
        };
        let bytes = block.encode(TransactionEncoding::WithWitness);
        let view = bitcoin2050_primitives::BlockView::decode_exact(&bytes).unwrap();
        check_contextual_block(&view, &block_context).unwrap();
    }
}

/// Every coinbase leaves its coin, and the two spends of a block one between them, in place of the
/// one they take.
#[test]
fn derived_the_blocks_mined_from_templates_are_a_valid_chain() {
    let blocks = mined_chain();

    assert_eq!(
        blocks[0].header.block_hash(),
        PARAMETERS.genesis_block_hash()
    );
    assert_eq!(blocks.last().unwrap().transactions.len(), 3);
    check_places(&blocks);
    let coin_count = validate(&blocks).unwrap();
    assert_eq!(coin_count, usize::try_from(BLOCK_COUNT).unwrap());
}
