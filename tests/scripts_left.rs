// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A block judged in two parts: every rule but the scripts on the chain, then the scripts, on as many threads as one likes, once
//! the chain is given back. The verdict is that of one judgement, whatever the threads.

mod support;

use std::num::NonZeroUsize;

use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
use bitcoin2050_block_template::{BlockTemplate, MempoolEntry, TemplateBuilder, ValidityError};
use bitcoin2050_primitives::{Block, Transaction, TransactionOutput, Witness};
use bitcoin2050_script::{InputError, ScriptError};
use bitcoin2050_validation::verify::InputRejection;
use support::{
    COINBASE_VALUE_SATS, FEE_SATS, TestChain, TestNode, commit_again, output_of, p2wsh,
    replace_transaction, spend,
};

const OP_1: u8 = 0x51;
const OP_HASH256: u8 = 0xaa;
/// One less than the operations that a script may have.
const HASHES_OF_A_SCRIPT: usize = 200;
const PAYMENTS: usize = 6;
const INPUTS_OF_A_PAYMENT: usize = 80;
/// The coinbase and the payment that splits the coin come before them.
const POSITION_OF_THE_FIRST_PAYMENT: usize = 2;
const THREAD_COUNTS: [usize; 4] = [1, 2, 3, 8];

/// Two hundred hashes: enough of these keep one thread busy for longer than it works alone.
fn dear_script() -> Vec<u8> {
    let mut script = vec![OP_1];
    script.resize(HASHES_OF_A_SCRIPT + 1, OP_HASH256);
    script
}

fn threads(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).unwrap()
}

/// A node, and the template of a payment that splits a coin and of those that spend its parts, each by a dear script.
fn node_and_dear_template() -> (TestNode, BlockTemplate) {
    let mut node = TestNode::with_spendable_coinbases(1);
    let part_count = PAYMENTS * INPUTS_OF_A_PAYMENT;
    let part_sats = (COINBASE_VALUE_SATS - FEE_SATS * 1_000) / i64::try_from(part_count).unwrap();
    let mut split = spend(&[node.chain.coinbases[0]], &vec![part_sats; part_count]);
    for output in &mut split.outputs {
        output.script_pubkey = p2wsh(&dear_script()).into();
    }
    node.offer(&split).unwrap();
    for payment in 0..PAYMENTS {
        let parts: Vec<_> = (0..INPUTS_OF_A_PAYMENT)
            .map(|part| {
                output_of(
                    &split,
                    u32::try_from(payment * INPUTS_OF_A_PAYMENT + part).unwrap(),
                )
            })
            .collect();
        let paid_sats = part_sats * i64::try_from(INPUTS_OF_A_PAYMENT).unwrap() - FEE_SATS * 10;
        let mut spending = spend(&parts, &[paid_sats]);
        for input in &mut spending.inputs {
            input.witness = Witness::from_items(vec![dear_script()]);
        }
        node.offer(&spending).unwrap();
    }
    let template = node.build();
    assert_eq!(template.transactions.len(), PAYMENTS + 1);
    (node, template)
}

/// The witness of an input that gives another script than its coin asks for.
fn give_another_script(template: &mut BlockTemplate, position: usize, input_index: usize) {
    let entry = &mut template.transactions[position - 1];
    let mut transaction = Transaction::clone(&entry.transaction);
    transaction.inputs[input_index].witness = Witness::from_items(vec![vec![OP_1]]);
    let mut changed = MempoolEntry::clone(entry);
    replace_transaction(&mut changed, transaction);
    *entry = changed.into();
}

fn block_of(template: &mut BlockTemplate) -> Block {
    commit_again(template);
    let mut transactions = vec![template.coinbase.clone()];
    for entry in &template.transactions {
        transactions.push(Transaction::clone(&entry.transaction));
    }
    Block {
        header: template.header,
        transactions,
    }
}

/// The verdict in two parts, for each count of threads; and in one.
fn verdicts_on(
    chain: &TestChain,
    node: &TestNode,
    known_scripts: &ScriptExecutionCache,
    block: &Block,
) -> (Vec<Result<(), ValidityError>>, Result<(), ValidityError>) {
    let builder = TemplateBuilder::new(chain, &node.verifier, known_scripts);
    let left = builder.check_all_but_scripts(block, chain.now());
    let in_two_parts = THREAD_COUNTS
        .map(|count| {
            let left = left.as_ref().map_err(ValidityError::clone)?;
            left.run(block, &node.verifier, threads(count))
        })
        .to_vec();
    let at_once = builder.check_unfinished_block(block, chain.now());
    (in_two_parts, at_once.map(|_counts| ()))
}

#[test]
fn passing_scripts_that_pass_do_so_on_any_number_of_threads() {
    let (node, mut template) = node_and_dear_template();
    let block = block_of(&mut template);
    let nothing_known = ScriptExecutionCache::new();

    let (in_two_parts, at_once) = verdicts_on(&node.chain, &node, &nothing_known, &block);

    assert_eq!(at_once, Ok(()));
    assert_eq!(in_two_parts, vec![Ok(()); THREAD_COUNTS.len()]);
}

/// Two inputs give another script than their coins ask for: the first in the block is the one told, wherever the two are.
#[test]
fn breaking_the_first_script_that_fails_in_the_block_is_told_by_every_number_of_threads() {
    let first = POSITION_OF_THE_FIRST_PAYMENT;
    let last = first + PAYMENTS - 1;
    let last_input = INPUTS_OF_A_PAYMENT - 1;
    let pairs = [
        ((first, 0), (last, last_input)),
        ((first, last_input), (first + 1, 0)),
        ((first + 2, 40), (first + 2, 41)),
        ((last, last_input - 1), (last, last_input)),
    ];
    let nothing_known = ScriptExecutionCache::new();
    for (earlier, later) in pairs {
        let (node, mut template) = node_and_dear_template();
        for (position, input_index) in [earlier, later] {
            give_another_script(&mut template, position, input_index);
        }
        let block = block_of(&mut template);

        let (in_two_parts, at_once) = verdicts_on(&node.chain, &node, &nothing_known, &block);

        let (position, input_index) = earlier;
        let expected = Err(ValidityError::Scripts {
            position,
            rejection: InputRejection {
                input_index,
                error: InputError::Script(ScriptError::WitnessProgramMismatch),
            },
        });
        assert_eq!(at_once, expected);
        assert_eq!(in_two_parts, vec![expected; THREAD_COUNTS.len()]);
    }
}

/// The mempool of the node has seen them all pass: none is left to run.
#[test]
fn neutral_scripts_known_to_pass_are_not_left() {
    let (node, mut template) = node_and_dear_template();
    let block = block_of(&mut template);
    let now = node.chain.now();
    let nothing_known = ScriptExecutionCache::new();
    let knowing_nothing = TemplateBuilder::new(&node.chain, &node.verifier, &nothing_known);

    let known = node.builder().check_all_but_scripts(&block, now).unwrap();
    let unknown = knowing_nothing.check_all_but_scripts(&block, now).unwrap();

    assert!(known.is_empty());
    assert!(!unknown.is_empty());
}

/// Another rule is broken beside a script: it is the one told, before any script runs.
#[test]
fn inverse_another_rule_broken_is_told_before_the_scripts() {
    let (node, mut template) = node_and_dear_template();
    give_another_script(&mut template, POSITION_OF_THE_FIRST_PAYMENT, 0);
    template.coinbase.outputs.insert(
        0,
        TransactionOutput {
            value: bitcoin2050_primitives::SerializedAmount(1),
            script_pubkey: vec![OP_1].into(),
        },
    );
    let block = block_of(&mut template);
    let nothing_known = ScriptExecutionCache::new();

    let (in_two_parts, at_once) = verdicts_on(&node.chain, &node, &nothing_known, &block);

    assert!(
        matches!(at_once, Err(ValidityError::CoinbaseAmount { .. })),
        "{at_once:?}"
    );
    assert_eq!(in_two_parts, vec![at_once; THREAD_COUNTS.len()]);
}

/// What passed once is known the next time, under the same rules.
#[test]
fn derived_scripts_noted_once_they_passed_are_not_left_again() {
    let (node, mut template) = node_and_dear_template();
    let block = block_of(&mut template);
    let now = node.chain.now();
    let mut known = ScriptExecutionCache::new();
    let left = TemplateBuilder::new(&node.chain, &node.verifier, &known)
        .check_all_but_scripts(&block, now)
        .unwrap();
    left.run(&block, &node.verifier, threads(2)).unwrap();

    let passed = left.wtxids_in(&block);
    for wtxid in &passed {
        known.insert(*wtxid, left.rules());
    }

    assert_eq!(passed.len(), PAYMENTS + 1);
    let again = TemplateBuilder::new(&node.chain, &node.verifier, &known);
    assert!(again.check_all_but_scripts(&block, now).unwrap().is_empty());
}

/// The chain goes on while the scripts are left: the verdict is that of the tip the block was checked on.
#[test]
fn derived_the_scripts_left_need_nothing_more_of_the_chain() {
    let (mut node, mut template) = node_and_dear_template();
    let block = block_of(&mut template);
    let now = node.chain.now();
    let nothing_known = ScriptExecutionCache::new();
    let left = TemplateBuilder::new(&node.chain, &node.verifier, &nothing_known)
        .check_all_but_scripts(&block, now)
        .unwrap();

    node.chain.mine(&[]);

    assert_eq!(left.run(&block, &node.verifier, threads(4)), Ok(()));
    let after = TemplateBuilder::new(&node.chain, &node.verifier, &nothing_known);
    assert_eq!(
        after.check_all_but_scripts(&block, now).err(),
        Some(ValidityError::NotOnTip)
    );
}
