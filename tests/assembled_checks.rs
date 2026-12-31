// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The block of a template is checked whole before it is given, and refused for the same rule whether it is small or
//! full: a large one is checked on two threads.

mod support;

use std::sync::Arc;

use bitcoin2050_block_template::units::Sats;
use bitcoin2050_block_template::{
    AssemblerOptions, EntryField, MempoolEntry, TemplateError, ValidityError,
};
use bitcoin2050_primitives::{OutPoint, Transaction, Txid};
use bitcoin2050_validation::check::TransactionFault;
use bitcoin2050_validation::verify::TransactionVerifyFault;
use support::{COINBASE_VALUE_SATS, TestNode, output_of, spend};

/// Below and above the size from which the rules are shared between two threads.
const PAYMENT_COUNTS: [usize; 2] = [3, 700];
/// What each payment spends, and what it pays for.
const COIN_SATS: i64 = 100_000;
const PAYMENT_FEE_SATS: i64 = 1_000;
/// More than any other pays for its weight: the first two of the block, in this order.
const HIGHEST_FEE: Sats = Sats::new(80_000);
const NEXT_FEE: Sats = Sats::new(60_000);
const MAX_MONEY_SATS: i64 = 2_100_000_000_000_000;

/// A node with `payment_count` payments that nothing is wrong with, and two coins that none of them spends.
fn node_with(payment_count: usize) -> (TestNode, [OutPoint; 2]) {
    let mut node = TestNode::with_spendable_coinbases(1);
    let coin_values_sats = vec![COIN_SATS; payment_count + 2];
    assert!(coin_values_sats.iter().sum::<i64>() < COINBASE_VALUE_SATS);
    let split = spend(&[node.chain.coinbases[0]], &coin_values_sats);
    node.chain.mine(std::slice::from_ref(&split));
    let mut coins = (0..).map(|output_index| output_of(&split, output_index));
    let kept_apart = [coins.next().unwrap(), coins.next().unwrap()];
    for coin in coins.take(payment_count) {
        let payment = spend(&[coin], &[COIN_SATS - PAYMENT_FEE_SATS]);
        node.offer(&payment).unwrap();
    }
    (node, kept_apart)
}

fn refusal_of(node: &TestNode) -> ValidityError {
    match node.try_build(AssemblerOptions::DEFAULT) {
        Err(TemplateError::Invalid(refusal)) => refusal,
        other => panic!("the block breaks a rule, and is given: {other:?}"),
    }
}

/// Spends `coin` twice: wrong by itself, wherever its block stands.
fn spending_twice(coin: OutPoint) -> Transaction {
    spend(&[coin, coin], &[COIN_SATS])
}

/// Spends a coin that does not exist: wrong once the coins of the chain are read.
fn spending_nothing() -> (Transaction, OutPoint) {
    let unknown = OutPoint {
        txid: Txid::default(),
        output_index: 7,
    };
    (spend(&[unknown], &[COIN_SATS]), unknown)
}

#[test]
fn passing_a_block_of_sound_payments_is_given_small_or_large() {
    for payment_count in PAYMENT_COUNTS {
        let (node, _coins) = node_with(payment_count);

        let built = node.try_build(AssemblerOptions::DEFAULT).unwrap();

        assert_eq!(built.template.transactions.len(), payment_count);
        assert_eq!(built.scripts.from_cache, payment_count);
        assert_eq!(built.coinbase_branch, built.template.coinbase_branch());
        assert!(node.check(&built.template).is_ok());
    }
}

/// Checks that `faulty`, first of the block, gives `expected`, whatever the size of the block.
fn check_refusal(faulty: impl Fn(OutPoint) -> Transaction, expected: &ValidityError) {
    for payment_count in PAYMENT_COUNTS {
        let (mut node, [coin, _]) = node_with(payment_count);
        node.offer_unchecked(&faulty(coin), HIGHEST_FEE);
        assert_eq!(refusal_of(&node), *expected, "{payment_count}");
    }
}

#[test]
fn breaking_a_payment_wrong_by_itself_gives_no_block_small_or_large() {
    let position = 1;
    let fault = TransactionFault::DuplicateInput { input_index: 1 };
    let twice = ValidityError::Transaction { position, fault };
    check_refusal(spending_twice, &twice);

    let fault_of_amount = TransactionFault::OutputTooLarge { output_index: 0 };
    let too_large = ValidityError::Transaction {
        position,
        fault: fault_of_amount,
    };
    let paying_too_much = |coin| spend(&[coin], &[MAX_MONEY_SATS + 1]);
    check_refusal(paying_too_much, &too_large);
}

#[test]
fn breaking_a_payment_of_a_coin_that_does_not_exist_gives_no_block_small_or_large() {
    let (from_nothing, outpoint) = spending_nothing();
    let position = 1;
    let missing = ValidityError::MissingInput { position, outpoint };
    check_refusal(|_coin| from_nothing.clone(), &missing);
}

#[test]
fn breaking_a_payment_above_what_it_spends_gives_no_block_small_or_large() {
    let fault = TransactionVerifyFault::OutputsExceedInputs {
        input_sats: COIN_SATS.unsigned_abs(),
        output_sats: COIN_SATS.unsigned_abs() + 1,
    };
    let position = 1;
    let above = ValidityError::Inputs { position, fault };
    check_refusal(|coin| spend(&[coin], &[COIN_SATS + 1]), &above);
}

/// The coinbase would claim more than the payments leave.
#[test]
fn breaking_a_fee_that_the_mempool_exaggerates_gives_no_block_small_or_large() {
    for payment_count in PAYMENT_COUNTS {
        let (mut node, [coin, _]) = node_with(payment_count);
        let generous = spend(&[coin], &[COIN_SATS - 50_000]);
        let txid = node.offer(&generous).unwrap();
        let mut entry = MempoolEntry::clone(&node.mempool.entries[&txid]);
        entry.fee = Sats::new(50_001);
        node.mempool.entries.insert(txid, Arc::new(entry));

        let field = EntryField::Fee;
        let expected = ValidityError::WrongEntry { position: 1, field };
        assert_eq!(refusal_of(&node), expected, "{payment_count}");
    }
}

/// Two rules broken: nodes look at each transaction alone before they look for its coins, and so name the second payment.
#[test]
fn neutral_the_rule_named_is_the_first_in_the_order_of_nodes_small_or_large() {
    for payment_count in PAYMENT_COUNTS {
        let (mut node, [coin, _]) = node_with(payment_count);
        let (from_nothing, _unknown) = spending_nothing();
        node.offer_unchecked(&from_nothing, HIGHEST_FEE);
        node.offer_unchecked(&spending_twice(coin), NEXT_FEE);

        let fault = TransactionFault::DuplicateInput { input_index: 1 };
        let expected = ValidityError::Transaction { position: 2, fault };
        assert_eq!(refusal_of(&node), expected, "{payment_count}");
    }
}
