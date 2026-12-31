// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A reward shared between many addresses, in a block that has no room to spare.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]

mod support;

use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
use bitcoin2050_block_template::units::{Sats, SigopCost, WeightUnits};
use bitcoin2050_block_template::{
    AssemblerOptions, BlockTemplate, Payout, PayoutError, ValidityError,
};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::{SerializedAmount, TransactionEncoding, TransactionOutput};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_validation::check::TransactionFault;
use support::{COINBASE_VALUE_SATS, FEE_SATS, TestNode, spend};

const OP_CHECKMULTISIG: u8 = 0xae;

/// The script of an address in `bc1q`.
fn key_hash(number: u8) -> Vec<u8> {
    [&[0x00, 0x14][..], &[number; 20]].concat()
}

/// The script of an address in `1`: one signature operation.
fn legacy_key_hash(number: u8) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], &[number; 20], &[0x88, 0xac]].concat()
}

/// The reward of `template` in equal shares, the first one with what is left of the division.
fn shares(template: &BlockTemplate, scripts: &[Vec<u8>]) -> Vec<Payout> {
    let reward = template.coinbase_value.value();
    let count = u64::try_from(scripts.len()).unwrap();
    let mut payouts = Vec::new();
    for script in scripts {
        let rest = if payouts.is_empty() {
            reward % count
        } else {
            0
        };
        payouts.push(Payout {
            script: script.clone(),
            amount: Sats::new(reward / count + rest),
        });
    }
    payouts
}

/// Offers a transaction of an unspent coinbase, with one output more, of `script`.
fn offer_with_output(node: &mut TestNode, coinbase_index: usize, script: Vec<u8>) {
    let coinbase = node.chain.coinbases[coinbase_index];
    let mut transaction = spend(&[coinbase], &[COINBASE_VALUE_SATS - FEE_SATS]);
    transaction.outputs.push(TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: script.into(),
    });
    node.offer(&transaction).unwrap();
}

/// A node whose transactions fill a block: nine of 400,000 units, then small ones for what is left.
fn node_with_a_full_block() -> TestNode {
    const HEAVY_COUNT: usize = 9;
    const LIGHT_COUNT: usize = 60;
    let mut node = TestNode::with_spendable_coinbases(HEAVY_COUNT + LIGHT_COUNT);
    for index in 0..HEAVY_COUNT {
        offer_with_output(&mut node, index, vec![0x6a; 99_800]);
    }
    for index in HEAVY_COUNT..HEAVY_COUNT + LIGHT_COUNT {
        offer_with_output(&mut node, index, vec![0x6a; 1_500]);
    }
    node
}

#[test]
fn passing_a_reward_shared_between_three_is_a_valid_block() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let mut template = node.build();
    let scripts = [key_hash(1), key_hash(2), legacy_key_hash(3)];
    let payouts = shares(&template, &scripts);

    template.pay(&payouts).unwrap();

    node.check(&template).unwrap();
    let outputs = &template.coinbase.outputs;
    assert_eq!(outputs.len(), scripts.len() + 1);
    for (output, script) in outputs.iter().zip(&scripts) {
        assert_eq!(output.script_pubkey.as_ref(), script.as_slice());
    }
    let commitment = outputs.last().unwrap();
    assert_eq!(
        commitment.script_pubkey.as_ref(),
        template.witness_commitment_script
    );
}

/// Room nobody asked for, in a block that has plenty.
#[test]
fn neutral_two_hundred_payouts_fit_without_asking_in_a_block_that_is_not_full() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let mut template = node.build();
    let scripts: Vec<Vec<u8>> = (0..200).map(legacy_key_hash).collect();

    template.pay(&shares(&template, &scripts)).unwrap();

    node.check(&template).unwrap();
}

/// The room kept by default is that of a coinbase of sixty outputs at the most.
#[test]
fn breaking_two_hundred_payouts_in_a_full_block_need_room_asked_for() {
    let node = node_with_a_full_block();
    let scripts: Vec<Vec<u8>> = (0..200).map(key_hash).collect();

    let mut without_room = node.build();
    let as_it_was = without_room.clone();
    let payouts = shares(&without_room, &scripts);
    let refusal = without_room.pay(&payouts).unwrap_err();
    let PayoutError::TooHeavy { weight } = refusal else {
        unreachable!("{refusal}");
    };
    assert!(weight > WeightUnits::new(4_000_000));
    assert_eq!(without_room, as_it_was);

    let options = AssemblerOptions::DEFAULT.with_room_for(&scripts);
    let mut with_room = node.try_build(options).unwrap().template;
    with_room.pay(&shares(&with_room, &scripts)).unwrap();
    node.check(&with_room).unwrap();
}

/// A block full of signature operations has no place for those of two hundred addresses in `1`.
#[test]
fn breaking_signature_operations_of_payouts_need_room_asked_for() {
    let mut node = TestNode::with_spendable_coinbases(2);
    offer_with_output(&mut node, 0, vec![OP_CHECKMULTISIG; 990]);
    let scripts: Vec<Vec<u8>> = (0..201).map(legacy_key_hash).collect();

    let mut without_room = node.build();
    let payouts = shares(&without_room, &scripts);
    assert_eq!(
        without_room.pay(&payouts),
        Err(PayoutError::TooManySigops {
            cost: SigopCost::new((990 * 20 + 201) * 4)
        })
    );

    let options = AssemblerOptions::DEFAULT.with_room_for(&scripts);
    let mut with_room = node.try_build(options).unwrap().template;
    with_room.pay(&shares(&with_room, &scripts)).unwrap();
    node.check(&with_room).unwrap();
}

/// One satoshi above is an invalid block, one below is lost.
#[test]
fn breaking_shares_that_are_not_the_reward_are_refused() {
    let node = TestNode::with_spendable_coinbases(1);
    let mut template = node.build();
    let as_it_was = template.clone();
    let reward = template.coinbase_value;
    for shared in [reward.value() - 1, reward.value() + 1, u64::MAX] {
        let shared = Sats::new(shared);
        let payout = Payout {
            script: key_hash(1),
            amount: shared,
        };
        assert_eq!(
            template.pay(&[payout]),
            Err(PayoutError::NotTheReward { shared, reward })
        );
    }
    let shared = Sats::ZERO;
    assert_eq!(
        template.pay(&[]),
        Err(PayoutError::NotTheReward { shared, reward })
    );
    assert_eq!(template, as_it_was);
}

#[test]
fn neutral_room_for_nobody_is_nearly_the_room_there_was() {
    let nobody: [&[u8]; 0] = [];
    let options = AssemblerOptions::DEFAULT.with_room_for(nobody);
    let added = options.reserved_weight.value() - AssemblerOptions::DEFAULT.reserved_weight.value();
    assert!(added <= 40, "{added}");
    assert_eq!(
        options.coinbase_sigops_reserved,
        AssemblerOptions::DEFAULT.coinbase_sigops_reserved
    );
}

/// Paying the whole reward to the script that the template pays already gives the same block.
#[test]
fn inverse_one_share_is_the_template_as_it_was_built() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let mut template = node.build();
    let as_it_was = template.clone();
    let script = template.coinbase.outputs[0].script_pubkey.to_vec();
    template.pay(&shares(&as_it_was, &[script])).unwrap();
    assert_eq!(template.to_block(), as_it_was.to_block());
}

#[test]
fn derived_each_refusal_says_what_to_do() {
    let texts = [
        PayoutError::NotTheReward {
            shared: Sats::new(1),
            reward: Sats::new(2),
        },
        PayoutError::Coinbase {
            fault: TransactionFault::CoinbaseScriptSize { size_bytes: 103 },
        },
        PayoutError::CoinbaseHeight,
        PayoutError::TooHeavy {
            weight: WeightUnits::new(4_002_360),
        },
        PayoutError::TooManySigops {
            cost: SigopCost::new(80_004),
        },
    ]
    .map(|error| error.to_string());
    assert_eq!(
        texts,
        [
            "the shares add up to 1 sat, and the reward is 2 sat",
            "no block can hold this coinbase: the script of the coinbase has 103 bytes (bad-cb-length)",
            "the script of the coinbase does not start with the height of the block: add your bytes after it",
            "the block would weigh 4002360 units, and 4000000 are allowed: build it with \
             `AssemblerOptions::with_room_for` these scripts",
            "the signature operations of the block would cost 80004, and 80000 are allowed: build it with \
             `AssemblerOptions::with_room_for` these scripts",
        ]
    );
}

/// Milliseconds in place of seconds, the usual mistake.
#[test]
fn derived_a_clock_in_milliseconds_is_named() {
    let node = TestNode::with_spendable_coinbases(1);
    let request = bitcoin2050_block_template::TemplateRequest {
        now: UnixTimeSeconds::new(1_800_000_000_000),
        coinbase_output_script: &[0x51],
        options: AssemblerOptions::DEFAULT,
    };
    let error = node.builder().build(&node.mempool, &request).unwrap_err();
    assert_eq!(
        error.to_string(),
        "the clock says 1800000000000, which no header can hold: it is read in seconds since 1970, \
         not in milliseconds"
    );
}

/// The rules given are those the next block is checked under: a script remembered under them is not run again, and
/// under fewer it is. On regtest every rule is there from the start.
#[test]
fn derived_the_rules_given_are_those_of_the_next_block() {
    let mut node = TestNode::with_spendable_coinbases(1);
    node.offer_independent(1);
    let template = node.build();
    let wtxid = template.transactions[0].identifiers.wtxid;
    let rules = node.builder().script_rules().unwrap();
    assert_eq!(rules, ScriptFlags::POST_TAPROOT);

    for (remembered_under, scripts_run) in [(rules, 0), (ScriptFlags::NONE, 1)] {
        node.mempool.script_cache = ScriptExecutionCache::new();
        node.mempool.script_cache.insert(wtxid, remembered_under);
        assert_eq!(node.check(&template).unwrap().run, scripts_run);
    }
}

/// The script of an address in `bc1p`, the longest kind.
fn taproot(number: u8) -> Vec<u8> {
    [&[0x51, 0x20][..], &[number; 32]].concat()
}

/// A block whose transactions leave nothing but the 8,000 units kept, at a height that takes three bytes, as those of
/// mainnet since 65,536 do, and with more transactions than one byte can count.
fn node_with_a_block_full_to_the_unit() -> TestNode {
    const HEAVY_COUNT: usize = 9;
    /// Each weighs one unit more than a multiple of four, for its witness: that many leave nothing at the end.
    const LIGHT_COUNT: usize = 261;
    /// The most a selection takes, which stays below 4,000,000, less what it keeps.
    const ROOM: u64 = 3_999_999 - 8_000;
    let mut node = TestNode::with_spendable_coinbases(70_000);
    for index in 0..HEAVY_COUNT {
        offer_with_output(&mut node, index, vec![0x6a; 99_800]);
    }
    for index in HEAVY_COUNT..HEAVY_COUNT + LIGHT_COUNT {
        offer_with_output(&mut node, index, vec![0x6a; 200]);
    }
    let last = HEAVY_COUNT + LIGHT_COUNT;
    let taken: u64 = node
        .mempool
        .entries
        .values()
        .map(|entry| entry.weight.value())
        .sum();
    let without_script = spend(&[node.chain.coinbases[last]], &[1]).weight_units();
    // An amount of eight bytes, and three for the length of the script.
    let script_bytes = (ROOM - taken - without_script) / 4 - (8 + 3);
    offer_with_output(
        &mut node,
        last,
        vec![0x6a; usize::try_from(script_bytes).unwrap()],
    );
    node
}

/// The room of a full block, as the README gives it: 42 addresses in `bc1p`, 58 in `bc1q`, 53 in `1`, and not one more.
#[test]
fn passing_a_full_block_has_room_for_as_many_addresses_as_promised() {
    let node = node_with_a_block_full_to_the_unit();
    let template = node.build();
    assert_eq!(template.selection_weight, WeightUnits::new(3_999_999));

    let script_of = |kind: &str, number: u8| match kind {
        "bc1p" => taproot(number),
        "bc1q" => key_hash(number),
        _ => legacy_key_hash(number),
    };
    for (kind, most) in [("bc1p", 42), ("bc1q", 58), ("1", 53)] {
        let mut paying = template.clone();
        let scripts: Vec<Vec<u8>> = (0..most).map(|number| script_of(kind, number)).collect();
        assert_eq!(paying.pay(&shares(&template, &scripts)), Ok(()));
        assert!(node.check(&paying).is_ok());

        let one_more: Vec<Vec<u8>> = (0..=most).map(|number| script_of(kind, number)).collect();
        let refusal = paying.pay(&shares(&template, &one_more)).unwrap_err();
        assert!(matches!(refusal, PayoutError::TooHeavy { .. }), "{refusal}");
    }
}

/// Around the largest weight, byte by byte: what `pay` accepts is a valid block, and what it refuses is not.
#[test]
fn breaking_a_payout_is_refused_from_the_first_byte_too_many() {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(2);
    let built = node.build();
    let mut heaviest = built.clone();
    let mut refused = built.clone();
    let paying_script_of = |script_bytes: usize| Payout {
        script: vec![support::OP_TRUE; script_bytes],
        amount: built.coinbase_value,
    };
    let largest = (999_500..999_700)
        .rev()
        .find(|script_bytes| heaviest.pay(&[paying_script_of(*script_bytes)]).is_ok())
        .unwrap();

    assert!(node.check(&heaviest).is_ok());
    let refusal = refused.pay(&[paying_script_of(largest + 1)]);
    refused.coinbase.outputs[0].script_pubkey = vec![support::OP_TRUE; largest + 1].into();

    let PayoutError::TooHeavy { weight } = refusal.unwrap_err() else {
        unreachable!("only the weight changed");
    };
    assert!(
        (4_000_001..=4_000_004).contains(&weight.value()),
        "{weight:?}"
    );
    let judged = node.check(&refused).unwrap_err();
    assert!(
        matches!(judged, ValidityError::Weight | ValidityError::BlockLength),
        "{judged}"
    );
}

/// A script completed past a hundred bytes, or written over its height: no block can hold it.
#[test]
fn breaking_a_coinbase_no_block_can_hold_is_refused_when_it_is_paid() {
    let node = TestNode::with_spendable_coinbases(1);
    let template = node.build();
    let payouts = shares(&template, &[taproot(1)]);
    let height_bytes = template.coinbase.inputs[0].script_sig.len();
    let mut at_the_limit = template.clone();
    let mut too_long = template.clone();
    let mut without_height = template.clone();
    let signature = vec![0x01; 100 - height_bytes];
    at_the_limit.coinbase.inputs[0]
        .script_sig
        .extend(&signature);
    too_long.coinbase.inputs[0].script_sig.extend(&signature);
    too_long.coinbase.inputs[0].script_sig.push(0x01);
    without_height.coinbase.inputs[0].script_sig = b"/my-pool/".to_vec();

    assert_eq!(at_the_limit.pay(&payouts), Ok(()));
    assert!(node.check(&at_the_limit).is_ok());
    let fault = TransactionFault::CoinbaseScriptSize { size_bytes: 101 };
    assert_eq!(too_long.pay(&payouts), Err(PayoutError::Coinbase { fault }));
    assert_eq!(
        node.check(&too_long),
        Err(ValidityError::Transaction { position: 0, fault })
    );
    assert_eq!(
        without_height.pay(&payouts),
        Err(PayoutError::CoinbaseHeight)
    );
    assert_eq!(
        node.check(&without_height),
        Err(ValidityError::CoinbaseHeight)
    );
}

/// From 253 transactions on, their number takes three bytes in a block instead of one. The heaviest payout accepted is
/// weighed here by the bytes of the block itself (BIP141): one byte more in its script, four units, would not fit.
#[test]
fn derived_the_number_of_transactions_weighs_what_it_takes_in_the_block() {
    const HEAVIEST_BLOCK: usize = 4_000_000;
    const UNITS_OF_A_SCRIPT_BYTE: usize = 4;
    for other_count in [251, 252] {
        let mut node = TestNode::with_spendable_coinbases(other_count);
        node.offer_independent(other_count);
        let built = node.build();
        assert_eq!(built.transactions.len(), other_count);
        let pay_script_of = |script_bytes: usize| {
            let script = vec![support::OP_TRUE; script_bytes];
            let amount = built.coinbase_value;
            let mut paying = built.clone();
            paying.pay(&[Payout { script, amount }]).map(|()| paying)
        };
        let (mut accepted, mut refused) = (900_000, 1_000_000);
        while refused - accepted > 1 {
            let middle = usize::midpoint(accepted, refused);
            if pay_script_of(middle).is_ok() {
                accepted = middle;
            } else {
                refused = middle;
            }
        }
        let heaviest = pay_script_of(accepted).unwrap();

        let block = heaviest.to_block();
        let base_bytes = block.encode(TransactionEncoding::WithoutWitness).len();
        let weight_units = 3 * base_bytes + block.encode(TransactionEncoding::WithWitness).len();

        assert!(weight_units <= HEAVIEST_BLOCK, "{weight_units}");
        assert!(
            weight_units + UNITS_OF_A_SCRIPT_BYTE > HEAVIEST_BLOCK,
            "{weight_units}"
        );
        assert!(node.check(&heaviest).is_ok());
    }
}
