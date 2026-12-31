// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every rule a template can break, broken by the least that breaks it, with the reason nodes give.

mod support;

use std::sync::Arc;

use bitcoin2050_block_template::units::{Sats, SigopCost};
use bitcoin2050_block_template::versionbits::Bip9Deployment;
use bitcoin2050_block_template::{
    AssemblerOptions, BlockTemplate, MempoolEntry, ScriptRunCounts, TemplateBuilder, TemplateChain,
    TemplateError, ValidityError,
};
use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderAncestry, NetworkParameters, RegtestTuning, UnixTimeSeconds,
};
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionOutput, Witness,
};
use bitcoin2050_script::{InputError, ScriptError};
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::check::TransactionFault;
use bitcoin2050_validation::verify::{InputRejection, TransactionVerifyFault};
use support::{
    COINBASE_VALUE_SATS, FEE_SATS, OP_TRUE, TestChain, TestNode, coinbase, commit_again, output_of,
    p2wsh, replace_transaction, spend,
};

/// The signature operations a block may hold in its scripts: 80,000 of cost, four each.
const LEGACY_SIGOP_LIMIT: usize = 20_000;
const OP_CHECKSIG: u8 = 0xac;
/// `OP_0 OP_IF OP_CHECKSIG OP_ENDIF OP_1`: a signature operation that never runs, but counts.
const UNEXECUTED_CHECKSIG: [u8; 5] = [0x00, 0x63, 0xac, 0x68, 0x51];
/// Below the final sequence: the lock time counts.
const LOCK_TIME_SEQUENCE: u32 = 0xffff_fffe;
/// A relative lock in time (BIP68), of one unit of 512 seconds.
const ONE_TIME_UNIT_SEQUENCE: u32 = (1 << 22) | 1;

/// A node with one transaction in its mempool, and the template of both.
fn node_and_template() -> (TestNode, BlockTemplate) {
    let mut node = TestNode::with_spendable_coinbases(2);
    node.offer_independent(1);
    let template = node.build();
    (node, template)
}

/// Asserts that `template` breaks the rule of `expected`, which nodes call `reason`.
fn assert_refused(
    node: &TestNode,
    template: &BlockTemplate,
    expected: &ValidityError,
    reason: &str,
) {
    let refusal = node.check(template).unwrap_err();

    assert_eq!(&refusal, expected);
    assert_eq!(refusal.reject_reason().as_deref(), Some(reason));
}

/// Changes the only transaction of `template`, and commits to it.
fn change_transaction(template: &mut BlockTemplate, change: impl FnOnce(&mut Transaction)) {
    let mut transaction = Transaction::clone(&template.transactions[0].transaction);
    change(&mut transaction);
    let mut entry = MempoolEntry::clone(&template.transactions[0]);
    replace_transaction(&mut entry, transaction);
    template.transactions[0] = Arc::new(entry);
    commit_again(template);
}

fn add_checksigs(template: &mut BlockTemplate, operation_count: usize) {
    template.coinbase.outputs.insert(
        0,
        TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![OP_CHECKSIG; operation_count].into(),
        },
    );
}

#[test]
fn passing_a_template_just_built_is_valid() {
    let (node, template) = node_and_template();

    let counts = ScriptRunCounts {
        run: 0,
        from_cache: 1,
    };
    assert_eq!(node.check(&template), Ok(counts));
}

#[test]
fn breaking_a_template_older_than_the_tip_is_refused() {
    let (mut node, template) = node_and_template();
    node.chain.mine(&[]);

    let reason = "inconclusive-not-best-prevblk";
    assert_refused(&node, &template, &ValidityError::NotOnTip, reason);
}

#[test]
fn breaking_more_than_a_million_bytes_without_witnesses_are_refused() {
    let (node, mut template) = node_and_template();
    template.coinbase.outputs[0].script_pubkey = vec![OP_TRUE; 1_000_000].into();

    assert_refused(
        &node,
        &template,
        &ValidityError::BlockLength,
        "bad-blk-length",
    );
}

#[test]
fn breaking_a_first_transaction_that_is_no_coinbase_is_refused() {
    let (node, mut template) = node_and_template();
    template.coinbase.inputs[0].previous_output = node.chain.coinbases[1];

    let expected = ValidityError::MissingCoinbase;
    assert_refused(&node, &template, &expected, "bad-cb-missing");
}

#[test]
fn breaking_a_second_coinbase_is_refused() {
    let (node, mut template) = node_and_template();
    let second = coinbase(template.height);
    change_transaction(&mut template, |transaction| *transaction = second);

    let expected = ValidityError::SecondCoinbase { position: 1 };
    assert_refused(&node, &template, &expected, "bad-cb-multiple");
}

/// Nodes look for a second coinbase before they check any transaction alone: with both faults, that is
/// the one they name, wherever the other is.
#[test]
fn breaking_a_second_coinbase_is_named_before_a_faulty_transaction() {
    let (node, template) = node_and_template();
    let mut second_coinbase = MempoolEntry::clone(&template.transactions[0]);
    let coinbase_again = coinbase(template.height);
    replace_transaction(&mut second_coinbase, coinbase_again);
    let second_coinbase = Arc::new(second_coinbase);

    let mut after_the_fault = template.clone();
    change_transaction(&mut after_the_fault, |transaction| {
        transaction.outputs[0].value = SerializedAmount(-1);
    });
    after_the_fault
        .transactions
        .push(Arc::clone(&second_coinbase));
    commit_again(&mut after_the_fault);
    let mut with_a_faulty_first = template;
    with_a_faulty_first.coinbase.outputs[0].value = SerializedAmount(-1);
    with_a_faulty_first.transactions.push(second_coinbase);
    commit_again(&mut with_a_faulty_first);

    let expected = ValidityError::SecondCoinbase { position: 2 };
    assert_refused(&node, &after_the_fault, &expected, "bad-cb-multiple");
    assert_refused(&node, &with_a_faulty_first, &expected, "bad-cb-multiple");
}

#[test]
fn breaking_a_transaction_without_outputs_is_refused() {
    let (node, mut template) = node_and_template();
    change_transaction(&mut template, |transaction| transaction.outputs.clear());

    let expected = ValidityError::Transaction {
        position: 1,
        fault: TransactionFault::NoOutputs,
    };
    assert_refused(&node, &template, &expected, "bad-txns-vout-empty");
}

#[test]
fn breaking_one_signature_operation_too_many_in_the_scripts_is_refused() {
    let (node, mut template) = node_and_template();
    add_checksigs(&mut template, LEGACY_SIGOP_LIMIT + 1);

    let expected = ValidityError::LegacySigopCount;
    assert_refused(&node, &template, &expected, "bad-blk-sigops");
}

/// The scripts of the block are at the limit; that of a coin it spends goes past it by one.
#[test]
fn breaking_one_signature_operation_too_many_in_a_spent_script_is_refused() {
    let (mut node, mut template) = node_and_template();
    let spent = node.chain.coinbases[0];
    let coin = node.chain.coins.get_mut(&spent).unwrap();
    coin.script_pubkey = p2wsh(&UNEXECUTED_CHECKSIG).into();
    change_transaction(&mut template, |transaction| {
        transaction.inputs[0].witness = Witness::from_items(vec![UNEXECUTED_CHECKSIG.to_vec()]);
    });
    let mut entry = MempoolEntry::clone(&template.transactions[0]);
    entry.sigop_cost = SigopCost::new(1);
    template.transactions[0] = Arc::new(entry);
    assert!(node.check(&template).is_ok());
    add_checksigs(&mut template, LEGACY_SIGOP_LIMIT);

    assert_refused(
        &node,
        &template,
        &ValidityError::SigopCost,
        "bad-blk-sigops",
    );
}

#[test]
fn breaking_a_wrong_difficulty_is_refused() {
    let (node, mut template) = node_and_template();
    template.header.bits -= 1;

    let refusal = node.check(&template).unwrap_err();

    assert!(matches!(refusal, ValidityError::Header(_)), "{refusal:?}");
    assert_eq!(refusal.reject_reason().as_deref(), Some("bad-diffbits"));
}

/// The median time past itself is too old; one second more is the earliest time the template names.
#[test]
fn breaking_a_time_before_the_earliest_is_refused() {
    let (node, mut template) = node_and_template();
    let earliest = u32::try_from(template.minimum_time.seconds()).unwrap();
    template.header.time = earliest;
    assert!(node.check(&template).is_ok());
    template.header.time = earliest - 1;

    let refusal = node.check(&template).unwrap_err();

    assert_eq!(refusal.reject_reason().as_deref(), Some("time-too-old"));
}

#[test]
fn breaking_a_lock_time_that_has_not_passed_is_refused() {
    let (node, mut template) = node_and_template();
    template.coinbase.lock_time = template.height.value();

    let expected = ValidityError::NonFinal { position: 0 };
    assert_refused(&node, &template, &expected, "bad-txns-nonfinal");
}

#[test]
fn breaking_a_coinbase_with_another_height_is_refused() {
    let (node, mut template) = node_and_template();
    template.coinbase.inputs[0].script_sig = vec![0x01, 0x05];

    let expected = ValidityError::CoinbaseHeight;
    assert_refused(&node, &template, &expected, "bad-cb-height");
}

#[test]
fn breaking_a_reserved_value_of_another_size_is_refused() {
    let (node, template) = node_and_template();
    for stack_items in [
        Vec::new(),
        vec![vec![0; 31]],
        vec![vec![0; 33]],
        vec![vec![0; 32], Vec::new()],
    ] {
        let mut damaged = template.clone();
        damaged.coinbase.inputs[0].witness = Witness::from_items(stack_items);

        let expected = ValidityError::WitnessNonceSize;
        assert_refused(&node, &damaged, &expected, "bad-witness-nonce-size");
    }
}

#[test]
fn breaking_a_commitment_that_does_not_match_the_witnesses_is_refused() {
    let (node, mut template) = node_and_template();
    let commitment = template.coinbase.outputs.last_mut().unwrap();
    commitment.script_pubkey[10] ^= 0x01;

    let expected = ValidityError::WitnessCommitment;
    assert_refused(&node, &template, &expected, "bad-witness-merkle-match");
}

#[test]
fn breaking_a_witness_nobody_commits_to_is_refused() {
    let (node, mut template) = node_and_template();
    template.coinbase.outputs.pop();
    template.coinbase.inputs[0].witness = Witness::default();

    let expected = ValidityError::UnexpectedWitness;
    assert_refused(&node, &template, &expected, "unexpected-witness");
}

/// On a chain whose rules begin later, a block of today is judged by those of today: its coinbase does not start with its height, an output
/// that looks like a commitment is an output, and a witness has nothing to be committed by. From their heights on, both rules hold.
#[test]
fn neutral_rules_that_begin_later_refuse_nothing_before() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let mut template = node.build();
    let next_height = BlockHeight::new(node.chain.tip().height + 1);
    let begins_at = |height: BlockHeight| -> &'static NetworkParameters {
        Box::leak(Box::new(NetworkParameters::of_tuned_regtest(
            &RegtestTuning {
                bip34_height: height,
                segwit_height: height,
                ..RegtestTuning::default()
            },
        )))
    };
    let witness = std::mem::take(&mut template.coinbase.inputs[0].witness);
    template.coinbase.inputs[0].script_sig = vec![0x01, 0x05];

    node.chain.network = begins_at(BlockHeight::new(next_height.value() + 1));
    assert!(node.check(&template).is_ok());
    assert!(!node.build().coinbase.has_witness());
    let mut with_a_witness = template.clone();
    with_a_witness.coinbase.inputs[0].witness = witness;
    let refusal = ValidityError::UnexpectedWitness;
    assert_refused(&node, &with_a_witness, &refusal, "unexpected-witness");

    node.chain.network = begins_at(next_height);
    assert_refused(
        &node,
        &template,
        &ValidityError::CoinbaseHeight,
        "bad-cb-height",
    );
}

/// The size of the block of `template` without its witnesses, the header and the number of
/// transactions included.
fn base_size_of(template: &BlockTemplate) -> usize {
    let size_of = |transaction: &Transaction| {
        transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness)
    };
    let transactions = template.transactions.iter();
    let others: usize = transactions.map(|entry| size_of(&entry.transaction)).sum();
    80 + 1 + size_of(&template.coinbase) + others
}

/// Fills the first output of the coinbase until the block has `wanted_bytes` without its witnesses.
fn fill_to_base_size(template: &mut BlockTemplate, wanted_bytes: usize) {
    // Long enough for the size of the script to take the bytes it takes in the end.
    template.coinbase.outputs[0].script_pubkey = vec![OP_TRUE; 900_000].into();
    let missing_bytes = wanted_bytes - base_size_of(template);
    let script = &mut template.coinbase.outputs[0].script_pubkey;
    *script = vec![OP_TRUE; script.len() + missing_bytes].into();
    assert_eq!(base_size_of(template), wanted_bytes);
}

/// The limit itself is no fault, but the witnesses then weigh too much; one byte more is refused
/// first.
#[test]
fn inverse_exactly_a_million_bytes_without_witnesses_pass_that_rule() {
    let (node, mut template) = node_and_template();

    fill_to_base_size(&mut template, 1_000_000);
    assert_refused(&node, &template, &ValidityError::Weight, "bad-blk-weight");

    fill_to_base_size(&mut template, 1_000_001);
    let one_byte_more = ValidityError::BlockLength;
    assert_refused(&node, &template, &one_byte_more, "bad-blk-length");
}

/// Four transactions with five bytes of witness each, and a coinbase with thirty-six: the block weighs
/// what a block may, to the unit.
#[test]
fn passing_a_block_of_exactly_the_largest_weight_is_valid() {
    let mut node = TestNode::with_spendable_coinbases(4);
    node.offer_independent(4);
    let mut template = node.build();
    let witness_bytes = 4 * 5 + 36;
    let largest_base_size = (4_000_000 - witness_bytes) / 4;

    fill_to_base_size(&mut template, largest_base_size);
    assert!(node.check(&template).is_ok());

    fill_to_base_size(&mut template, largest_base_size + 1);
    assert_refused(&node, &template, &ValidityError::Weight, "bad-blk-weight");
}

/// Outputs after the commitment that only look like one: as long but starting otherwise, or starting
/// as one but a byte too short (BIP141).
#[test]
fn neutral_an_output_that_only_resembles_a_commitment_is_none() {
    let (node, template) = node_and_template();
    let commitment = template.coinbase.outputs.last().unwrap();
    let mut starting_otherwise = commitment.clone();
    starting_otherwise.script_pubkey[5] ^= 0x01;
    let mut too_short = commitment.clone();
    too_short.script_pubkey = too_short.script_pubkey[..37].into();

    for resembling in [starting_otherwise, too_short] {
        let mut with_one_more = template.clone();
        with_one_more.coinbase.outputs.push(resembling);
        assert!(node.check(&with_one_more).is_ok());
    }
}

/// One byte of witness for each unit the block may weigh.
#[test]
fn breaking_a_weight_above_the_limit_is_refused() {
    let (node, mut template) = node_and_template();
    let too_many_bytes = usize::try_from(MAX_BLOCK_WEIGHT_UNITS).unwrap();
    change_transaction(&mut template, |transaction| {
        transaction.inputs[0].witness = Witness::from_items(vec![vec![0; too_many_bytes]]);
    });

    assert_refused(&node, &template, &ValidityError::Weight, "bad-blk-weight");
}

/// Regtest applies BIP30 to every block.
#[test]
fn breaking_an_output_already_unspent_is_refused() {
    let (mut node, template) = node_and_template();
    let created = output_of(&template.transactions[0].transaction, 0);
    let coin = Coin {
        height: 1,
        is_coinbase: false,
        amount_sats: 1,
        script_pubkey: Vec::new().into(),
    };
    node.chain.coins.insert(created, coin);

    let expected = ValidityError::Bip30 { position: 1 };
    assert_refused(&node, &template, &expected, "bad-txns-BIP30");
}

#[test]
fn breaking_a_coin_spent_twice_is_refused() {
    let (node, mut template) = node_and_template();
    let outpoint = node.chain.coinbases[0];
    let mut second = Transaction::clone(&template.transactions[0].transaction);
    second.lock_time = 1;
    let mut entry = MempoolEntry::clone(&template.transactions[0]);
    replace_transaction(&mut entry, second);
    template.transactions.push(Arc::new(entry));
    commit_again(&mut template);

    let expected = ValidityError::MissingInput {
        position: 2,
        outpoint,
    };
    let reason = "bad-txns-inputs-missingorspent";
    assert_refused(&node, &template, &expected, reason);
}

/// An output that nobody can spend never becomes a coin, for the next transactions either.
#[test]
fn breaking_an_unspendable_output_of_the_block_is_no_coin() {
    const OP_RETURN: u8 = 0x6a;
    let mut node = TestNode::with_spendable_coinbases(1);
    let coinbase = node.chain.coinbases[0];
    let mut parent = spend(&[coinbase], &[COINBASE_VALUE_SATS - 1_000, 500]);
    parent.outputs[1].script_pubkey = vec![OP_RETURN].into();
    node.offer(&parent).unwrap();
    let mut template = node.build();
    let mut entry = MempoolEntry::clone(&template.transactions[0]);
    replace_transaction(&mut entry, spend(&[output_of(&parent, 1)], &[400]));
    template.transactions.push(Arc::new(entry));
    commit_again(&mut template);

    let expected = ValidityError::MissingInput {
        position: 2,
        outpoint: output_of(&parent, 1),
    };
    let reason = "bad-txns-inputs-missingorspent";
    assert_refused(&node, &template, &expected, reason);
}

#[test]
fn breaking_a_child_before_its_parent_is_refused() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let parent = spend(&[node.chain.coinbases[0]], &[COINBASE_VALUE_SATS - 100]);
    let child = spend(&[output_of(&parent, 0)], &[COINBASE_VALUE_SATS - 1_100]);
    node.offer(&parent).unwrap();
    node.offer(&child).unwrap();
    let mut template = node.build();
    template.transactions.swap(0, 1);
    commit_again(&mut template);

    let expected = ValidityError::MissingInput {
        position: 1,
        outpoint: output_of(&parent, 0),
    };
    let reason = "bad-txns-inputs-missingorspent";
    assert_refused(&node, &template, &expected, reason);
}

/// The coinbase of the third block of a node whose first two can be spent: one block too young.
#[test]
fn breaking_a_coinbase_spent_one_block_too_soon_is_refused() {
    let (node, mut template) = node_and_template();
    let too_young = node.chain.coinbases[2];
    change_transaction(&mut template, |transaction| {
        transaction.inputs[0].previous_output = too_young;
    });

    let expected = ValidityError::Inputs {
        position: 1,
        fault: TransactionVerifyFault::PrematureCoinbaseSpend {
            input_index: 0,
            depth_blocks: 99,
        },
    };
    let reason = "bad-txns-premature-spend-of-coinbase";
    assert_refused(&node, &template, &expected, reason);
}

#[test]
fn breaking_outputs_worth_one_satoshi_more_than_the_inputs_are_refused() {
    let (node, mut template) = node_and_template();
    change_transaction(&mut template, |transaction| {
        transaction.outputs[0].value = SerializedAmount(COINBASE_VALUE_SATS + 1);
    });

    let expected = ValidityError::Inputs {
        position: 1,
        fault: TransactionVerifyFault::OutputsExceedInputs {
            input_sats: 5_000_000_000,
            output_sats: 5_000_000_001,
        },
    };
    assert_refused(&node, &template, &expected, "bad-txns-in-belowout");
}

/// The coin of block 1 waits 101 blocks: it can be spent in block 102, not in block 101.
#[test]
fn breaking_a_relative_lock_in_blocks_is_kept_to_the_block() {
    let (node, mut template) = node_and_template();
    let depth_blocks = template.height.value() - 1;
    change_transaction(&mut template, |transaction| {
        transaction.inputs[0].sequence = depth_blocks;
    });
    assert!(node.check(&template).is_ok());
    change_transaction(&mut template, |transaction| {
        transaction.inputs[0].sequence = depth_blocks + 1;
    });

    let expected = ValidityError::Inputs {
        position: 1,
        fault: TransactionVerifyFault::SequenceLocked {
            last_locked_height: i64::from(template.height.value()),
            last_locked_time: -1,
        },
    };
    assert_refused(&node, &template, &expected, "bad-txns-nonfinal");
}

/// The coin of a transaction of the same block, with a lock of 512 seconds.
#[test]
fn breaking_a_relative_lock_in_time_holds_inside_one_block() {
    let mut node = TestNode::with_spendable_coinbases(1);
    let parent = spend(&[node.chain.coinbases[0]], &[COINBASE_VALUE_SATS - 100]);
    let mut child = spend(&[output_of(&parent, 0)], &[COINBASE_VALUE_SATS - 1_100]);
    child.inputs[0].sequence = ONE_TIME_UNIT_SEQUENCE;
    node.offer(&parent).unwrap();
    node.offer(&child).unwrap();

    let refusal = node.try_build(AssemblerOptions::DEFAULT).unwrap_err();

    let TemplateError::Invalid(ValidityError::Inputs { position, fault }) = refusal else {
        panic!("{refusal:?}");
    };
    let median_time_past = i64::from(node.chain.headers[node.chain.headers.len() - 6].time);
    let expected = TransactionVerifyFault::SequenceLocked {
        last_locked_height: -1,
        last_locked_time: median_time_past + 512 - 1,
    };
    assert_eq!((position, fault), (2, expected));
}

/// Not the script the coin asks for.
#[test]
fn breaking_a_script_that_fails_is_refused_with_its_input() {
    let (node, mut template) = node_and_template();
    change_transaction(&mut template, |transaction| {
        transaction.inputs[0].witness = Witness::from_items(vec![vec![0x52]]);
    });

    let expected = ValidityError::Scripts {
        position: 1,
        rejection: InputRejection {
            input_index: 0,
            error: InputError::Script(ScriptError::WitnessProgramMismatch),
        },
    };
    let reason = "block-script-verify-flag-failed";
    assert_refused(&node, &template, &expected, reason);
}

#[test]
fn breaking_a_coinbase_claiming_one_satoshi_too_many_is_refused() {
    let (node, mut template) = node_and_template();
    let allowed = template.coinbase_value;
    template.coinbase.outputs[0].value.0 += 1;

    let expected = ValidityError::CoinbaseAmount {
        claimed: Sats::new(allowed.value() + 1),
        allowed,
    };
    assert_refused(&node, &template, &expected, "bad-cb-amount");
}

/// A node that has lost the headers of its chain cannot judge, and says so.
#[test]
fn breaking_a_chain_without_its_headers_gives_no_verdict() {
    let (mut node, _template) = node_and_template();
    node.chain.first_known_height = node.chain.tip_height();

    let refusal = node.try_build(AssemblerOptions::DEFAULT).unwrap_err();

    assert_eq!(refusal, TemplateError::ChainContext);
    assert_eq!(ValidityError::ChainContext.reject_reason(), None);
}

/// A chain that has its headers, and does not say the median of their times.
struct WithoutMedianTimes<'chain>(&'chain TestChain);

impl HeaderAncestry for WithoutMedianTimes<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        self.0.header_at(height)
    }
}

impl TemplateChain for WithoutMedianTimes<'_> {
    fn network(&self) -> &'static NetworkParameters {
        self.0.network()
    }

    fn deployments(&self) -> &'static [Bip9Deployment] {
        self.0.deployments()
    }

    fn tip(&self) -> ChainTip {
        self.0.tip()
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        self.0.version_at(height)
    }

    fn unspent_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
        self.0.unspent_coin(outpoint)
    }

    fn median_time_past_at(&self, _height: BlockHeight) -> Option<UnixTimeSeconds> {
        None
    }
}

/// A coinbase locked until the time of the last block: later than the median, sooner than its own block. When the chain does
/// not say the median, the template is not taken on the time of its own block.
#[test]
fn breaking_a_chain_without_its_median_time_gives_no_verdict() {
    let node = TestNode::with_spendable_coinbases(1);
    let mut template = node.build();
    template.coinbase.lock_time = node.chain.headers.last().unwrap().time;
    assert_eq!(
        node.check(&template),
        Err(ValidityError::NonFinal { position: 0 })
    );

    let chain = WithoutMedianTimes(&node.chain);
    let builder = TemplateBuilder::new(&chain, &node.verifier, &node.mempool.script_cache);
    let verdict = builder.check(&template, node.chain.now());

    assert_eq!(verdict, Err(ValidityError::ChainContext));
}

#[test]
fn neutral_scripts_at_the_limit_of_signature_operations_pass() {
    let (node, mut template) = node_and_template();
    add_checksigs(&mut template, LEGACY_SIGOP_LIMIT);

    assert!(node.check(&template).is_ok());
}

/// Fees left to nobody: a miner may claim less than it can.
#[test]
fn neutral_a_coinbase_that_claims_less_is_valid() {
    let (node, mut template) = node_and_template();
    template.coinbase.outputs[0].value.0 -= FEE_SATS + 1;

    assert!(node.check(&template).is_ok());
}

#[test]
fn inverse_a_damaged_template_is_valid_again_once_repaired() {
    let (node, template) = node_and_template();
    let mut damaged = template.clone();
    damaged.coinbase.inputs[0].script_sig[1] ^= 0x01;
    assert_eq!(node.check(&damaged), Err(ValidityError::CoinbaseHeight));
    damaged.coinbase.inputs[0].script_sig[1] ^= 0x01;

    assert_eq!(damaged, template);
    assert!(node.check(&damaged).is_ok());
}

/// The scripts of a block run beside its other rules: when both are broken, the other one is named.
#[test]
fn derived_a_broken_amount_is_named_before_a_failing_script() {
    let (node, mut template) = node_and_template();
    change_transaction(&mut template, |transaction| {
        transaction.inputs[0].witness = Witness::from_items(vec![vec![0x52]]);
    });
    template.coinbase.outputs[0].value.0 += 1;

    let refusal = node.check(&template).unwrap_err();

    assert_eq!(refusal.reject_reason().as_deref(), Some("bad-cb-amount"));
}

/// Every refusal says what is wrong in words, and where.
#[test]
fn derived_a_refusal_reads_as_a_sentence() {
    let outpoint = OutPoint {
        output_index: 7,
        ..OutPoint::NULL
    };
    let missing = ValidityError::MissingInput {
        position: 3,
        outpoint,
    };
    let amount = ValidityError::CoinbaseAmount {
        claimed: Sats::new(11),
        allowed: Sats::new(10),
    };
    let zeros = "0".repeat(64);

    assert_eq!(
        missing.to_string(),
        format!("transaction 3 spends {zeros}:7, which is not unspent")
    );
    assert_eq!(
        TemplateError::Invalid(amount).to_string(),
        "invalid template: the coinbase claims 11 sat, not 10 sat at most"
    );
}

/// The reward of a block can be spent a hundred blocks later: least of all by a transaction of the same block.
#[test]
fn breaking_the_coinbase_of_the_block_is_not_spent_in_the_block() {
    let (node, mut template) = node_and_template();
    // Without a commitment nor a witness: with them, the coinbase would commit to what spends it.
    template.coinbase.outputs.truncate(1);
    template.coinbase.inputs[0].witness = Witness::default();
    let mut spending = Transaction::clone(&template.transactions[0].transaction);
    spending.inputs[0].previous_output = output_of(&template.coinbase, 0);
    spending.inputs[0].witness = Witness::default();
    let mut entry = MempoolEntry::clone(&template.transactions[0]);
    replace_transaction(&mut entry, spending);
    template.transactions[0] = Arc::new(entry);

    let expected = ValidityError::Inputs {
        position: 1,
        fault: TransactionVerifyFault::PrematureCoinbaseSpend {
            input_index: 0,
            depth_blocks: 0,
        },
    };
    assert_refused(
        &node,
        &template,
        &expected,
        "bad-txns-premature-spend-of-coinbase",
    );
}

/// BIP30 looks at every output of every transaction, the coinbase included.
#[test]
fn breaking_any_output_already_unspent_is_refused() {
    let mut node = TestNode::with_spendable_coinbases(2);
    let two_outputs = spend(
        &[node.chain.coinbases[0]],
        &[1_000, COINBASE_VALUE_SATS - 2_000],
    );
    node.offer(&two_outputs).unwrap();
    let template = node.build();
    let already_there = Coin {
        height: 1,
        is_coinbase: false,
        amount_sats: 1,
        script_pubkey: Vec::new().into(),
    };

    for (outpoint, position) in [
        (output_of(&template.coinbase, 0), 0),
        (output_of(&two_outputs, 0), 1),
        (output_of(&two_outputs, 1), 1),
    ] {
        node.chain.coins.insert(outpoint, already_there.clone());
        let expected = ValidityError::Bip30 { position };
        assert_refused(&node, &template, &expected, "bad-txns-BIP30");
        node.chain.coins.remove(&outpoint);
    }
    assert!(node.check(&template).is_ok());
}

/// A lock in time is compared with the median time past of the parent (BIP113), long before the time of the block.
#[test]
fn breaking_a_lock_in_time_waits_for_the_median_time() {
    let (node, template) = node_and_template();
    let median = node.chain.headers[node.chain.headers.len() - 6].time;
    assert!(template.header.time > median + 1_000);
    let locked_until = |time: u32| {
        let mut locked = template.clone();
        change_transaction(&mut locked, |transaction| {
            transaction.inputs[0].sequence = LOCK_TIME_SEQUENCE;
            transaction.lock_time = time;
        });
        locked
    };

    assert!(node.check(&locked_until(median - 1)).is_ok());
    let expected = ValidityError::NonFinal { position: 1 };
    assert_refused(&node, &locked_until(median), &expected, "bad-txns-nonfinal");
}
