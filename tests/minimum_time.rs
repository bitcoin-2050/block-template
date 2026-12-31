// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The earliest time a miner may write, block by block of a period.

use bitcoin2050_block_template::{TemplateError, minimum_time_after};
use bitcoin2050_consensus::{AncestorHeader, BlockHeight, NetworkParameters};

/// The blocks of a period on mainnet.
const PERIOD_BLOCKS: u32 = 2_016;
const START_TIME: u32 = 1_700_000_000;
const BITS: u32 = 0x1d00_ffff;

/// `count` headers, one second apart.
fn headers_one_second_apart(count: u32) -> Vec<AncestorHeader> {
    let mut headers = Vec::new();
    for seconds in 0..count {
        headers.push(AncestorHeader {
            time: START_TIME + seconds,
            bits: BITS,
        });
    }
    headers
}

fn minimum_after_the_last(headers: &[AncestorHeader]) -> i64 {
    let parent_height = u32::try_from(headers.len() - 1).unwrap();
    minimum_time_after(
        &NetworkParameters::MAINNET,
        BlockHeight::new(parent_height),
        headers,
    )
    .unwrap()
    .seconds()
}

/// One second after the median of the last eleven times: the sixth from the end.
#[test]
fn passing_inside_a_period_the_median_time_decides() {
    let headers = headers_one_second_apart(100);

    let median = headers[headers.len() - 6].time;
    assert_eq!(minimum_after_the_last(&headers), i64::from(median + 1));
}

#[test]
fn breaking_a_chain_without_headers_has_no_answer() {
    let no_header: &[AncestorHeader] = &[];

    let refusal = minimum_time_after(
        &NetworkParameters::MAINNET,
        BlockHeight::new(100),
        no_header,
    );

    assert_eq!(refusal, Err(TemplateError::ChainContext));
}

/// A parent less than ten minutes after the median changes nothing at the start of a period.
#[test]
fn neutral_an_ordinary_parent_does_not_change_the_start_of_a_period() {
    let headers = headers_one_second_apart(PERIOD_BLOCKS);

    let median = headers[headers.len() - 6].time;
    assert_eq!(minimum_after_the_last(&headers), i64::from(median + 1));
}

/// A parent far in the future: the first block of a period follows it, ten minutes less (BIP94);
/// any other block ignores it.
#[test]
fn inverse_only_the_first_block_of_a_period_follows_a_parent_far_ahead() {
    let ahead = START_TIME + 100_000;
    let mut whole_period = headers_one_second_apart(PERIOD_BLOCKS);
    whole_period.last_mut().unwrap().time = ahead;
    let mut one_block_less = headers_one_second_apart(PERIOD_BLOCKS - 1);
    one_block_less.last_mut().unwrap().time = ahead;

    let median = one_block_less[one_block_less.len() - 6].time;
    assert_eq!(
        minimum_after_the_last(&whole_period),
        i64::from(ahead - 600)
    );
    assert_eq!(
        minimum_after_the_last(&one_block_less),
        i64::from(median + 1)
    );
}

/// The last block of a period is never before the first (BIP54), so that a period cannot last less
/// than nothing.
#[test]
fn derived_the_last_block_of_a_period_is_not_before_the_first() {
    let mut headers = headers_one_second_apart(PERIOD_BLOCKS - 1);
    let first_time = START_TIME + 50_000;
    headers[0].time = first_time;

    assert_eq!(minimum_after_the_last(&headers), i64::from(first_time));
}

/// The first block of its own period: neither the one before, which ends the period before, nor the
/// one after.
#[test]
fn neutral_the_blocks_around_the_first_of_the_period_do_not_count() {
    let first_height = usize::try_from(PERIOD_BLOCKS).unwrap();
    let first_time = START_TIME + 50_000;
    let mut headers = headers_one_second_apart(2 * PERIOD_BLOCKS - 1);
    headers[first_height - 1].time = first_time + 1;
    headers[first_height].time = first_time;
    headers[first_height + 1].time = first_time + 2;

    assert_eq!(minimum_after_the_last(&headers), i64::from(first_time));
}
