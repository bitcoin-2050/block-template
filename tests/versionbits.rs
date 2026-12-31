// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The states of a soft fork that miners signal (BIP9), on chains whose versions are chosen.

mod support;

use std::cell::Cell;

use bitcoin2050_block_template::versionbits::{
    Bip9Deployment, DeploymentStart, DeploymentState, REGTEST_TEST_DUMMY, compute_block_version,
    deployment_state, gbt_status,
};
use bitcoin2050_block_template::{ChainTip, Coin, TemplateChain, TemplateError};
use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry, NetworkParameters};
use bitcoin2050_primitives::OutPoint;
use support::{BLOCK_INTERVAL_SECONDS, GENESIS_TIME, TestChain};

const SIGNALLING_VERSION: i32 = 0x3000_0000;
/// The bit of the deployment, without the top bits: no signal.
const BIT_WITHOUT_TOP_BITS: i32 = 0x1000_0000;
const PERIOD_BLOCKS: u32 = 144;
const THRESHOLD_BLOCKS: u32 = 108;

/// A chain of `periods` whole periods, of which each holds as many signalling blocks as told, the
/// others with `other_version`.
fn chain_of_periods(signalling_blocks: &[u32], other_version: i32) -> TestChain {
    let mut chain = TestChain::from_genesis();
    let period_count = u32::try_from(signalling_blocks.len()).unwrap();
    while chain.tip_height() + 1 < period_count * PERIOD_BLOCKS {
        chain.mine(&[]);
    }
    for (height, header) in (0_u32..).zip(&mut chain.headers) {
        let period = usize::try_from(height / PERIOD_BLOCKS).unwrap();
        let signals = height % PERIOD_BLOCKS < signalling_blocks[period];
        header.version = if signals {
            SIGNALLING_VERSION
        } else {
            other_version
        };
    }
    chain
}

fn state_at_the_tip(chain: &TestChain, deployment: &Bip9Deployment) -> DeploymentState {
    deployment_state(deployment, chain, BlockHeight::new(chain.tip_height())).unwrap()
}

/// Started in the second period; the threshold reached there locks it in for the third; active from
/// the fourth.
#[test]
fn passing_a_deployment_starts_locks_in_and_becomes_active() {
    let signalling = [0, THRESHOLD_BLOCKS, 0];
    let expected = [
        DeploymentState::Started,
        DeploymentState::LockedIn,
        DeploymentState::Active,
    ];

    for (period_count, state) in (1..).zip(expected) {
        let chain = chain_of_periods(&signalling[..period_count], 0x2000_0000);
        assert_eq!(state_at_the_tip(&chain, &REGTEST_TEST_DUMMY), state);
    }
}

#[test]
fn breaking_one_signal_less_than_the_threshold_does_not_lock_in() {
    let chain = chain_of_periods(&[0, THRESHOLD_BLOCKS - 1], 0x2000_0000);

    let state = state_at_the_tip(&chain, &REGTEST_TEST_DUMMY);

    assert_eq!(state, DeploymentState::Started);
}

#[test]
fn breaking_a_deployment_past_its_timeout_fails() {
    let chain = chain_of_periods(&[0, 0], 0x2000_0000);
    let timed_out = Bip9Deployment {
        timeout_median_time: i64::from(GENESIS_TIME) + 1,
        ..REGTEST_TEST_DUMMY
    };
    let never = Bip9Deployment {
        start: DeploymentStart::Never,
        ..REGTEST_TEST_DUMMY
    };

    assert_eq!(
        state_at_the_tip(&chain, &timed_out),
        DeploymentState::Failed
    );
    assert_eq!(state_at_the_tip(&chain, &never), DeploymentState::Failed);
}

/// A rule that a chain has from its start is active at its first block, and no version signals it.
#[test]
fn inverse_a_deployment_that_starts_before_the_first_block_is_active_at_once() {
    let chain = chain_of_periods(&[0], 0x2000_0000);
    let from_the_start = Bip9Deployment {
        start: DeploymentStart::BeforeTheFirstBlock,
        min_activation_height: u32::MAX,
        ..REGTEST_TEST_DUMMY
    };

    for height in [0, chain.tip_height()] {
        let state = deployment_state(&from_the_start, &chain, BlockHeight::new(height));
        assert_eq!(state, Ok(DeploymentState::Active));
    }
}

/// Before its start, a deployment is only defined, whatever the versions say.
#[test]
fn neutral_signals_before_the_start_count_for_nothing() {
    let chain = chain_of_periods(&[PERIOD_BLOCKS, PERIOD_BLOCKS], 0x2000_0000);
    let later = Bip9Deployment {
        start: DeploymentStart::AtMedianTime(i64::from(u32::MAX)),
        ..REGTEST_TEST_DUMMY
    };

    assert_eq!(state_at_the_tip(&chain, &later), DeploymentState::Defined);
}

/// The bit alone, without the top bits that say what the others mean, is no signal.
#[test]
fn neutral_the_bit_without_the_top_bits_is_no_signal() {
    let chain = chain_of_periods(&[0, 0], BIT_WITHOUT_TOP_BITS);

    let state = state_at_the_tip(&chain, &REGTEST_TEST_DUMMY);

    assert_eq!(state, DeploymentState::Started);
}

/// The signals of the period before do not help this one, up to the last of its blocks.
#[test]
fn neutral_signals_of_the_period_before_do_not_count() {
    let mut chain = chain_of_periods(&[0, THRESHOLD_BLOCKS - 1], 0x2000_0000);
    let first_of_the_period = usize::try_from(PERIOD_BLOCKS).unwrap();
    for header in &mut chain.headers[..first_of_the_period] {
        header.version = SIGNALLING_VERSION;
    }

    let state = state_at_the_tip(&chain, &REGTEST_TEST_DUMMY);

    assert_eq!(state, DeploymentState::Started);
}

/// The median time of the last block of a period, compared with the start: equal is enough.
#[test]
fn derived_a_deployment_starts_when_the_median_time_reaches_its_start() {
    let chain = chain_of_periods(&[0], 0x2000_0000);
    let median_time = i64::from(chain.headers[chain.headers.len() - 6].time);
    let starting_at = |start_time| Bip9Deployment {
        start: DeploymentStart::AtMedianTime(start_time),
        ..REGTEST_TEST_DUMMY
    };

    let reached = state_at_the_tip(&chain, &starting_at(median_time));
    let one_second_later = state_at_the_tip(&chain, &starting_at(median_time + 1));

    assert_eq!(reached, DeploymentState::Started);
    assert_eq!(one_second_later, DeploymentState::Defined);
}

/// The state holds for a whole period: the blocks before its end do not change it.
#[test]
fn neutral_the_state_changes_only_between_periods() {
    let mut chain = chain_of_periods(&[0, THRESHOLD_BLOCKS], 0x2000_0000);
    let last = chain.headers.pop().unwrap();

    let before = state_at_the_tip(&chain, &REGTEST_TEST_DUMMY);
    chain.headers.push(last);
    let after = state_at_the_tip(&chain, &REGTEST_TEST_DUMMY);

    assert_eq!(before, DeploymentState::Started);
    assert_eq!(after, DeploymentState::LockedIn);
}

/// Locked in, a deployment waits for the height it was given.
#[test]
fn inverse_a_minimum_activation_height_holds_it_back() {
    let chain = chain_of_periods(&[0, THRESHOLD_BLOCKS, 0], 0x2000_0000);
    let with_minimum = |min_activation_height| Bip9Deployment {
        min_activation_height,
        ..REGTEST_TEST_DUMMY
    };

    let held = state_at_the_tip(&chain, &with_minimum(3 * PERIOD_BLOCKS + 1));
    let free = state_at_the_tip(&chain, &with_minimum(3 * PERIOD_BLOCKS));

    assert_eq!(held, DeploymentState::LockedIn);
    assert_eq!(free, DeploymentState::Active);
}

/// The template signals while it helps: started or locked in, no longer once active.
#[test]
fn derived_the_version_and_the_status_follow_the_state() {
    let signalling = [0, THRESHOLD_BLOCKS, 0];
    let versions = [SIGNALLING_VERSION, SIGNALLING_VERSION, 0x2000_0000];

    for (period_count, version) in (1..).zip(versions) {
        let chain = chain_of_periods(&signalling[..period_count], 0x2000_0000);
        let parent = BlockHeight::new(chain.tip_height());
        let status = gbt_status(&chain, parent).unwrap();

        assert_eq!(compute_block_version(&chain, parent), Ok(version));
        let lists = [&status.signalling, &status.locked_in, &status.active];
        for (position, list) in (1..).zip(lists) {
            assert_eq!(list.len(), usize::from(position == period_count));
        }
    }
}

/// A chain that counts the versions and the headers read, and holds no version from `first_lost_version` on.
struct ReadChain {
    chain: TestChain,
    first_lost_version: u32,
    versions_read: Cell<usize>,
    headers_read: Cell<usize>,
}

impl ReadChain {
    fn new(chain: TestChain) -> ReadChain {
        ReadChain {
            chain,
            first_lost_version: u32::MAX,
            versions_read: Cell::new(0),
            headers_read: Cell::new(0),
        }
    }

    fn state_at_the_tip(&self) -> Result<DeploymentState, TemplateError> {
        let parent = BlockHeight::new(self.chain.tip_height());
        deployment_state(&REGTEST_TEST_DUMMY, self, parent)
    }
}

impl HeaderAncestry for ReadChain {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        self.headers_read.set(self.headers_read.get() + 1);
        self.chain.header_at(height)
    }
}

impl TemplateChain for ReadChain {
    fn network(&self) -> &'static NetworkParameters {
        self.chain.network()
    }

    fn deployments(&self) -> &'static [Bip9Deployment] {
        self.chain.deployments()
    }

    fn tip(&self) -> ChainTip {
        self.chain.tip()
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        self.versions_read.set(self.versions_read.get() + 1);
        if height.value() >= self.first_lost_version {
            return None;
        }
        self.chain.version_at(height)
    }

    fn unspent_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
        self.chain.unspent_coin(outpoint)
    }
}

/// A block whose version is lost is not a vote against: nothing is offered that the chain cannot prove.
#[test]
fn breaking_a_version_that_decides_and_is_lost_gives_no_answer() {
    let mut chain = ReadChain::new(chain_of_periods(&[0, THRESHOLD_BLOCKS, 0], 0x2000_0000));
    let parent = BlockHeight::new(chain.chain.tip_height());
    let last_signal = PERIOD_BLOCKS + THRESHOLD_BLOCKS - 1;

    chain.first_lost_version = last_signal;
    assert_eq!(chain.state_at_the_tip(), Err(TemplateError::ChainContext));
    assert_eq!(
        compute_block_version(&chain, parent),
        Err(TemplateError::ChainContext)
    );
    assert_eq!(gbt_status(&chain, parent), Err(TemplateError::ChainContext));

    chain.first_lost_version = last_signal + 1;
    assert_eq!(chain.state_at_the_tip(), Ok(DeploymentState::Active));
}

/// The times decide too: without the first headers, nobody knows when the vote started.
#[test]
fn breaking_a_time_that_decides_and_is_lost_gives_no_answer() {
    let mut chain = chain_of_periods(&[0, THRESHOLD_BLOCKS], 0x2000_0000);
    chain.first_known_height = PERIOD_BLOCKS;

    let state = ReadChain::new(chain).state_at_the_tip();

    assert_eq!(state, Err(TemplateError::ChainContext));
}

/// Every field of a deployment is public. Without a period nobody can vote, and a bit above 28 is none (BIP9).
#[test]
fn breaking_a_deployment_that_makes_no_sense_is_never_voted() {
    let chain = chain_of_periods(&[PERIOD_BLOCKS, PERIOD_BLOCKS], SIGNALLING_VERSION);
    let without_period = Bip9Deployment {
        period_blocks: 0,
        ..REGTEST_TEST_DUMMY
    };
    let with_bit = |bit| Bip9Deployment {
        bit,
        ..REGTEST_TEST_DUMMY
    };

    assert_eq!(
        state_at_the_tip(&chain, &without_period),
        DeploymentState::Failed
    );
    assert_eq!(
        state_at_the_tip(&chain, &with_bit(28)),
        DeploymentState::LockedIn
    );
    assert_eq!(with_bit(0).mask(), 1);
    assert_eq!(with_bit(28).mask(), 0x1000_0000);
    for bit in [29, 31, 32, u8::MAX] {
        assert_eq!(with_bit(bit).mask(), 0);
        assert_eq!(
            state_at_the_tip(&chain, &with_bit(bit)),
            DeploymentState::Started
        );
    }
}

/// The vote is counted again for each template: a long chain costs a few more headers when it is over, and no more
/// than it takes to see that nobody votes while it lasts.
#[test]
fn neutral_a_long_chain_does_not_read_every_block_again() {
    /// The median time of a block is that of eleven.
    const HEADERS_PER_MEDIAN: usize = 11;
    const PERIODS: usize = 200;
    // Both ends of the vote, among 200 periods: eight halves each.
    let most_headers = 2 * 8 * HEADERS_PER_MEDIAN;
    let read_with = |signalling: &[u32]| {
        let chain = ReadChain::new(chain_of_periods(signalling, 0x2000_0000));
        let state = chain.state_at_the_tip().unwrap();
        assert!(chain.headers_read.get() <= most_headers);
        (state, chain.versions_read.get())
    };
    let mut voted = [0; PERIODS];
    voted[1] = THRESHOLD_BLOCKS;
    let nobody_votes = [0; PERIODS];
    let first_that_cannot_win = usize::try_from(PERIOD_BLOCKS - THRESHOLD_BLOCKS + 1).unwrap();

    assert_eq!(
        read_with(&voted),
        (
            DeploymentState::Active,
            usize::try_from(THRESHOLD_BLOCKS).unwrap()
        )
    );
    assert_eq!(
        read_with(&nobody_votes),
        (
            DeploymentState::Started,
            (PERIODS - 1) * first_that_cannot_win
        )
    );
}

/// The state worked out the long way, as BIP9 writes it: one period after the other, from the signals of each.
fn state_the_long_way(deployment: &Bip9Deployment, signalling: &[u32]) -> DeploymentState {
    let DeploymentStart::AtMedianTime(start_time) = deployment.start else {
        return DeploymentState::Failed;
    };
    let mut state = DeploymentState::Defined;
    for (period, signals) in (0_u32..).zip(signalling) {
        let next_height = (period + 1) * PERIOD_BLOCKS;
        // Ten minutes between two blocks: the median of eleven is the time of the sixth from the end.
        let median_time = time_of_block(next_height - 6);
        state = match state {
            DeploymentState::Defined if median_time >= start_time => DeploymentState::Started,
            DeploymentState::Started if *signals >= THRESHOLD_BLOCKS => DeploymentState::LockedIn,
            DeploymentState::Started if median_time >= deployment.timeout_median_time => {
                DeploymentState::Failed
            }
            DeploymentState::LockedIn if next_height >= deployment.min_activation_height => {
                DeploymentState::Active
            }
            DeploymentState::Defined
            | DeploymentState::Started
            | DeploymentState::LockedIn
            | DeploymentState::Active
            | DeploymentState::Failed => state,
        };
    }
    state
}

fn time_of_block(height: u32) -> i64 {
    i64::from(GENESIS_TIME + height * BLOCK_INTERVAL_SECONDS)
}

/// Three hundred chains and deployments drawn from a seed: each ends in the state of the long way, and every state is
/// reached.
#[test]
fn derived_the_state_is_that_of_every_period_one_after_the_other() {
    let mut random: u32 = 7;
    let mut draw = |bound: u32| {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (random >> 8) % bound
    };
    let mut states_seen = Vec::new();
    for _ in 0..300 {
        let mut signalling = Vec::new();
        for _ in 0..=draw(8) {
            let signals = [0, THRESHOLD_BLOCKS - 1, THRESHOLD_BLOCKS];
            signalling.push(signals[usize::try_from(draw(3)).unwrap()]);
        }
        let start = draw(4 * PERIOD_BLOCKS);
        let deployment = Bip9Deployment {
            start: DeploymentStart::AtMedianTime(time_of_block(start)),
            timeout_median_time: time_of_block(start + draw(4 * PERIOD_BLOCKS)),
            min_activation_height: draw(8 * PERIOD_BLOCKS),
            ..REGTEST_TEST_DUMMY
        };
        let chain = chain_of_periods(&signalling, 0x2000_0000);
        let expected = state_the_long_way(&deployment, &signalling);
        assert_eq!(state_at_the_tip(&chain, &deployment), expected);
        states_seen.push(expected);
    }
    for state in [
        DeploymentState::Defined,
        DeploymentState::Started,
        DeploymentState::LockedIn,
        DeploymentState::Active,
        DeploymentState::Failed,
    ] {
        assert!(states_seen.contains(&state), "{state:?} never came");
    }
}
