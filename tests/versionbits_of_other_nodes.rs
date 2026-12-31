// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The chains that nodes check the states of a soft fork against (BIP9): every step of every chain, for a fork that starts at its hour, for
//! the same held back until a height, and for one that never starts. Where they come from is in `tests/data/README.md`.

use bitcoin2050_block_template::versionbits::{
    Bip9Deployment, DeploymentStart, DeploymentState, VERSION_BITS_TOP_BITS, deployment_state,
};
use bitcoin2050_block_template::{ChainTip, Coin, TemplateChain};
use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry, NetworkParameters};
use bitcoin2050_primitives::{BlockHash, OutPoint};
use serde_json::Value;

const FIRST_TIME: i64 = 1_415_926_536;
const INTERVAL_SECONDS: i64 = 600;
const PERIOD_BLOCKS: u32 = 1_000;
const DELAYED_UNTIL: u32 = 15_000;
const CHAIN_COUNT: usize = 5;
const STEP_COUNT: usize = 49;

const fn time_of(interval: i64) -> i64 {
    FIRST_TIME + INTERVAL_SECONDS * interval
}

const FORK: Bip9Deployment = Bip9Deployment {
    name: "fork",
    bit: 8,
    start: DeploymentStart::AtMedianTime(time_of(10_000)),
    timeout_median_time: time_of(20_000),
    min_activation_height: 0,
    threshold_blocks: 900,
    period_blocks: PERIOD_BLOCKS,
    is_gbt_optional_rule: true,
};

/// A chain of which only the times and the versions count.
#[derive(Default)]
struct Votes {
    headers: Vec<(u32, i32)>,
}

impl Votes {
    fn header(&self, height: BlockHeight) -> Option<(u32, i32)> {
        let position = usize::try_from(height.value()).unwrap();
        self.headers.get(position).copied()
    }

    fn block_count(&self) -> u32 {
        u32::try_from(self.headers.len()).unwrap()
    }

    /// The state for the block at `height`, which may be the next one.
    fn state_at(&self, fork: &Bip9Deployment, height: u32) -> DeploymentState {
        deployment_state(fork, self, BlockHeight::new(height - 1)).unwrap()
    }

    /// The state for the next block, and the first block of the periods without a change that lead to it.
    fn state_and_since(&self, fork: &Bip9Deployment) -> (DeploymentState, u32) {
        let state = self.state_at(fork, self.block_count());
        let mut since = self.block_count() / PERIOD_BLOCKS * PERIOD_BLOCKS;
        while since > PERIOD_BLOCKS && self.state_at(fork, since - PERIOD_BLOCKS) == state {
            since -= PERIOD_BLOCKS;
        }
        if state == DeploymentState::Defined {
            since = 0;
        }
        (state, since)
    }
}

impl HeaderAncestry for Votes {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let (time, _) = self.header(height)?;
        Some(AncestorHeader { time, bits: 0 })
    }
}

impl TemplateChain for Votes {
    fn network(&self) -> &'static NetworkParameters {
        &NetworkParameters::REGTEST
    }

    fn tip(&self) -> ChainTip {
        ChainTip {
            height: self.block_count() - 1,
            block_hash: BlockHash::default(),
        }
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        self.header(height).map(|(_, version)| version)
    }

    fn unspent_coin(&self, _outpoint: &OutPoint) -> Option<Coin> {
        None
    }
}

fn state_named(name: &Value) -> DeploymentState {
    match name.as_str().unwrap() {
        "Defined" => DeploymentState::Defined,
        "Started" => DeploymentState::Started,
        "LockedIn" => DeploymentState::LockedIn,
        "Active" => DeploymentState::Active,
        other => {
            assert_eq!(other, "Failed");
            DeploymentState::Failed
        }
    }
}

fn number(value: &Value) -> u32 {
    u32::try_from(value.as_u64().unwrap()).unwrap()
}

#[test]
fn derived_every_known_chain_gives_each_fork_its_state_and_the_height_it_starts_at() {
    let chains: Value = serde_json::from_str(include_str!("data/version_bits.json")).unwrap();
    let chains = chains.as_array().unwrap();
    assert_eq!(chains.len(), CHAIN_COUNT);
    let delayed = Bip9Deployment {
        min_activation_height: DELAYED_UNTIL,
        ..FORK
    };
    let never = Bip9Deployment {
        start: DeploymentStart::Never,
        ..FORK
    };
    let mut step_count = 0;
    for steps in chains {
        let mut chain = Votes::default();
        for step in steps.as_array().unwrap() {
            let seconds = time_of(step[1].as_i64().unwrap()) - step[2].as_i64().unwrap();
            let version = i32::try_from(step[3].as_i64().unwrap()).unwrap();
            let header = (
                u32::try_from(seconds).unwrap(),
                VERSION_BITS_TOP_BITS | version,
            );
            let block_count = usize::try_from(number(&step[0])).unwrap();
            chain.headers.resize(block_count, header);

            let expected = (state_named(&step[4]), number(&step[5]));
            assert_eq!(chain.state_and_since(&FORK), expected, "{step}");
            let expected_delayed = (state_named(&step[6]), number(&step[7]));
            assert_eq!(chain.state_and_since(&delayed), expected_delayed, "{step}");
            let height = chain.block_count();
            assert_eq!(chain.state_at(&never, height), DeploymentState::Failed);
            step_count += 1;
        }
    }
    assert_eq!(step_count, STEP_COUNT);
}
