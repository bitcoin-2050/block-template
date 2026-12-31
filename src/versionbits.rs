// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The soft forks that miners signal in the version of their blocks (BIP9): their state for the next
//! block, and the version a template carries.

use bitcoin2050_consensus::BlockHeight;

use crate::TemplateError;
use crate::chain::TemplateChain;

/// The top bits of a version that signals (BIP9).
pub const VERSION_BITS_TOP_BITS: i32 = 0x2000_0000;
/// The mask that selects them.
const VERSION_BITS_TOP_MASK: u32 = 0xe000_0000;
/// The bits left to signal with, from the lowest (BIP9).
const SIGNALLING_BIT_COUNT: u8 = 29;

/// When a deployment starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentStart {
    /// From the first block whose median time past reaches this time.
    AtMedianTime(i64),
    /// Never.
    Never,
    /// It is active from the first block, and nobody signals it: a test chain that has the rule from its start.
    BeforeTheFirstBlock,
}

/// A soft fork that miners signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bip9Deployment {
    /// Its name in `getblocktemplate`.
    pub name: &'static str,
    /// The version bit it signals with, from 0 to 28 (BIP9): with another, nobody can signal it.
    pub bit: u8,
    /// When it starts.
    pub start: DeploymentStart,
    /// The median time past after which a deployment still started fails.
    pub timeout_median_time: i64,
    /// The first height it may be active at.
    pub min_activation_height: u32,
    /// Signalling blocks needed in one period.
    pub threshold_blocks: u32,
    /// Blocks in one period. Without any, nobody can vote: it has failed.
    pub period_blocks: u32,
    /// A client may ignore it (no `!` in the rule's name).
    pub is_gbt_optional_rule: bool,
}

impl Bip9Deployment {
    /// Its bit, as a version mask; nothing for a bit that no version signals with.
    #[must_use]
    pub fn mask(&self) -> i32 {
        if self.bit >= SIGNALLING_BIT_COUNT {
            return 0;
        }
        1_i32 << self.bit
    }
}

/// The deployment `testdummy` of regtest: it starts at once, never times out, and 108 blocks of
/// 144 lock it in. Every other network has none now.
pub const REGTEST_TEST_DUMMY: Bip9Deployment = Bip9Deployment {
    name: "testdummy",
    bit: 28,
    start: DeploymentStart::AtMedianTime(0),
    timeout_median_time: i64::MAX,
    min_activation_height: 0,
    threshold_blocks: 108,
    period_blocks: 144,
    is_gbt_optional_rule: true,
};

/// The state of a deployment for a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentState {
    /// Before its start.
    Defined,
    /// Signalling.
    Started,
    /// Locked in, active from the next period.
    LockedIn,
    /// Active.
    Active,
    /// Timed out, or never started.
    Failed,
}

/// The state of `deployment` for the block after `parent` on `chain`.
///
/// # Errors
///
/// [`TemplateError::ChainContext`] when the chain lacks a header that decides it: a block that cannot be
/// read is not a vote against.
pub fn deployment_state<Chain: TemplateChain + ?Sized>(
    deployment: &Bip9Deployment,
    chain: &Chain,
    parent: BlockHeight,
) -> Result<DeploymentState, TemplateError> {
    let start_time = match deployment.start {
        DeploymentStart::AtMedianTime(start_time) => start_time,
        DeploymentStart::Never => return Ok(DeploymentState::Failed),
        DeploymentStart::BeforeTheFirstBlock => return Ok(DeploymentState::Active),
    };
    let Some(periods) = Periods::up_to(deployment, parent) else {
        return Ok(DeploymentState::Failed);
    };
    let started = periods.first_to_reach(chain, start_time)?;
    if started == periods.count {
        return Ok(DeploymentState::Defined);
    }
    let timed_out = periods.first_to_reach(chain, deployment.timeout_median_time)?;
    let mut state = DeploymentState::Started;
    for period in started.saturating_add(1)..periods.count {
        state = match state {
            DeploymentState::Started if is_locked_in_by(deployment, chain, periods, period)? => {
                DeploymentState::LockedIn
            }
            DeploymentState::Started if period >= timed_out => DeploymentState::Failed,
            DeploymentState::LockedIn if periods.is_active_after(deployment, period) => {
                DeploymentState::Active
            }
            DeploymentState::Defined | DeploymentState::Started | DeploymentState::LockedIn => {
                state
            }
            // Neither changes any more.
            DeploymentState::Active | DeploymentState::Failed => return Ok(state),
        };
    }
    Ok(state)
}

/// The whole periods of a chain, numbered from the first one, at 0.
#[derive(Debug, Clone, Copy)]
struct Periods {
    length_blocks: u32,
    count: u32,
}

impl Periods {
    /// Those that end at `parent` or before it; `None` for a deployment without a period, in which nobody
    /// can vote.
    fn up_to(deployment: &Bip9Deployment, parent: BlockHeight) -> Option<Periods> {
        let length_blocks = deployment.period_blocks;
        let blocks_after_the_first = parent.value().checked_rem(length_blocks)?;
        let is_last_whole = blocks_after_the_first == length_blocks.saturating_sub(1);
        Some(Periods {
            length_blocks,
            count: (parent.value() / length_blocks).saturating_add(u32::from(is_last_whole)),
        })
    }

    fn first_height(self, period: u32) -> u32 {
        period.saturating_mul(self.length_blocks)
    }

    fn last_height(self, period: u32) -> u32 {
        self.first_height(period)
            .saturating_add(self.length_blocks.saturating_sub(1))
    }

    /// The first period whose last block has a median time past of `time` or later, or their number when
    /// none has. That time never goes back from one block to the next, so halves are enough.
    fn first_to_reach<Chain: TemplateChain + ?Sized>(
        self,
        chain: &Chain,
        time: i64,
    ) -> Result<u32, TemplateError> {
        let (mut first, mut past) = (0, self.count);
        while first < past {
            let middle = first.midpoint(past);
            let median_time = chain
                .median_time_past_at(BlockHeight::new(self.last_height(middle)))
                .ok_or(TemplateError::ChainContext)?;
            if median_time.seconds() >= time {
                past = middle;
            } else {
                first = middle.saturating_add(1);
            }
        }
        Ok(first)
    }

    /// Whether a deployment locked in is active once `period` is over.
    fn is_active_after(self, deployment: &Bip9Deployment, period: u32) -> bool {
        self.last_height(period).saturating_add(1) >= deployment.min_activation_height
    }
}

/// Whether enough blocks of `period` signal `deployment`. The rest of the period is not read once the
/// answer is known: on a chain where nobody votes, it is read again for every template.
fn is_locked_in_by<Chain: TemplateChain + ?Sized>(
    deployment: &Bip9Deployment,
    chain: &Chain,
    periods: Periods,
    period: u32,
) -> Result<bool, TemplateError> {
    let mut signals_needed = deployment.threshold_blocks;
    let mut blocks_left = periods.length_blocks;
    for height in periods.first_height(period)..=periods.last_height(period) {
        if signals_needed == 0 || signals_needed > blocks_left {
            break;
        }
        let version = chain
            .version_at(BlockHeight::new(height))
            .ok_or(TemplateError::ChainContext)?;
        if signals(version, deployment) {
            signals_needed = signals_needed.saturating_sub(1);
        }
        blocks_left = blocks_left.saturating_sub(1);
    }
    Ok(signals_needed == 0)
}

fn signals(version: i32, deployment: &Bip9Deployment) -> bool {
    let has_top_bits =
        version.cast_unsigned() & VERSION_BITS_TOP_MASK == VERSION_BITS_TOP_BITS.cast_unsigned();
    has_top_bits && version & deployment.mask() != 0
}

/// The version of the block after `parent`: the top bits, and the bit of every deployment started
/// or locked in.
///
/// # Errors
///
/// [`TemplateError::ChainContext`] when the chain lacks a header that decides it.
pub fn compute_block_version<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    parent: BlockHeight,
) -> Result<i32, TemplateError> {
    let mut version = VERSION_BITS_TOP_BITS;
    for deployment in chain.deployments() {
        match deployment_state(deployment, chain, parent)? {
            DeploymentState::Started | DeploymentState::LockedIn => version |= deployment.mask(),
            DeploymentState::Defined | DeploymentState::Active | DeploymentState::Failed => {}
        }
    }
    Ok(version)
}

/// The deployments by state, each list in the order of the names, as `getblocktemplate` reports
/// them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GbtStatus {
    /// Started: offered in `vbavailable`, bit set unless a required rule the client lacks.
    pub signalling: Vec<Bip9Deployment>,
    /// Locked in: bit set, offered in `vbavailable`.
    pub locked_in: Vec<Bip9Deployment>,
    /// Active: listed in `rules`.
    pub active: Vec<Bip9Deployment>,
}

/// The deployments' states for the block after `parent`.
///
/// # Errors
///
/// [`TemplateError::ChainContext`] when the chain lacks a header that decides one.
pub fn gbt_status<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    parent: BlockHeight,
) -> Result<GbtStatus, TemplateError> {
    let mut status = GbtStatus::default();
    for deployment in chain.deployments() {
        match deployment_state(deployment, chain, parent)? {
            DeploymentState::Started => status.signalling.push(*deployment),
            DeploymentState::LockedIn => status.locked_in.push(*deployment),
            DeploymentState::Active => status.active.push(*deployment),
            DeploymentState::Defined | DeploymentState::Failed => {}
        }
    }
    for list in [
        &mut status.signalling,
        &mut status.locked_in,
        &mut status.active,
    ] {
        list.sort_by_key(|deployment| deployment.name);
    }
    Ok(status)
}
