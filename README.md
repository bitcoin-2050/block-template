# bitcoin2050-block-template

[![tests](https://github.com/bitcoin-2050/block-template/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/block-template/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-block-template)](https://crates.io/crates/bitcoin2050-block-template) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-block-template)](https://docs.rs/bitcoin2050-block-template) [![license](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](https://github.com/bitcoin-2050/block-template/blob/main/LICENSE)

![bitcoin2050-block-template takes the transactions that wait, chooses those that pay the most, builds a block and checks it before a miner works on it.](https://bitcoin2050.org/pictures/block-template/cover.svg)

Which block should you mine next? This crate chooses the transactions that pay the most, builds the block around them, and checks it as nodes will, so that a miner does not work for nothing on a block that they would refuse.

```sh
cargo add bitcoin2050-block-template bitcoin2050-mempool-cluster bitcoin2050-primitives
```

License: GNU AGPL, version 3 or later. Whoever gets your program, or uses it over a network, must be offered its whole source under the same license ([License](#license)).

A C compiler has to be there: the curve of Bitcoin's keys is a library in C. The choice comes first: paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_block_template::graph::TransactionGraph;
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::{Hash256, Txid};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // In place of three real transactions, three names.
    let names = ["parent", "child", "other"];
    let txids = names.map(|name| Txid::from_hash(Hash256::double_sha256(name.as_bytes())));
    let [parent, child, other] = txids;

    // Each has a fee in satoshis, 400 units of weight, and the ones that it spends.
    let mut waiting = TransactionGraph::new();
    waiting.add_transaction(parent, FeeAndWeight::transaction(100, 400)?, &[])?;
    waiting.add_transaction(other, FeeAndWeight::transaction(5_000, 400)?, &[])?;
    waiting.add_transaction(child, FeeAndWeight::transaction(20_000, 400)?, &[parent])?;

    for place in waiting.chunks_in_mining_order() {
        let chunk = &waiting.cluster(place.cluster()).unwrap().chunks()[place.chunk_index()];
        let name_of = |txid| names[txids.iter().position(|each| each == txid).unwrap()];
        let group: Vec<_> = chunk.transactions.iter().map(name_of).collect();
        println!("{group:?} for {} satoshis", place.fee_and_weight().fee_sats());
    }
    Ok(())
}
```

```text
["parent", "child"] for 20100 satoshis
["other"] for 5000 satoshis
```

The parent pays nearly nothing. It goes first all the same, since the child that needs it pays for both.

Use it to write a node, a pool or a simulator. You have jobs to put in order, and no block to make? The choice does that as well: what is worth the most for its time goes first, and nothing before what it needs.

| You want to | Look at |
| --- | --- |
| choose what goes first, transactions or jobs | [the order](#the-transactions-that-pay-the-most) |
| mine a block, then the next one | [a whole block](#mine-a-block), [the chain after it](#then-the-next-block) |
| keep the transactions that wait | [a mempool](#transactions-that-wait), [their scripts verified once](#verify-a-script-once) |
| give work to miners as soon as a block arrives | [an empty block, then a full one](#first-an-empty-block-then-a-full-one) |
| share the reward of a pool | [several addresses](#pay-several-addresses) |
| put your name in your blocks | [the coinbase](#sign-your-blocks) |
| judge a block that somebody else made | [a proposal](#a-block-made-by-somebody-else) |
| talk to mining software | [`getblocktemplate`](#answer-getblocktemplate) |
| know what is not done for you | [what is left to you](#what-is-left-to-you) |
| know how long it takes | [its speed](#speed) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/block-template/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

## Speed

| | 64-bit ARM | x86-64 |
| --- | ---: | ---: |
| A full block from a mempool of 100,000 transactions, their scripts [verified before](#verify-a-script-once) | 6.0 ms | 20.5 ms |
| A block with its coinbase alone, to send at once | 4.9 µs | 19.5 µs |
| Write the answer to `getblocktemplate` | 2.6 ms | 6.7 ms |
| Put ten more transactions in order | 11.8 µs | 20.5 µs |

One thread, but for the full block: two more help it, as for any block of 500 transactions or more. Measure it yourself: `cargo bench`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

## Mine a block

You bring two things: your chain, by implementing `TemplateChain`, and the transactions that wait, by `ChunkSource`. Both are written in `memory_chain.rs` of the [cookbook](https://bitcoin2050.org/cookbook/block-template/), to copy. This program has the smallest ones: it mines the first block of regtest, on a chain that has none and with no transaction. It takes two more crates:

```sh
cargo add bitcoin2050-consensus bitcoin2050-script
```

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
use bitcoin2050_block_template::{
    AssemblerOptions, ChainTip, ChunkSource, Coin, MiningChunk, MissingEntry, TemplateBuilder,
    TemplateChain, TemplateRequest,
};
use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderAncestry, NetworkParameters, UnixTimeSeconds,
    check_proof_of_work,
};
use bitcoin2050_primitives::{OutPoint, TransactionEncoding, hex};
use bitcoin2050_script::SignatureVerifier;

/// The chain that every regtest node starts with: one block.
struct FirstBlock;

impl HeaderAncestry for FirstBlock {
    /// Asked for the last 2,016 headers at most.
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let header = AncestorHeader { time: 1_296_688_602, bits: 0x207f_ffff };
        (height.value() == 0).then_some(header)
    }
}

impl TemplateChain for FirstBlock {
    fn network(&self) -> &'static NetworkParameters {
        &NetworkParameters::REGTEST
    }

    fn tip(&self) -> ChainTip {
        let hash = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
        ChainTip { height: 0, block_hash: hash.parse().unwrap() }
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        (height.value() == 0).then_some(1)
    }

    /// A coin of the chain alone, whatever the waiting transactions spend. `None` for one that is not there: a chain
    /// that says yes to everything is told that the new block makes a coin twice.
    fn unspent_coin(&self, _outpoint: &OutPoint) -> Option<Coin> {
        None
    }
}

struct EmptyMempool;

impl ChunkSource for EmptyMempool {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        std::iter::empty()
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (verifier, scripts) = (SignatureVerifier::new(), ScriptExecutionCache::new());
    let builder = TemplateBuilder::new(&FirstBlock, &verifier, &scripts);
    // A node refuses a block whose time is more than two hours ahead of its own clock.
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let request = TemplateRequest {
        now: UnixTimeSeconds::new(i64::try_from(now)?),
        coinbase_output_script: &[0x51], // The script of your own address goes here.
        options: AssemblerOptions::DEFAULT,
    };
    let template = builder.build(&EmptyMempool, &request)?.template;

    let mut block = template.to_block();
    while check_proof_of_work(&block.header, &NetworkParameters::REGTEST).is_err() {
        block.header.nonce += 1;
    }
    // What the command `submitblock` of a node takes.
    println!("{}", hex::encode(&block.encode(TransactionEncoding::WithWitness)));
    Ok(())
}
```

It prints the block in hexadecimal. The time is in it, so that each run gives another one. A regtest node that has no block yet takes it with `submitblock`.

The [cookbook](https://bitcoin2050.org/cookbook/block-template/) goes further: a chain in memory that mines one block on the other, with their transactions, and a program that takes the transactions of a node, mines a block of them and gives it back.

## Then the next block

Once a block is mined, your chain takes it: the coins it spends go, those it makes come, and it is the tip. This does the coins:

```rust
use std::collections::HashMap;

use bitcoin2050_block_template::Coin;
use bitcoin2050_primitives::{Block, OutPoint};

/// The unspent coins, which `TemplateChain::unspent_coin` looks in.
fn take(coins: &mut HashMap<OutPoint, Coin>, block: &Block, height: u32) {
    for (position, transaction) in block.transactions.iter().enumerate() {
        for input in &transaction.inputs {
            coins.remove(&input.previous_output);
        }
        let txid = transaction.txid();
        for (output_index, output) in (0..).zip(&transaction.outputs) {
            let coin = Coin {
                height,
                is_coinbase: position == 0,
                amount_sats: output.value.0.cast_unsigned(), // the block is valid: never below 0
                script_pubkey: output.script_pubkey.clone(),
            };
            coins.insert(OutPoint { txid, output_index }, coin);
        }
    }
}
```

The reward of a block can be spent a hundred blocks later, no sooner: a simulator starts with a hundred empty blocks.

## Transactions that wait

`MempoolEntry::from_bytes` reads a transaction as nodes send it, with the outputs it spends: their amounts make its fee, and their scripts the cost of its signatures. A graph keeps the entries in the order that pays the most:

```rust
use std::collections::HashMap;
use std::error::Error;
use std::sync::Arc;

use bitcoin2050_block_template::graph::TransactionGraph;
use bitcoin2050_block_template::{ChunkSource, MempoolEntry, MiningChunk, MissingEntry};
use bitcoin2050_primitives::{Block, Transaction, Txid};
use bitcoin2050_script::SpentOutput;

#[derive(Default)]
struct Mempool {
    graph: TransactionGraph,
    entries: HashMap<Txid, Arc<MempoolEntry>>,
}

impl ChunkSource for Mempool {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        self.graph.mining_chunks(|txid| self.entries.get(txid).cloned())
    }
}

impl Mempool {
    /// Parents are added before the transactions that spend them.
    fn add(&mut self, bytes: Vec<u8>, spent: &[SpentOutput]) -> Result<Txid, Box<dyn Error>> {
        let entry = MempoolEntry::from_bytes(bytes, spent)?;
        let txid = entry.identifiers.txid;
        let inputs = entry.transaction.inputs.iter();
        let parents: Vec<Txid> = inputs
            .map(|input| input.previous_output.txid)
            .filter(|parent| self.entries.contains_key(parent))
            .collect();
        self.graph.add_transaction(txid, entry.fee_and_weight()?, &parents)?;
        self.entries.insert(txid, Arc::new(entry));
        Ok(txid)
    }

    /// A block arrived: what it holds waits no more.
    fn remove_mined(&mut self, block: &Block) -> Result<(), Box<dyn Error>> {
        let mined: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
        self.graph.remove_transactions(&mined)?;
        for txid in &mined {
            self.entries.remove(txid);
        }
        Ok(())
    }
}
```

A transaction that spends a coin already spent by the block has to leave too: one that is not valid makes the whole template be refused. `refused_transaction` names it, to take it out and build again:

```rust
use bitcoin2050_block_template::{
    ChunkSource, TemplateBuilder, TemplateChain, TemplateError, TemplateRequest,
};
use bitcoin2050_primitives::Txid;

fn to_take_out<Chain: TemplateChain>(
    builder: &TemplateBuilder<'_, Chain>,
    mempool: &impl ChunkSource,
    request: &TemplateRequest<'_>,
) -> Result<Option<Txid>, TemplateError> {
    match builder.build(mempool, request) {
        Err(TemplateError::Invalid(refusal)) => {
            println!("{refusal}");
            builder.refused_transaction(mempool, request, &refusal)
        }
        Ok(_) => Ok(None),
        Err(other) => Err(other),
    }
}
```

## First an empty block, then a full one

![When a block arrives, the miners start on an empty one at once, then take the full one when it is ready.](https://bitcoin2050.org/pictures/block-template/empty-first.svg)

`TemplateContents::CoinbaseOnly` skips the transactions: send that block to the miners as soon as a new one arrives, and the full one when it is ready. The other limits are in `AssemblerOptions` too:

```rust
use bitcoin2050_block_template::units::WeightUnits;
use bitcoin2050_block_template::{AssemblerOptions, TemplateContents};

let at_once = AssemblerOptions {
    contents: TemplateContents::CoinbaseOnly,
    ..AssemblerOptions::DEFAULT
};
let half_a_block_above_two_sats = AssemblerOptions {
    max_weight: WeightUnits::new(2_000_000),
    min_fee_rate_sats_per_kilo_vbyte: 2_000,
    ..AssemblerOptions::DEFAULT
};
```

## Pay several addresses

![The reward of a block is shared between several addresses, and shares that do not add up are refused.](https://bitcoin2050.org/pictures/block-template/several-addresses.svg)

The template pays one script. A pool pays many: say who before the transactions are chosen, so that a full block leaves them their room, then share the reward.

```rust
use std::error::Error;

use bitcoin2050_block_template::units::Sats;
use bitcoin2050_block_template::{
    AssemblerOptions, BlockTemplate, ChunkSource, Payout, TemplateBuilder, TemplateChain,
    TemplateRequest,
};
use bitcoin2050_consensus::UnixTimeSeconds;

/// A block that pays the same to each of `miners`, the scripts of their addresses.
fn shared_block<Chain: TemplateChain>(
    builder: &TemplateBuilder<'_, Chain>,
    mempool: &impl ChunkSource,
    miners: &[Vec<u8>],
    now: UnixTimeSeconds,
) -> Result<BlockTemplate, Box<dyn Error>> {
    let first = miners.first().ok_or("nobody to pay")?;
    let request = TemplateRequest {
        now,
        coinbase_output_script: first,
        options: AssemblerOptions::DEFAULT.with_room_for(miners),
    };
    let mut template = builder.build(mempool, &request)?.template;

    let reward = template.coinbase_value.value();
    let share = reward / miners.len() as u64;
    let mut payouts = Vec::new();
    for script in miners {
        payouts.push(Payout { script: script.clone(), amount: Sats::new(share) });
    }
    payouts[0].amount = Sats::new(reward - share * (miners.len() as u64 - 1)); // and what is left
    template.pay(&payouts)?;
    Ok(template)
}
```

`pay` refuses shares that do not add up to the reward, and a block that would be too heavy: nodes would throw it away. Without `with_room_for`, a full block has room for 42 addresses of the longest kind, those that start with `bc1p` for instance, for 53 to 58 of the others, and a block with few transactions for many more.

## Sign your blocks

Add bytes at the end of the script of `template.coinbase`, which starts with the height, up to 100 bytes in all, before `to_block`, which computes the Merkle root. After any change that you make by hand, ask `builder.check` whether the block is still valid. When no nonce is left, change the time of the header or a byte of that script, and start again.

## A block made by somebody else

`builder.check_block` judges a block on your chain before it is mined, and `builder.check` a template, each with the reason nodes would give. Neither believes what it is told: the height is that of your chain; the txids, the weights and the fees are computed from the transactions. A template that says something false of itself is refused, even around a valid block: mining software reads what it says.

The proof of work is not looked at, nor the signature of a signet (BIP325): a block is judged before anyone works on it. `builder.check_unfinished_block` judges one whose Merkle root is not made yet either. `builder.check_all_but_scripts` gives back the scripts of such a block with the coins they spend: your chain goes on, and `ScriptsLeft::run` shares them between several threads. The verdict is the same.

```rust
use bitcoin2050_block_template::{TemplateBuilder, TemplateChain};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::Block;

/// The answer to a miner that proposes `block` (BIP23): nothing when it would be valid.
fn answer_to_a_proposal<Chain: TemplateChain>(
    builder: &TemplateBuilder<'_, Chain>,
    block: &Block,
    now: UnixTimeSeconds,
) -> Option<String> {
    let refusal = builder.check_block(block, now).err()?;
    let reason = refusal.reject_reason();
    Some(reason.unwrap_or_else(|| refusal.to_string())) // "bad-cb-amount", for instance
}
```

## The transactions that pay the most

![A parent that pays little goes into the block with the child that pays well.](https://bitcoin2050.org/pictures/block-template/together.svg)

A transaction that pays little can be worth mining, if one that spends it pays for both. `TransactionGraph` keeps every group of transactions in its best order, ready at any moment. A group made on purpose to be costly gets a good order instead, so that nobody can make you wait. A group holds 64 of them, and 404,000 units of weight unless you say otherwise with `ClusterLimits`: one more is refused, so keep it aside and add it again once the group is smaller. To fill a limited room with the best of them, whatever they are, take `fill_block` of [`bitcoin2050-mempool-cluster`](https://github.com/bitcoin-2050/mempool-cluster).

Nothing in it asks for a Bitcoin transaction. For jobs that depend on each other, a `Txid` is the name of a job, `fee_sats` what it is worth and the weight its time: [job-queue](https://bitcoin2050.org/cookbook/block-template/) does this translation. A cheap job that opens the way to a dear one goes with it, and early. That is what a heap that takes the dearest free job does not see, and what this costs: a heap answers many times faster. When no job needs another, the `BinaryHeap` of Rust is enough.

When a block takes some of them, take them out: the others are put in order again.

```rust
use bitcoin2050_block_template::graph::TransactionGraph;
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::{Hash256, Txid};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let txid = |number| Txid::from_hash(Hash256::from_bytes([number; 32]));
    let (parent, child) = (txid(1), txid(2));

    let mut graph = TransactionGraph::new();
    graph.add_transaction(parent, FeeAndWeight::transaction(100, 400)?, &[])?;
    graph.add_transaction(child, FeeAndWeight::transaction(20_000, 400)?, &[parent])?;
    println!("{} transactions wait", graph.transaction_count());

    graph.remove_transactions(&[parent])?; // a block took it
    let first = graph.chunks_in_mining_order().next().ok_or("nothing waits")?;
    println!("{} waits, for {} satoshis", graph.transaction_count(), first.fee_and_weight().fee_sats());
    Ok(())
}
```

```text
2 transactions wait
1 waits, for 20000 satoshis
```

## Answer `getblocktemplate`

This writes the JSON that mining software reads (BIP22, BIP23, BIP145). The soft forks that miners signal are those of `TemplateChain::deployments`: none, unless you give them. On regtest, nodes announce one made for tests, `versionbits::REGTEST_TEST_DUMMY`:

```rust
use bitcoin2050_block_template::json::JsonWriter;
use bitcoin2050_block_template::template_json::{
    ChainTemplateFields, ResponseContext, write_template_result,
};
use bitcoin2050_block_template::versionbits::gbt_status;
use bitcoin2050_block_template::{BlockTemplate, TemplateChain, TemplateError};
use bitcoin2050_consensus::BlockHeight;

fn answer(chain: &impl TemplateChain, template: &BlockTemplate) -> Result<Vec<u8>, TemplateError> {
    let context = ResponseContext {
        gbt_status: &gbt_status(chain, BlockHeight::new(chain.tip().height))?,
        client_rules: &["segwit"],
        transactions_updated: 0,
        current_time: i64::from(template.header.time),
    };
    let mut json = JsonWriter::with_capacity(1 << 20);
    write_template_result(&mut json, template, &context, ChainTemplateFields::default());
    Ok(json.into_bytes())
}
```

## Verify a script once

When a transaction arrives, remember that its scripts passed. The template will not run them again:

```sh
cargo add bitcoin2050-validation
```

```rust
use bitcoin2050_block_template::script_checks::{
    ScriptExecutionCache, verify_transaction_scripts_in_block,
};
use bitcoin2050_primitives::Transaction;
use bitcoin2050_script::{ScriptFlags, SignatureVerifier, SpentOutput};
use bitcoin2050_validation::verify::InputRejection;

/// `rules` come from `builder.script_rules()?`: under others, the template would run the scripts again.
fn remember(
    cache: &mut ScriptExecutionCache,
    verifier: &SignatureVerifier,
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    rules: ScriptFlags,
) -> Result<(), InputRejection> {
    verify_transaction_scripts_in_block(verifier, transaction, spent_outputs, rules)?;
    cache.insert(transaction.wtxid(), rules);
    Ok(())
}
```

It never takes more memory than you allow; past that, the oldest leave.

## What is left to you

- **What enters the mempool.** This crate takes what you give it, and refuses the whole template if a transaction of it is invalid.
- **When to build again.** A new block, or better fees: you know first.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play chain-simulator` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| mine a chain in memory, without a node | [chain-simulator](https://bitcoin2050.org/cookbook/block-template/chain-simulator/) |
| give each worker the best job | [job-queue](https://bitcoin2050.org/cookbook/block-template/job-queue/) |
| mine a block by hand | [mine-by-hand](https://bitcoin2050.org/cookbook/block-template/mine-by-hand/) |
| mine the next block of a node, on regtest | [mine-next-block](https://bitcoin2050.org/cookbook/block-template/mine-next-block/) |
| pay a hundred miners in one block | [pool-payouts](https://bitcoin2050.org/cookbook/block-template/pool-payouts/) |
| test your application on a Bitcoin of your own | [private-chain](https://bitcoin2050.org/cookbook/block-template/private-chain/) |

[Every recipe](https://bitcoin2050.org/cookbook/all/) of the book, by trade or by a word.

## Check it yourself

```sh
git clone https://github.com/bitcoin-2050/block-template && cd block-template
cargo test
```

It takes less than a minute. Three more, for as long as you like, once you have `cargo install cargo-fuzz` and a nightly Rust:

| Command | What it does |
| --- | --- |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . graph_keeps_its_order)` | adds and removes transactions at random, and looks for a child before its parent |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . entry_of_any_bytes)` | reads the bytes of a transaction as a stranger may send them |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . block_of_any_bytes)` | does the same with a block |

- A hundred and fifty blocks mined from its own templates, one on the other from the first of regtest, then judged by [bitcoin2050-validation](https://github.com/bitcoin-2050/validation) as any chain is.
- Every rule of a block broken by the least that breaks it, and refused for the reason nodes give.
- Every value a template gives of itself made false, one at a time, and refused.
- Two hundred payouts in a block that was already full: refused, or valid when their room was asked for.
- Its JSON read back by another library, down to the bytes of each transaction.
- Three fuzz targets: transactions added and removed at random, to look for a child before its parent; the bytes of a transaction, and those of a block, as a stranger may send them.

## Limits

It keeps no chain, no mempool and no connection: you bring them. The proof of work of a block, and the signature of a signet, are not looked at. A group of transactions that depend on each other holds 64 of them at most.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. GNU Affero General Public License, version 3 or later. If you give others a program built with this code, or let them use it over a network, you owe them its source under the same license.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
