# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Chooses the waiting transactions that pay the most, makes the next Bitcoin block of them, and checks it as nodes will.

### Templates

- Make the next block from your chain and your waiting transactions, those that pay the most first: `TemplateBuilder::build`, `TemplateRequest`.
- Bring your own chain and your own mempool: `TemplateChain`, `ChunkSource`.
- Make a block with its coinbase alone, to send at once: `TemplateContents::CoinbaseOnly`.
- Limit the weight and the lowest fee rate, and keep room for the coinbase: `AssemblerOptions`.
- Choose the transactions first, and build the block later without reading the mempool again: `TemplateBuilder::choose`, `TemplateBuilder::build_from`.
- Get the whole block, ready for its proof of work: `BlockTemplate::to_block`.
- Get the hashes that link the coinbase to the Merkle root: `BlockTemplate::coinbase_branch`.
- Find the transaction that makes a template invalid, to take it out: `TemplateBuilder::refused_transaction`.
- Know the earliest time that a miner may write in the next block: `minimum_time_after`.
- Know why no template, entry or payout could be made: `TemplateError`, `EntryError`, `PayoutError`.
- Know how long each step took, and how many scripts were run: `AssemblyTimings`, `ScriptRunCounts`.

### Payouts and coinbase

- Share the reward between many addresses: `BlockTemplate::pay`, `Payout`.
- Keep room for these addresses before the transactions are chosen: `AssemblerOptions::with_room_for`.
- Build a coinbase, and add the output that commits to the witnesses: `build_coinbase`, `witness_commitment_script`, `commit_to_witnesses`.

### Blocks made by others

- Judge a template that somebody else made, down to what it says of itself: `TemplateBuilder::check`.
- Judge a block before it is mined, as in a proposal of BIP23: `TemplateBuilder::check_block`.
- Judge a block whose Merkle root is not made yet: `TemplateBuilder::check_unfinished_block`.
- Judge all but the scripts, and run these later on several threads: `TemplateBuilder::check_all_but_scripts`, `ScriptsLeft::run`.
- Know why a block is refused, by the reason that nodes give, and by which transaction: `ValidityError::reject_reason`, `ValidityError::position`.

### Waiting transactions

- Read a waiting transaction from its bytes and the outputs it spends, with its fee and its cost: `MempoolEntry::from_bytes`.
- Keep waiting transactions in order, those that pay the most first and parents before children: `TransactionGraph`.
- Read the groups of transactions to mine together, the best first: `TransactionGraph::chunks_in_mining_order`, `TransactionGraph::mining_chunks`.
- Give a template a group of transactions to take together, parents first: `MiningChunk`, `ChunkEntries`.
- Remove the transactions that a block took: `TransactionGraph::remove_transactions`, `ClusterChanges`.
- See the order that would be left without some transactions, and change nothing: `TransactionGraph::without`.
- Look into the group of a transaction, its order, its children and its weight: `TransactionGraph::cluster_of`, `Cluster`.
- Limit how many transactions depend on each other, and what they weigh together: `ClusterLimits`.
- Take the transactions of a block by hand, for a place in the chain: `select_transactions`, `next_block_slot`.

### Scripts

- Verify the scripts of a transaction under the rules of relay or of a block: `verify_transaction_scripts`, `verify_transaction_scripts_in_block`.
- Remember the transactions whose scripts passed, within a budget of memory: `ScriptExecutionCache`.
- Say from a store of your own which scripts passed: `KnownScripts`.
- Know the script rules of the next block: `TemplateBuilder::script_rules`.

### Answers for mining software

- Write the answer to `getblocktemplate` in JSON (BIP22, BIP23, BIP145): `write_template_result`, `ResponseContext`.
- Write a short answer, with a Merkle branch in place of the transactions: `write_work_result`, `KeptTransactions`.
- Add the challenge of a signet to the answer (BIP325): `ChainTemplateFields`.
- Write the target of a block in hexadecimal: `target_hex`.
- Write JSON and hexadecimal into bytes: `JsonWriter`, `hex_string`, `reversed_hex_string`.

### Soft forks

- Signal soft forks in the version of a block (BIP9): `Bip9Deployment`, `compute_block_version`.
- Know the state of a soft fork for the next block: `deployment_state`, `gbt_status`.
- Use the soft fork that regtest has for tests: `REGTEST_TEST_DUMMY`.

### Types and limits

- Count amounts, weights and signature operations in types that do not mix: `Sats`, `WeightUnits`, `SigopCost`.
- Keep tables whose keys are txids, under a secret hash: `IdentifierMap`, `IdentifierSet`.
- What enters the mempool is yours to choose: one invalid transaction makes the whole template refused.
- The proof of work of a block and the signature of a signet are not checked.
- Rust 1.89 or later, on Linux, macOS and Windows. No `unsafe` code in this crate; the curve is a C library, so a C compiler has to be there.
