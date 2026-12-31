// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tables whose keys are identifiers of transactions, or start with one.
//!
//! The standard library's hasher is made for keys of any kind. An identifier is already the output of
//! SHA-256: what is left to prevent is somebody who grinds identifiers that fall into one bucket. Each
//! table therefore mixes them with secrets of its own, drawn at random, through the whole product of two
//! 64-bit words: without the secrets, nobody can tell which identifiers meet. One more product ends the
//! hash: under some secrets, a single one leaves keys that follow each other in a few buckets.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher, RandomState};

/// A map whose keys are identifiers of transactions, or start with one.
pub type IdentifierMap<Key, Value> = HashMap<Key, Value, IdentifierHashing>;
/// A set of identifiers of transactions, or of keys that start with one.
pub type IdentifierSet<Key> = HashSet<Key, IdentifierHashing>;

/// Bytes mixed at once: two words.
const BYTES_PER_ROUND: usize = 16;
const BYTES_PER_WORD: usize = 8;

/// The secrets of one table.
#[derive(Debug, Clone)]
pub struct IdentifierHashing {
    start: u64,
    first_word: u64,
    second_word: u64,
}

impl Default for IdentifierHashing {
    fn default() -> IdentifierHashing {
        let random = RandomState::new();
        IdentifierHashing {
            start: random.hash_one(0_u8),
            first_word: random.hash_one(1_u8),
            second_word: random.hash_one(2_u8),
        }
    }
}

impl BuildHasher for IdentifierHashing {
    type Hasher = IdentifierHasher;

    fn build_hasher(&self) -> IdentifierHasher {
        IdentifierHasher {
            mixed: self.start,
            first_word: self.first_word,
            second_word: self.second_word,
        }
    }
}

/// The hash of one key on its way.
#[derive(Debug, Clone)]
pub struct IdentifierHasher {
    mixed: u64,
    first_word: u64,
    second_word: u64,
}

impl IdentifierHasher {
    fn mix(&mut self, first: u64, second: u64) {
        let folded = folded_product(
            first ^ self.first_word ^ self.mixed,
            second ^ self.second_word,
        );
        // Kept beside the product: a factor that happens to be zero would otherwise forget the bytes before.
        self.mixed = folded ^ self.mixed.rotate_left(u32::BITS);
    }
}

/// The two halves of the whole product, one over the other.
fn folded_product(left: u64, right: u64) -> u64 {
    let product = u128::from(left).wrapping_mul(u128::from(right));
    let [low, high] = halves_of(product);
    low ^ high
}

fn halves_of(product: u128) -> [u64; 2] {
    let bytes = product.to_le_bytes();
    let (low, high) = bytes.split_at(BYTES_PER_WORD);
    [word_of(low), word_of(high)]
}

/// The word that `bytes`, eight at most, start with; zeros stand for those that lack.
fn word_of(bytes: &[u8]) -> u64 {
    if let Ok(whole) = <[u8; BYTES_PER_WORD]>::try_from(bytes) {
        return u64::from_le_bytes(whole);
    }
    let mut padded = [0_u8; BYTES_PER_WORD];
    for (place, byte) in padded.iter_mut().zip(bytes) {
        *place = *byte;
    }
    u64::from_le_bytes(padded)
}

impl Hasher for IdentifierHasher {
    fn write(&mut self, bytes: &[u8]) {
        for round in bytes.chunks(BYTES_PER_ROUND) {
            let (first, second) = round.split_at(round.len().min(BYTES_PER_WORD));
            self.mix(word_of(first), word_of(second));
        }
    }

    fn write_u32(&mut self, number: u32) {
        self.mix(u64::from(number), 0);
    }

    fn write_u64(&mut self, number: u64) {
        self.mix(number, 0);
    }

    /// The length of an array of a fixed size, which tells no key from another.
    fn write_usize(&mut self, _length: usize) {}

    /// The bytes read last went through one product alone. When a factor of it ends with zeros, or is
    /// small, the bits that choose the bucket take few values: both factors here follow the whole key.
    fn finish(&self) -> u64 {
        folded_product(self.mixed ^ self.first_word, self.mixed ^ self.second_word)
    }
}

#[cfg(test)]
mod tests {
    use std::hash::Hash;

    use bitcoin2050_primitives::{Hash256, OutPoint, Txid};

    use super::*;

    /// Secrets that never change, for a test that says the same thing each time.
    fn hashing_of_seed(seed: u64) -> IdentifierHashing {
        let mut words = SplitMix64(seed);
        IdentifierHashing {
            start: words.next_word(),
            first_word: words.next_word(),
            second_word: words.next_word(),
        }
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_word(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut word = self.0;
            word = (word ^ (word >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            word ^ (word >> 31)
        }
    }

    fn identifier(bytes: [u8; 32]) -> Txid {
        Txid::from_hash(Hash256::from_bytes(bytes))
    }

    /// The most keys in one of 1,024 buckets, chosen as the standard table does: by the low bits.
    fn fullest_bucket<Key: Hash>(
        hashing: &IdentifierHashing,
        keys: impl Iterator<Item = Key>,
    ) -> usize {
        most_in_one_group(1_024, keys.map(|key| hashing.hash_one(key) % 1_024))
    }

    /// The most keys under one of the 128 tags, by which the standard table tells apart the keys of a
    /// bucket: the seven high bits.
    fn commonest_tag<Key: Hash>(
        hashing: &IdentifierHashing,
        keys: impl Iterator<Item = Key>,
    ) -> usize {
        most_in_one_group(
            128,
            keys.map(|key| hashing.hash_one(key) >> (u64::BITS - 7)),
        )
    }

    fn most_in_one_group(group_count: usize, groups: impl Iterator<Item = u64>) -> usize {
        let mut keys_in = vec![0_usize; group_count];
        for group in groups {
            keys_in[usize::try_from(group).unwrap()] += 1;
        }
        keys_in.into_iter().max().unwrap()
    }

    /// Keys that differ in eight bits of the byte `place` and eight of the next one alone: what somebody who grinds
    /// identifiers would give.
    fn nearly_equal_keys(place: usize) -> impl Iterator<Item = [u8; 32]> {
        (0..10_240_u32).map(move |number| {
            let mut bytes = [0_u8; 32];
            let [low, high, ..] = number.to_le_bytes();
            bytes[place] = low;
            bytes[(place + 1) % 32] = high;
            bytes
        })
    }

    #[test]
    fn passing_a_key_is_found_again_under_the_same_secrets() {
        let mut table: IdentifierMap<Txid, u32> = IdentifierMap::default();
        for number in 0..1_000_u32 {
            let mut bytes = [0_u8; 32];
            bytes[..4].copy_from_slice(&number.to_le_bytes());
            table.insert(Txid::from_hash(Hash256::from_bytes(bytes)), number);
        }

        let mut wanted = [0_u8; 32];
        wanted[..4].copy_from_slice(&777_u32.to_le_bytes());

        assert_eq!(table.len(), 1_000);
        assert_eq!(
            table.get(&Txid::from_hash(Hash256::from_bytes(wanted))),
            Some(&777)
        );
    }

    /// Ten keys a bucket on average: wherever the keys differ, none holds far more. A perfect hash
    /// would go over this bound once in 10^21 tests.
    #[test]
    fn breaking_keys_that_nearly_agree_do_not_gather_in_a_bucket() {
        let hashing = IdentifierHashing::default();
        for place in 0..32 {
            let fullest = fullest_bucket(&hashing, nearly_equal_keys(place).map(identifier));
            assert!(fullest < 60, "{fullest} keys in one bucket, byte {place}");
        }
    }

    /// The same under secrets that suit the hash the least: with one product fewer, each of them puts
    /// more than a hundred keys in one bucket.
    #[test]
    fn breaking_no_secrets_let_keys_gather_in_a_bucket() {
        for seed in [31, 78, 172, 263, 326] {
            let hashing = hashing_of_seed(seed);
            for place in 0..32 {
                let fullest = fullest_bucket(&hashing, nearly_equal_keys(place).map(identifier));
                assert!(
                    fullest < 60,
                    "{fullest} keys in one bucket, seed {seed}, byte {place}"
                );
            }
        }
    }

    /// The outputs of one transaction are keys that follow each other, and nobody has to grind them.
    #[test]
    fn breaking_the_outputs_of_one_transaction_do_not_gather_in_a_bucket() {
        for seed in 0..100 {
            let outputs = (0..10_240).map(|output_index| OutPoint {
                txid: Txid::default(),
                output_index,
            });
            let fullest = fullest_bucket(&hashing_of_seed(seed), outputs);
            assert!(fullest < 60, "{fullest} outputs in one bucket, seed {seed}");
        }
    }

    #[test]
    fn neutral_two_outputs_of_one_transaction_are_two_keys() {
        let hashing = IdentifierHashing::default();
        let output = |output_index| OutPoint {
            txid: Txid::default(),
            output_index,
        };

        assert_ne!(hashing.hash_one(output(0)), hashing.hash_one(output(1)));
    }

    /// Which keys meet in one table says nothing of the next one.
    #[test]
    fn inverse_two_tables_mix_the_same_key_differently() {
        let (one, other) = (IdentifierHashing::default(), IdentifierHashing::default());

        assert_ne!(
            one.hash_one(Txid::default()),
            other.hash_one(Txid::default())
        );
    }

    /// The table tells keys apart by the seven high bits of the hash too.
    #[test]
    fn derived_the_high_bits_are_mixed_as_the_low_ones() {
        let hashing = IdentifierHashing::default();
        let mut tags = HashSet::new();
        for bytes in nearly_equal_keys(0).take(4_096) {
            let hash = hashing.hash_one(Txid::from_hash(Hash256::from_bytes(bytes)));
            tags.insert(hash >> (u64::BITS - 7));
        }

        assert_eq!(tags.len(), 128);
    }

    /// Eighty keys a tag on average: under no secrets does one tag stand for twice as many. A perfect
    /// hash would go over this bound once in 10^10 tests.
    #[test]
    fn derived_no_secrets_give_most_keys_the_same_tag() {
        for seed in [11, 78, 135, 172, 344] {
            let hashing = hashing_of_seed(seed);
            for place in 0..32 {
                let commonest = commonest_tag(&hashing, nearly_equal_keys(place).map(identifier));
                assert!(
                    commonest < 160,
                    "{commonest} keys under one tag, seed {seed}, byte {place}"
                );
            }
        }
    }
}
