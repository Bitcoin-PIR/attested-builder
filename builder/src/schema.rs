//! The `--schema-v3` flag and the DB V3 seeds of a chain or delta anchor.
//!
//! Every stage builds DB V3. The stage subcommands accept `--schema-v3` and
//! ignore it, so callers that pass it keep working; other subcommands refuse
//! it.

use rootbundle::seed_domain;

pub const SCHEMA_V3_FLAG: &str = "--schema-v3";

/// Subcommands that accept `--schema-v3`.
const SCHEMA_COMMANDS: &[&str] = &[
    "materialize-utxo-set",
    "build-utxo-chunks",
    "build-onion-pack",
    "build-grouped-delta",
    "build-delta-chunks",
    "build-delta-onion-pack",
    "build-onion-data-cuckoo",
    "build-onion-index-cuckoo",
    "build-onion-merkle",
    "build-index-cuckoo",
    "build-chunk-cuckoo",
    "build-bucket-merkle",
];

/// Remove `--schema-v3` from the arguments of a subcommand that accepts it.
/// The flag may stand anywhere after the subcommand. `Err` names a
/// subcommand that does not take it.
pub fn take_schema_flag(args: &mut Vec<String>) -> Result<(), String> {
    let before = args.len();
    let mut position = 0;
    args.retain(|arg| {
        position += 1;
        position <= 2 || arg != SCHEMA_V3_FLAG
    });
    if args.len() == before {
        return Ok(());
    }
    let command = args.get(1).map(String::as_str).unwrap_or_default();
    if SCHEMA_COMMANDS.contains(&command) {
        Ok(())
    } else {
        Err(format!("{command} does not take {SCHEMA_V3_FLAG}"))
    }
}

/// Seeds of a snapshot's tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotSeeds {
    pub index_master: u64,
    pub chunk_master: u64,
    pub index_tag: u64,
}

/// Seeds of a delta's tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaSeeds {
    pub index_master: u64,
    pub chunk_master: u64,
    pub index_tag: u64,
}

/// The DB V3 seeds of a snapshot's tables, from the `seed/v2` domain.
pub fn snapshot_seeds(anchor: &rootbundle::ChainAnchor) -> SnapshotSeeds {
    let derive = |domain| rootbundle::derive_snapshot_seed_u64_v3(domain, anchor);
    SnapshotSeeds {
        index_master: derive(seed_domain::INDEX_CUCKOO_MASTER),
        chunk_master: derive(seed_domain::CHUNK_CUCKOO_MASTER),
        index_tag: derive(seed_domain::INDEX_TAG_FINGERPRINT),
    }
}

/// The DB V3 seeds of a delta's tables; see [`snapshot_seeds`].
pub fn delta_seeds(anchor: &rootbundle::DeltaAnchor) -> DeltaSeeds {
    let derive = |domain| rootbundle::derive_delta_seed_u64_v3(domain, anchor);
    DeltaSeeds {
        index_master: derive(seed_domain::INDEX_CUCKOO_MASTER),
        chunk_master: derive(seed_domain::CHUNK_CUCKOO_MASTER),
        index_tag: derive(seed_domain::INDEX_TAG_FINGERPRINT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn schema_flag_is_accepted_and_dropped_at_any_position_of_a_stage() {
        for position in 2..=4 {
            let mut argv = args(&["bin", "build-utxo-chunks", "in.bin", "out"]);
            argv.insert(position, SCHEMA_V3_FLAG.into());
            assert_eq!(take_schema_flag(&mut argv), Ok(()));
            assert_eq!(argv, args(&["bin", "build-utxo-chunks", "in.bin", "out"]));
        }
        let mut argv = args(&["bin", "build-utxo-chunks", "in.bin", "out"]);
        assert_eq!(take_schema_flag(&mut argv), Ok(()));
        assert_eq!(argv.len(), 4);
        for command in SCHEMA_COMMANDS {
            let mut argv = args(&["bin", command, "x", SCHEMA_V3_FLAG]);
            assert_eq!(take_schema_flag(&mut argv), Ok(()), "{command}");
            assert_eq!(argv, args(&["bin", command, "x"]));
        }
    }

    #[test]
    fn schema_flag_is_refused_by_commands_without_a_schema() {
        for command in [
            "verify-snapshot",
            "build-root-bundle-payload-v3",
            "write-build-evidence-v3",
        ] {
            let mut argv = args(&["bin", command, "snap.dat", SCHEMA_V3_FLAG, "00"]);
            assert!(take_schema_flag(&mut argv)
                .unwrap_err()
                .contains(&format!("{command} does not take --schema-v3")));
        }
        // Not a flag in the subcommand position.
        let mut argv = args(&["bin", SCHEMA_V3_FLAG]);
        assert_eq!(take_schema_flag(&mut argv), Ok(()));
        assert_eq!(argv.len(), 2);
    }

    /// The reference vectors of `pir_core::seeds` for the regtest fixture
    /// anchor (height 111), as printed by its DB V3 stages.
    #[test]
    fn v3_seeds_match_the_reference() {
        let mut block_hash =
            hex::decode("4e4003e955a41b187ad32e26fc837a98ca284df84ca3bbea19e6d164b3ebb3e7")
                .unwrap();
        block_hash.reverse();
        let anchor = rootbundle::ChainAnchor {
            block_hash: block_hash.try_into().unwrap(),
            height: 111,
        };
        let v3 = snapshot_seeds(&anchor);
        assert_eq!(v3.index_master, 0x226a_4c96_c67f_3928);
        assert_eq!(v3.index_tag, 0x0350_f7ae_32fc_9de5);
        assert_eq!(v3.chunk_master, 0x4f07_49fc_a757_7dc2);

        let delta = rootbundle::DeltaAnchor {
            from: anchor,
            to: rootbundle::ChainAnchor {
                block_hash: [0xcd; 32],
                height: 112,
            },
        };
        let seeds = delta_seeds(&delta);
        assert_eq!(
            seeds.index_tag,
            rootbundle::derive_delta_seed_u64_v3(seed_domain::INDEX_TAG_FINGERPRINT, &delta)
        );
        assert_eq!(
            seeds.index_master,
            rootbundle::derive_delta_seed_u64_v3(seed_domain::INDEX_CUCKOO_MASTER, &delta)
        );
        assert_eq!(
            seeds.chunk_master,
            rootbundle::derive_delta_seed_u64_v3(seed_domain::CHUNK_CUCKOO_MASTER, &delta)
        );
        assert_ne!(seeds.index_master, v3.index_master);
    }
}
