//! DB schema selection of the CLI: the `--schema-v3` flag and the seed
//! domain that goes with it.

use dbpipeline::Schema;
use rootbundle::seed_domain;

pub const SCHEMA_V3_FLAG: &str = "--schema-v3";

/// Subcommands whose output depends on the DB schema.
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

/// Remove `--schema-v3` from the arguments of a subcommand that takes it and
/// return the schema it selects. The flag may stand anywhere after the
/// subcommand. `Err` names a subcommand that does not take it.
pub fn take_schema_flag(args: &mut Vec<String>) -> Result<Schema, String> {
    let before = args.len();
    let mut position = 0;
    args.retain(|arg| {
        position += 1;
        position <= 2 || arg != SCHEMA_V3_FLAG
    });
    if args.len() == before {
        return Ok(Schema::V2);
    }
    let command = args.get(1).map(String::as_str).unwrap_or_default();
    if SCHEMA_COMMANDS.contains(&command) {
        Ok(Schema::V3)
    } else {
        Err(format!("{command} does not take {SCHEMA_V3_FLAG}"))
    }
}

/// Snapshot seeds of `schema`: DB V3 tables are seeded from their own
/// domain, so they never share a cuckoo or tag seed with the DB V2 tables of
/// the same anchor.
pub fn snapshot_seeds(
    schema: Schema,
    anchor: &rootbundle::ChainAnchor,
) -> rootbundle::SnapshotSeeds {
    match schema {
        Schema::V2 => rootbundle::SnapshotSeeds::derive(anchor),
        Schema::V3 => {
            let derive = |domain| rootbundle::derive_snapshot_seed_u64_v3(domain, anchor);
            rootbundle::SnapshotSeeds {
                index_master: derive(seed_domain::INDEX_CUCKOO_MASTER),
                chunk_master: derive(seed_domain::CHUNK_CUCKOO_MASTER),
                index_tag: derive(seed_domain::INDEX_TAG_FINGERPRINT),
                merkle_data_master: derive(seed_domain::MERKLE_DATA_CUCKOO_MASTER),
            }
        }
    }
}

/// Delta seeds of `schema`; see [`snapshot_seeds`].
pub fn delta_seeds(schema: Schema, anchor: &rootbundle::DeltaAnchor) -> rootbundle::DeltaSeeds {
    match schema {
        Schema::V2 => rootbundle::DeltaSeeds::derive(anchor),
        Schema::V3 => {
            let derive = |domain| rootbundle::derive_delta_seed_u64_v3(domain, anchor);
            rootbundle::DeltaSeeds {
                index_master: derive(seed_domain::INDEX_CUCKOO_MASTER),
                chunk_master: derive(seed_domain::CHUNK_CUCKOO_MASTER),
                index_tag: derive(seed_domain::INDEX_TAG_FINGERPRINT),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn schema_flag_is_taken_from_any_position_of_a_schema_command() {
        for position in 2..=4 {
            let mut argv = args(&["bin", "build-utxo-chunks", "in.bin", "out"]);
            argv.insert(position, SCHEMA_V3_FLAG.into());
            assert_eq!(take_schema_flag(&mut argv), Ok(Schema::V3));
            assert_eq!(argv, args(&["bin", "build-utxo-chunks", "in.bin", "out"]));
        }
        let mut argv = args(&["bin", "build-utxo-chunks", "in.bin", "out"]);
        assert_eq!(take_schema_flag(&mut argv), Ok(Schema::V2));
        assert_eq!(argv.len(), 4);
    }

    #[test]
    fn schema_flag_is_refused_by_commands_without_a_schema() {
        let mut argv = args(&["bin", "verify-snapshot", "snap.dat", SCHEMA_V3_FLAG, "00"]);
        assert!(take_schema_flag(&mut argv)
            .unwrap_err()
            .contains("verify-snapshot does not take --schema-v3"));
        // Not a flag in the subcommand position.
        let mut argv = args(&["bin", SCHEMA_V3_FLAG]);
        assert_eq!(take_schema_flag(&mut argv), Ok(Schema::V2));
        assert_eq!(argv.len(), 2);
    }

    /// The reference vectors of `pir_core::seeds` for the regtest fixture
    /// anchor (height 111), as printed by its DB V3 stages.
    #[test]
    fn v3_seeds_use_their_own_domain() {
        let mut block_hash =
            hex::decode("4e4003e955a41b187ad32e26fc837a98ca284df84ca3bbea19e6d164b3ebb3e7")
                .unwrap();
        block_hash.reverse();
        let anchor = rootbundle::ChainAnchor {
            block_hash: block_hash.try_into().unwrap(),
            height: 111,
        };
        let v3 = snapshot_seeds(Schema::V3, &anchor);
        assert_eq!(v3.index_master, 0x226a_4c96_c67f_3928);
        assert_eq!(v3.index_tag, 0x0350_f7ae_32fc_9de5);
        assert_eq!(v3.chunk_master, 0x4f07_49fc_a757_7dc2);
        let v2 = snapshot_seeds(Schema::V2, &anchor);
        assert_eq!(v2, rootbundle::SnapshotSeeds::derive(&anchor));
        assert_ne!(v2.index_master, v3.index_master);
        assert_ne!(v2.index_tag, v3.index_tag);
        assert_ne!(v2.chunk_master, v3.chunk_master);

        let delta = rootbundle::DeltaAnchor {
            from: anchor,
            to: rootbundle::ChainAnchor {
                block_hash: [0xcd; 32],
                height: 112,
            },
        };
        let v3 = delta_seeds(Schema::V3, &delta);
        let v2 = delta_seeds(Schema::V2, &delta);
        assert_eq!(v2, rootbundle::DeltaSeeds::derive(&delta));
        assert_ne!(v2.index_master, v3.index_master);
        assert_eq!(
            v3.index_tag,
            rootbundle::derive_delta_seed_u64_v3(seed_domain::INDEX_TAG_FINGERPRINT, &delta)
        );
    }
}
