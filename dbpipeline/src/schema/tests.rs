use super::*;

fn fixture(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dbpipeline-schema-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}

/// The known-answer vectors of the reference (`pir_core::hash`).
#[test]
fn db_v3_hashes_match_the_reference_vectors() {
    let sh: Vec<u8> = (0..32).collect();
    assert_eq!(hash_for_group_v3(&sh, 0), 0xd84481e5e52ef03d);
    assert_eq!(hash_for_group_v3(&sh, 1), 0x2521b9d86777ccd1);
    assert_eq!(hash_for_group_v3(&sh, 2), 0x3b4e964d1e395438);
    assert_eq!(derive_groups_3_v3(&sh, 75), [18, 41, 51]);
    let key = derive_cuckoo_key(0x71a2ef38b4c90d15, 3, 1);
    assert_eq!(key, 0xa6bd4e9214b7a32f);
    assert_eq!(cuckoo_hash_v3(&sh, key, 1009), 972);
    assert_eq!(
        compute_tag_v3(0x0123456789abcdef, &sh),
        [0x20, 0x29, 0x90, 0x33, 0x7b, 0xb3, 0xfd, 0xb7]
    );
}

#[test]
fn schema_selects_widths_hashes_and_tags() {
    assert_eq!(Schema::default(), Schema::V2);
    for (schema, key, flat, index, onion_index) in
        [(Schema::V2, 20, 68, 25, 27), (Schema::V3, 32, 80, 37, 39)]
    {
        assert_eq!(schema.script_hash_size(), key);
        assert_eq!(schema.flat_entry_size(), flat);
        assert_eq!(schema.index_record_size(), index);
        assert_eq!(schema.onion_index_record_size(), onion_index);
    }
    assert_eq!(GROUP_SORT_RECORD_SIZE, 77);
    assert_eq!(GROUP_SORT_RECORD_SIZE_V3, 89);

    let sh: Vec<u8> = (0..32).collect();
    // DB V2 reads the first 20 bytes only; DB V3 mixes all four words.
    assert_eq!(
        Schema::V2.derive_groups_3(&sh, 75),
        derive_groups_3(&sh[..20], 75)
    );
    assert_eq!(Schema::V3.derive_groups_3(&sh, 75), [18, 41, 51]);
    assert_eq!(
        Schema::V2.cuckoo_hash(&sh, 7, 1009),
        cuckoo_hash(&sh[..20], 7, 1009)
    );
    assert_eq!(Schema::V3.cuckoo_hash(&sh, 0xa6bd4e9214b7a32f, 1009), 972);
    assert_eq!(
        Schema::V2.tag(29, &sh),
        compute_tag(29, &sh[..20]).to_le_bytes()
    );
    assert_eq!(
        Schema::V3.tag(0x0123456789abcdef, &sh),
        [0x20, 0x29, 0x90, 0x33, 0x7b, 0xb3, 0xfd, 0xb7]
    );
    // The seed is inside the hash: another seed is another tag, and the last
    // 12 key bytes matter.
    assert_ne!(Schema::V3.tag(1, &sh), Schema::V3.tag(2, &sh));
    let mut other = sh.clone();
    other[31] ^= 1;
    assert_ne!(Schema::V3.tag(1, &sh), Schema::V3.tag(1, &other));
    assert_ne!(
        Schema::V3.derive_groups_3(&sh, 1 << 20),
        Schema::V3.derive_groups_3(&other, 1 << 20)
    );
}

#[test]
fn onion_payload_leaves_the_merkle_path() {
    assert_eq!(ONION_MERKLE_PATH_BYTES, 256);
    assert_eq!(Schema::V2.onion_payload_size(7_680).unwrap(), 7_680);
    assert_eq!(Schema::V3.onion_payload_size(7_680).unwrap(), 7_424);
    assert_eq!(Schema::V3.onion_payload_size(257).unwrap(), 1);
    for too_small in [0, 255, 256] {
        assert!(matches!(
            Schema::V3.onion_payload_size(too_small),
            Err(PipelineError::InvalidOnionEntrySize(n)) if n == too_small
        ));
    }
}

#[test]
fn header_magics_tell_the_schemas_apart() {
    let snapshot = HeaderAnchorBytes::Snapshot([7; CHAIN_ANCHOR_BYTES]);
    let delta = HeaderAnchorBytes::Delta([9; DELTA_ANCHOR_BYTES]);
    for legacy in [
        INDEX_CUCKOO_MAGIC,
        CHUNK_CUCKOO_MAGIC,
        ONION_DATA_CUCKOO_MAGIC,
        ONION_INDEX_META_MAGIC,
    ] {
        // DB V2 magics are the ones the existing writers emit.
        assert_eq!(Schema::V2.magic(legacy, None).unwrap(), legacy);
        assert_eq!(
            Schema::V2.magic(legacy, Some(&snapshot)).unwrap(),
            legacy ^ ANCHOR_MAGIC_SNAPSHOT_XOR
        );
        assert_eq!(
            Schema::V2.magic(legacy, Some(&delta)).unwrap(),
            legacy ^ ANCHOR_MAGIC_DELTA_XOR
        );
        let v3_snapshot = Schema::V3.magic(legacy, Some(&snapshot)).unwrap();
        let v3_delta = Schema::V3.magic(legacy, Some(&delta)).unwrap();
        assert_eq!(v3_snapshot, legacy ^ 0x0000_0003_0000_0000);
        assert_eq!(v3_delta, legacy ^ 0x0000_0004_0000_0000);
        assert!(matches!(
            Schema::V3.magic(legacy, None),
            Err(PipelineError::SchemaRequiresAnchor)
        ));

        assert_eq!(Schema::V2.anchor_len(legacy, legacy), Some(0));
        assert_eq!(
            Schema::V2.anchor_len(legacy ^ ANCHOR_MAGIC_SNAPSHOT_XOR, legacy),
            Some(CHAIN_ANCHOR_BYTES)
        );
        assert_eq!(
            Schema::V2.anchor_len(legacy ^ ANCHOR_MAGIC_DELTA_XOR, legacy),
            Some(DELTA_ANCHOR_BYTES)
        );
        assert_eq!(
            Schema::V3.anchor_len(v3_snapshot, legacy),
            Some(CHAIN_ANCHOR_BYTES)
        );
        assert_eq!(
            Schema::V3.anchor_len(v3_delta, legacy),
            Some(DELTA_ANCHOR_BYTES)
        );
        // Neither schema reads the other's magic, nor an unknown one.
        for magic in [v3_snapshot, v3_delta, legacy ^ 0x0000_0005_0000_0000] {
            assert_eq!(Schema::V2.anchor_len(magic, legacy), None);
        }
        for magic in [
            legacy,
            legacy ^ ANCHOR_MAGIC_SNAPSHOT_XOR,
            legacy ^ ANCHOR_MAGIC_DELTA_XOR,
            legacy ^ 0x0000_0005_0000_0000,
        ] {
            assert_eq!(Schema::V3.anchor_len(magic, legacy), None);
        }
    }
}

/// The cases of the reference's `tag_check` tests.
#[test]
fn tag_check_refuses_a_shared_or_zero_tag() {
    assert!(check_group_tags("INDEX", 3, &mut []).is_ok());
    assert!(check_group_tags("INDEX", 3, &mut [5]).is_ok());
    assert!(check_group_tags("INDEX", 3, &mut [9, 1, 5, u64::MAX]).is_ok());
    assert!(matches!(
        check_group_tags("INDEX", 3, &mut [9, 1, 5, 9, 2]),
        Err(PipelineError::SharedIndexTag {
            table: "INDEX",
            group_id: 3,
            tag: 9
        })
    ));
    assert!(matches!(
        check_group_tags("OnionPIR INDEX", 74, &mut [9, 0, 5]),
        Err(PipelineError::ZeroIndexTag {
            table: "OnionPIR INDEX",
            group_id: 74
        })
    ));
    // The zero tag is reported before a shared one, as in the reference.
    assert!(matches!(
        check_group_tags("INDEX", 0, &mut [4, 4, 0]),
        Err(PipelineError::ZeroIndexTag { .. })
    ));
    let message = PipelineError::SharedIndexTag {
        table: "INDEX",
        group_id: 3,
        tag: 0xab,
    }
    .to_string();
    assert!(message.contains("[INDEX] PBC group 3"));
    assert!(message.contains("00000000000000ab"));
    assert!(message.contains("build at another height"));
}

#[test]
fn markers_bind_a_headerless_file_to_its_schema() {
    let dir = fixture("markers");
    let artifact = dir.join("utxo_set.bin");
    std::fs::write(&artifact, [0u8; 80]).unwrap();
    assert_eq!(
        schema_marker_path(&artifact),
        dir.join("utxo_set.bin.schema")
    );

    // Unmarked: a DB V2 artifact.
    require_schema_marker(&artifact, Schema::V2).unwrap();
    let err = require_schema_marker(&artifact, Schema::V3).unwrap_err();
    assert!(matches!(err, PipelineError::SchemaMismatch { .. }));
    assert!(err.to_string().contains("is not marked DB V3"));
    refuse_stale_schema_marker(&artifact).unwrap();

    // DB V2 records nothing, so its directories are unchanged.
    record_schema_marker(&artifact, Schema::V2).unwrap();
    assert!(!schema_marker_path(&artifact).exists());

    record_schema_marker(&artifact, Schema::V3).unwrap();
    assert_eq!(
        std::fs::read(schema_marker_path(&artifact)).unwrap(),
        b"3\n"
    );
    require_schema_marker(&artifact, Schema::V3).unwrap();
    let err = require_schema_marker(&artifact, Schema::V2).unwrap_err();
    assert!(err.to_string().contains("is a DB V3 artifact"));
    assert!(matches!(
        refuse_stale_schema_marker(&artifact),
        Err(PipelineError::OutputExists(path)) if path == schema_marker_path(&artifact)
    ));

    // A marker with other content is neither schema.
    std::fs::write(schema_marker_path(&artifact), b"2\n").unwrap();
    for schema in [Schema::V2, Schema::V3] {
        let err = require_schema_marker(&artifact, schema).unwrap_err();
        assert!(err.to_string().contains("schema marker is not `3`"));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn files_without_script_keys_take_the_marker_of_their_records() {
    let dir = fixture("siblings");
    for (file, records) in [
        (UTXO_CHUNKS_FILENAME, UTXO_CHUNKS_INDEX_FILENAME),
        (DELTA_CHUNKS_FILENAME, DELTA_INDEX_FILENAME),
        (ONION_PACKED_ENTRIES_FILENAME, ONION_INDEX_FILENAME),
    ] {
        let path = dir.join(file);
        assert_eq!(sibling_index_records(&path), Some(dir.join(records)));
        require_sibling_schema_marker(&path, Schema::V2).unwrap();
        assert!(require_sibling_schema_marker(&path, Schema::V3).is_err());
        record_schema_marker(dir.join(records), Schema::V3).unwrap();
        require_sibling_schema_marker(&path, Schema::V3).unwrap();
        assert!(require_sibling_schema_marker(&path, Schema::V2).is_err());
    }
    // Any other name: DB V2 keeps accepting it, DB V3 cannot tell.
    let other = dir.join("chunk-input");
    assert_eq!(sibling_index_records(&other), None);
    require_sibling_schema_marker(&other, Schema::V2).unwrap();
    let err = require_sibling_schema_marker(&other, Schema::V3).unwrap_err();
    assert!(err.to_string().contains("has no INDEX records beside it"));
    std::fs::remove_dir_all(dir).unwrap();
}
