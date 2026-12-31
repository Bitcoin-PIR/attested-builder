use ed25519_dalek::SigningKey;
use rootbundle::{
    sign_root_bundle, BuildKind, BuildParamsV4, ChainAnchor, NamedRoot, RootBundlePayload,
    SignedRootBundle,
};

/// The `params_hash` field of the payload vector: an opaque 32-byte value to
/// the payload encoding.
const VECTOR_PARAMS_HASH: &str = "375e7a9fed689aea244526915a84a503d074158ec1f28fee50c537e4408e4f6c";

fn payload() -> RootBundlePayload {
    RootBundlePayload {
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Snapshot,
        from_anchor: ChainAnchor {
            block_hash: [0; 32],
            height: 0,
        },
        anchor: ChainAnchor {
            block_hash: [0xab; 32],
            height: 950_000,
        },
        utxo_muhash: [0xcd; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: hex::decode(VECTOR_PARAMS_HASH).unwrap().try_into().unwrap(),
        issued_at: 1_780_000_000,
        roots: vec![
            NamedRoot {
                label: "dpf/chunk/super_root".into(),
                root: [2; 32],
            },
            NamedRoot {
                label: "dpf/index/super_root".into(),
                root: [1; 32],
            },
            NamedRoot {
                label: "onion/super_root".into(),
                root: [3; 32],
            },
        ],
    }
}

#[test]
fn v1_payload_and_signed_bundle_are_byte_stable() {
    let payload = payload();
    let key0 = SigningKey::from_bytes(&[7; 32]);
    let key1 = SigningKey::from_bytes(&[9; 32]);
    let bundle = SignedRootBundle {
        signatures: vec![
            sign_root_bundle(&payload, &key0).unwrap(),
            sign_root_bundle(&payload, &key1).unwrap(),
        ],
        payload,
    };

    let expected_payload = include_str!("../testdata/v1_payload.hex").trim();
    let expected_bundle = include_str!("../testdata/v1_bundle.hex").trim();
    assert_eq!(
        hex::encode(bundle.payload.encode().unwrap()),
        expected_payload
    );
    assert_eq!(hex::encode(bundle.encode().unwrap()), expected_bundle);

    let decoded = SignedRootBundle::decode(&hex::decode(expected_bundle).unwrap()).unwrap();
    assert_eq!(decoded.encode().unwrap(), bundle.encode().unwrap());
    let trusted: Vec<[u8; 32]> = include_str!("../testdata/v1_trusted_keys.hex")
        .lines()
        .map(|line| hex::decode(line).unwrap().try_into().unwrap())
        .collect();
    assert_eq!(decoded.verify_quorum(&trusted, 2), Ok(2));
}

/// The DB V4 build-params preimage and hash. Shared with BitcoinPIR:
/// `vendor/rootbundle`, `pir-db-attest` and the web verifier assert the same
/// bytes.
#[test]
fn v4_build_params_are_byte_stable_and_bind_the_onion_bins() {
    let params = BuildParamsV4::current(3_328, 964_962, 10_452, 38_572);
    assert_eq!(
        hex::encode(params.encode()),
        "040050002000200025002800010008002700000d00004b0050000f00cc0020000800020062b90e00d4280000ac960000"
    );
    assert_eq!(
        hex::encode(params.params_hash()),
        "83f0dd1118c039905b3155c83b0e9921cd035623827d20fe43850948774c9a64"
    );
    assert_eq!(
        hex::encode(
            BuildParamsV4 {
                onion_entry_size: 7_680,
                ..params
            }
            .params_hash()
        ),
        "f75c99e261faa3b7939d7efac822ae17494c44e8b83d61fc719772124001fa2c"
    );

    let mut changed = [params; 4];
    changed[0].onion_entry_size += 32;
    changed[1].onion_total_packed_entries += 1;
    changed[2].onion_index_bins_per_table += 1;
    changed[3].onion_chunk_bins_per_table += 1;
    for other in changed {
        assert_ne!(other.params_hash(), params.params_hash());
    }
}
