# Root bundle compatibility policy

`rootbundle` is a wire-format and trust-boundary crate. Changes to its
canonical payload, signing preimage, decoder, or quorum semantics require:

1. updating the checked-in vectors under `testdata/` with the
   `golden_vector` example;
2. explaining why existing production bundle bytes remain accepted, or
   introducing a new explicitly versioned format and signing domain;
3. passing both the rootbundle compatibility job and the complete workspace
   test job; and
4. cutting a protected `rootbundle-vMAJOR.MINOR.PATCH` tag before downstream
   consumers move their exact git revision.

The seeds used by the golden vector are public test constants. They are not
builder credentials. Downstream compatibility tests should verify the exact
payload and signed-bundle hex from this directory before removing any local
copy of the implementation.

The payload vector (`testdata/v1_*.hex`, payload version 1 under the
`root-bundle/v1` signing domain) carries a fixed 32-byte `params_hash`: the
payload encoding treats it as an opaque value, whatever build-parameter
encoding produced it.

## DB V4 build parameters

`BuildParamsV4` (`src/v4.rs`) is the build-parameter encoding of DB V4
(OnionPIR-only, no DPF cuckoo or bucket Merkle fields), with its own hash
domain, `BPIR_BUILD_PARAMS_V4\0`. The seed domain remains
`SEED_TAG_PREFIX_V2` (`BitcoinPIR/seed/v2/`).

The encoding is 48 bytes. `index_slots_per_bin` is
`(onion_entry_size - 256) / 15`, followed by the three Onion dimensions
(`onion_total_packed_entries`, `onion_index_bins_per_table`,
`onion_chunk_bins_per_table`).

The V4 preimage and hash vectors in `tests/golden_vectors.rs` are shared with
the BitcoinPIR repository (`vendor/rootbundle`, `pir-db-attest` and the web
verifier assert the same bytes).

## Versions

- `rootbundle-v0.1.0`: payload, signing preimage and quorum verification;
  the DB V2 build-parameter encodings `BuildParamsV1` and `BuildParamsV2`
  and the `BitcoinPIR/seed/v1/` seed domain.
- `rootbundle-v0.2.0`: adds `BuildParamsV3` and the DB V3 seed functions.
- `rootbundle-v0.3.0`: DB V3 only. `BuildParamsV1`, `BuildParamsV2`,
  `TableParamsV1`, their hash domains, `SEED_TAG_PREFIX_V1`,
  `SnapshotSeeds`, `DeltaSeeds`, `derive_snapshot_seed_u64` and
  `derive_delta_seed_u64` are not in this version. The payload encoding,
  signing preimage, decoder, quorum semantics, `BuildParamsV3` and the DB V3
  seed functions are byte-for-byte those of `v0.2.0`: the checked-in vectors
  are unchanged.
- `rootbundle-v0.4.0`: DB V4 only (OnionPIR-only). Replaces `BuildParamsV3`
  with the 48-byte `BuildParamsV4`. The payload encoding, signing preimage,
  decoder, quorum semantics and `seed/v2` seed functions are unchanged.
