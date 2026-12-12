# Attested builder

Standalone producer of BitcoinPIR production databases and build
evidence. It is not the serving runtime, not the browser verifier, and
not a multi-builder quorum service.

The locked production commit is the one BitcoinPIR pins in
`PRODUCTION_ORAM_DB_PROOF_V2_PINS` and
`scripts/build_uki_attested_builder_tier3.sh`. Do not copy that hash
into this file. Operator steps that boot this code on VPSBG live in
BitcoinPIR: Flow H in `docs/PRODUCTION_OPERATIONS.md` and
`docs/ATTESTED_BUILDER_TIER3_UKI.md`.

`PLAN.md` is a frozen 2026-06 design note (k-of-n Ed25519 bundles,
Nitro, client strict mode). It is not the current contract.

## What one production run covers

A production generation is one native full-build V2 pipeline:

| Mode | Script | Input |
| --- | --- | --- |
| Snapshot | `scripts/build-snapshot-database.sh` | one Core `dumptxoutset` v2 file + `gettxoutsetinfo muhash` |
| Delta | `scripts/build-delta-database.sh` | two snapshot files + both MuHashes; set-diff is inside this process |

The measured UKI only accepts:

- `MODE=native-full-build-v2-snapshot`
- `MODE=native-full-build-v2-delta`
- `MODE=reattest-existing-v2` (proof-migration only; ineligible for
  production TEE-ORAM)

Native V2 forces `ROOTS_ONLY=0`, `STAGE_SERVER_DB=1`,
`BUILD_EVIDENCE_VERSION=2`. `latest/` is published only after the
runner sees V2, `evidence_mode=full_build`, and no predecessor hashes.

From those inputs the same run emits every serving backend's bytes:

| Backend | Artifacts | Bound in evidence |
| --- | --- | --- |
| DPF-PIR | `batch_pir_cuckoo.bin`, `chunk_pir_cuckoo.bin`, bucket Merkle | `bucket_super_root` |
| HarmonyPIR queries | same INDEX/CHUNK + bucket Merkle as DPF | same `bucket_super_root` |
| OnionPIR | raw tables: packed entries, INDEX bins, cuckoo, leaf hashes, sibling rows, tree-tops (see [OnionPIR tables](#onionpir-tables)) | `onion_super_root` + typed Onion v2 layout |
| Direct ORAM | `oram-direct-inputs/utxo_chunks_{index,}_nodust.bin` and `[direct_oram]` in `server-db/MANIFEST.toml` | server-db manifest hash |

Plus the trust sidecars the BitcoinPIR runtime serves verbatim:

- `server-db/` (server-loadable tree + `MANIFEST.toml`)
- `root-bundle-payload.bin` (v2 payload; scanner-verified Onion layout)
- `build-evidence.bin` / `build-evidence.report-data`
- `build-evidence.sev-snp-report.bin` when `EMIT_SEV_SNP_QUOTE=1`
- `database.manifest.sha256`, `all-artifacts.manifest.sha256`

There is no separate “DPF builder” or “Onion builder”. A collection
assembled after the fact is not a production candidate.

## What this repo does not cover

These are out of scope here, not unfinished backends:

| Concern | Where it actually lives |
| --- | --- |
| Harmony hint blobs | pir1 runtime hint pool; fingerprint-checked in the browser, not a DB-proof family |
| BHTM / trust-chain (`fromMuhash`, block hash) | `Bitcoin-PIR/bhtm` producer; BitcoinPIR `web/public/proofs/trust-chain/` |
| Serving pir1 binary pin | BitcoinPIR `PIR1_PIN` |
| Serving pir2 UKI measurement | BitcoinPIR `PIR2_TIER3_PIN` (runtime UKI, not this image) |
| Formal / EasyCrypt wire-shape | BitcoinPIR `verification/locks/formal-proofs.json` |
| Client k-of-n builder-key quorum | `PLAN.md` Phase 2; not shipped. Production clients pin evidence + builder binary/commit |
| Nitro / TDX guests | not implemented; SEV-SNP `/dev/sev-guest` is the only quote provider |
| Multi-builder diversity | not implemented |
| Development databases | BitcoinPIR `scripts/build_full.sh` / `tools/db-builder` — must not produce a production rotation |

`BUILD_EVIDENCE_VERSION=1` and `ROOTS_ONLY=1` still exist as host/legacy
paths. They are not the production UKI contract. `reattest-existing-v2`
can re-bind already-built serving images and must report
`direct_oram_eligible=no`.

The live BitcoinPIR `940611 -> 948454` lineage is a mixed-provenance
exception retained on that side. Do not rebuild it here to make the
history look uniform.

## How BitcoinPIR consumes the output

BitcoinPIR does not treat this repo as the live pin catalog.

| Evidence | BitcoinPIR pin / lock | Who verifies |
| --- | --- | --- |
| V2 Onion layout + roots | `PRODUCTION_ONION_DB_PROOF_V2_PINS` | browser / WASM; local `db-proof verify` |
| V2 ORAM + producer identity | `PRODUCTION_ORAM_DB_PROOF_V2_PINS` + `verification/locks/generated-proofs.json` | same local v2 path; not `verify-live` |
| Builder SNP report | `web/public/proofs/oram-source/` | `pir-attested-builder verify-build-evidence` |
| DPF / Harmony roots | same V2 `bucket_super_root` | bound in this run's evidence; BitcoinPIR still *transports* them on the v1 opcode |

`proof_dir` vs `proof_v2_dir` is a BitcoinPIR packaging split, not a
second producer. The production UKI emits one V2 sidecar set. It does
not emit a parallel `BUILD_EVIDENCE_VERSION=1` directory. Live DPF and
Harmony clients still fetch `REQ_GET_DB_PROOF` and pin
`PRODUCTION_DB_PROOF_PINS` (no `proofVersion`); that table currently
names the retained mixed-provenance v1 sidecars. A new height therefore
has attested DPF/Harmony *bytes* in the V2 evidence, but no UKI-produced
v1 sidecar for that opcode. Do not invent a second producer to close
that packaging gap, and do not pair a `server-db` from one run with
evidence from another.

## Layout

| Path | Role |
| --- | --- |
| `coremuhash/` | Bitcoin Core MuHash3072 |
| `utxosnapshot/` | Core v2 `dumptxoutset` parser + MuHash gate |
| `dbpipeline/` | Deterministic INDEX/CHUNK/Onion/Merkle stages |
| `rootbundle/` | Canonical payload + optional Ed25519 wrapper |
| `builder/` | `pir-attested-builder` CLI |
| `scripts/build-snapshot-database.sh` | Snapshot orchestration |
| `scripts/build-delta-database.sh` | Delta orchestration |
| `scripts/local-regtest-e2e.sh` | Committed-fixture smoke |
| `scripts/local-mainnet-build.sh` | Owner-host wrapper; not a production authorization |
| `fixtures/` | Golden parser/MuHash vectors |

### Delta set-diff resources

`build-grouped-delta` externally sorts both flat UTXO sets by outpoint, merges
them, and sorts the changes by script before writing the existing grouped-delta
format. Sorting uses 64 MiB runs and at most 16 input runs per merge. Script
counts are spooled separately, so even a single large script group does not
have to fit in memory. Dust filtering, ordering and output bytes are unchanged.

This trades RAM for temporary disk I/O. Scratch files live beside the output
in `<output>.tmp-<pid>.sort/` and are removed when the operation returns, on
success or error; a forcibly terminated process can leave that directory.
The peak includes one sorted endpoint plus both the input and output of a
merge pass for the other endpoint. Each sorted endpoint record occupies 72
bytes, compared with 68 bytes in the flat input. This space is additional to
the two retained flat inputs and the final delta.

### Snapshot aggregation resources

Snapshot address aggregation (`build-utxo-chunks` and `build-onion-pack`) uses
the same bounded external sorter. It reads the flat UTXO set once, filters
dust, and visits one script group at a time. Whale groups are counted without
retaining their full entry lists. Partition order and the input order of
equal-height entries are preserved, so `PARTITIONS` remains a layout parameter,
not a memory-tuning knob. Sorting uses 77 bytes per non-dust UTXO on disk; a
merge can temporarily hold two copies. Scratch lives beside the output and is
removed when the operation returns.

### DPF cuckoo resources

`build-index-cuckoo` and `build-chunk-cuckoo` spool each input record into its
three existing groups, preserving input order. They then load and build one
group at a time rather than retaining the entire input, all group mappings,
and all tables. Hashing, insertion/kick order, anchor headers, and global
bin-count retries are unchanged. A retry rewrites every group at the new
common size. RAM scales with the largest group, not a fixed byte limit.

Spooling uses 75 bytes per index record or 132 bytes per input chunk: about
3.76 GiB and 9.96 GiB respectively at height 948454, additional to inputs and
outputs. These stages run separately, so the two scratch sizes are not added
together. Scratch uses the shared `<output>.tmp-<pid>.sort/` cleanup mechanism
and is removed on normal success/error. A forced termination can leave it.

Local macOS release comparisons on the retained 948454 inputs and snapshot
anchor reduced index peak RSS from 3.70 GiB to 101.5 MiB (45.2 to 34.5 seconds)
and chunk peak RSS from 5.33 GiB to 177.6 MiB (50.9 to 60.2 seconds). Both final
files and reports matched the full-memory implementation; file bytes also
matched the archived SHA-256 manifests. Tests additionally cover legacy,
snapshot and delta headers, empty inputs, global retry after earlier groups
were written, and scratch cleanup.

### OnionPIR tables

The builder writes the raw OnionPIR tables and binds them: packed entries
(`onion_packed_entries.bin`), INDEX bins (`onion_index_bins.bin`), the cuckoo
and meta files, the leaf hashes, the Merkle sibling rows
(`merkle_onion_sib_rows_{index,data}.bin`), tree-tops and roots. It does not
build the NTT-form tables an OnionPIR server reads
(`onion_shared_ntt.bin`, `onion_index_all.bin`,
`merkle_onion_sib_{index,data}.bin`), and it does not link an FHE library.

Those tables are a deterministic function of the raw files and of the
server's FHE parameters. The Onion Merkle root is computed from the raw
bytes (steps 07 to 09), clients verify every answer against it, and the
OnionPIR server is not a TEE, so nothing is gained by building them here.
A serving host derives them with BitcoinPIR's `onion_prepare`, which checks
its output with real queries and records the hash of every raw input.

`ONION_ENTRY_SIZE` (default 7680) is the number of bytes in one OnionPIR
bin. It is a database-format constant bound by the evidence. A server can
serve the database with any FHE parameter set whose plaintexts hold that
many bytes; changing other FHE parameters needs no new build.
`RUN_ONION_FFI=1` is refused.

### Full-build disk budget

Measured on mainnet height 976083 (snapshot of 9,314,184,426 bytes,
`ONION_ENTRY_SIZE=7680`, `PRUNE_INTERMEDIATES=1`, evidence V2, no TEE
quote) on an Apple M2 Ultra with macOS, the output on its internal SSD.
Output bytes were sampled every 15 seconds, hardlinks counted once; the
snapshot is a read-only input on another volume and is added in the last
column.

| Step | Output peak | With the snapshot |
| --- | ---: | ---: |
| 01 materialize UTXO set | 11.04 GB | 20.36 GB |
| 02 UTXO chunks | 19.55 GB | 28.87 GB |
| 03 INDEX cuckoo | 21.53 GB | 30.84 GB |
| 04 CHUNK cuckoo | 36.63 GB | 45.95 GB |
| 05 bucket Merkle | 33.93 GB | 43.24 GB |
| 06 Onion packing | **41.84 GB** | **51.15 GB** |
| 07 to 09 Onion cuckoo and Merkle | 30.46 GB | 39.77 GB |
| 11 root payload | 30.46 GB | 39.77 GB |
| retained at the end | 28.98 GB | 38.29 GB |

The run took 2,110 seconds, 1,586 of them in step 01, with a peak resident
set of 3.30 GB. The same snapshot built with 3328-byte bins and the NTT
step inside the builder (2026-11) took 2,717 seconds, peaked at 69.65 GB
with the snapshot and retained 68.05 GB. This assumes same-filesystem
hardlinks for `server-db/` and Direct ORAM staging; copy fallback needs
more space. OS, tools, filesystem overhead and chain growth need additional
room.

Set `PRUNE_INTERMEDIATES=1` for a full snapshot build to release reproducible
files after their last successful consumer. The default is `0` for archival
builds, which keeps both files below (12.58 GB at height 976083; not
measured as a full run). Roots-only builds keep their existing cleanup
behavior.

| Intermediate | Release point | Rebuild source |
| --- | --- | --- |
| `utxo_set.bin` | After Onion packing (step 06) | Core snapshot, checked against MuHash |
| `onion_index.bin` | After root payload (step 11) | Re-materialized flat UTXOs, same Onion packing parameters |

`onion_index.bin` contributes a named hash to the root payload, so it stays
through step 11. The Merkle sibling rows are part of `server-db/` and are
not released. Direct ORAM inputs and the source snapshot are retained.
`pruned-intermediates.tsv` records each released file's name, byte length,
SHA-256 and last consumer. It is included in the remaining-file manifests
bound by build evidence. Those manifests describe the smaller file inventory;
the root payload and serving bytes remain identical to an unpruned build.

```bash
# With the usual SNAPSHOT / EXPECTED_MUHASH / NETWORK_MAGIC / ANCHOR_HEIGHT:
PRUNE_INTERMEDIATES=1 BUILD_EVIDENCE_VERSION=2 \
  scripts/build-snapshot-database.sh

# Regenerate into a NEW directory outside OUT, without changing its manifests:
python3 scripts/rebuild-snapshot-intermediates.py OUT REBUILT --kind all
```

The rebuild tool also accepts `--kind flat`, `--kind onion-index` or
`--kind sibling-rows`, plus `--snapshot PATH` for a moved snapshot and
`--builder PATH` for the matching builder binary (default: this checkout's
release binary). It checks all requested lengths/hashes before publishing.
Rebuilding the Onion index also produces flat UTXOs and packed entries and
uses the packing sorter's scratch space. At height 948454, allow roughly
26 GB of additional working space for that reconstruction, beyond the
retained generation and source snapshot.
Outputs of earlier builders released the sibling rows as well; `--kind
sibling-rows` regenerates them from the retained leaf hashes without the
snapshot. The tool's temporary products are cleaned on normal return/error.

The lifecycle integration test runs the real regtest pipeline both ways,
verifies v2 evidence, compares payload and serving bytes, checks failed-stage
retention, and regenerates the pruned files:

```bash
cargo build --locked --release -p pir-attested-builder
python3 scripts/test-snapshot-intermediates.py -v
```

## DB V3 (`DB_SCHEMA=3`)

`DB_SCHEMA=3` builds the DB V3 format of BitcoinPIR `docs/DB_V3_DESIGN.md`
from the same snapshot inputs, as a snapshot or as a delta. The default,
`DB_SCHEMA=2`, is the pipeline described above; its stages, flags and output
bytes are unchanged.

```bash
# With the usual SNAPSHOT / EXPECTED_MUHASH / NETWORK_MAGIC / ANCHOR_HEIGHT:
DB_SCHEMA=3 scripts/build-snapshot-database.sh
# With the usual FROM_* / TO_* snapshots, MuHashes and heights:
DB_SCHEMA=3 scripts/build-delta-database.sh
# Snapshot and delta on the committed fixture:
DB_SCHEMA=3 scripts/local-regtest-e2e.sh
```

What changes in the files:

| | DB V2 | DB V3 |
| --- | --- | --- |
| Script key | `HASH160(scriptPubKey)`, 20 bytes | `SHA-256(scriptPubKey)`, 32 bytes |
| Flat UTXO record | 68 bytes | 80 bytes |
| Grouped delta | 20-byte key per script | 32-byte key per script |
| INDEX record / Onion INDEX record | 25 / 27 bytes | 37 / 39 bytes |
| INDEX slot tag | `splitmix64` of the key | first 8 bytes of a keyed SHA-256 (`BitcoinPIR/tag/v3`) |
| Table header magic | legacy | legacy XOR `0x3_0000_0000` (snapshot), `0x4_0000_0000` (delta) |
| Cuckoo seeds | `seed/v1` domain | `seed/v2` domain; an anchor is required |
| Onion Merkle | bin hashes, sibling rows, tree-tops | 8 sibling hashes in the last 256 bytes of every bin, tree-tops |
| `[direct_oram]` in `server-db/MANIFEST.toml` | version 1 | version 2, `script_hash_len = 32` |
| Root payload / evidence | `BuildParamsV2`, BuildEvidence v2 | `BuildParamsV3`, BuildEvidence v3 |

A DB V3 build, snapshot or delta, is a native full build: `ROOTS_ONLY=1`
and `BUILD_EVIDENCE_VERSION=1` or `2` are refused, and `build.env` records
`db_schema=3`. `PRUNE_INTERMEDIATES=1` and
`scripts/rebuild-snapshot-intermediates.py` work as for DB V2. The measured
UKI has no DB V3 mode: it accepts the three `MODE` values listed above and
nothing else, so a DB V3 output is not a production candidate yet.

Every stage whose output depends on the key width takes `--schema-v3`
(`materialize-utxo-set`, `build-utxo-chunks`, `build-index-cuckoo`,
`build-chunk-cuckoo`, `build-bucket-merkle`, `build-onion-pack`,
`build-onion-index-cuckoo`, `build-onion-data-cuckoo`,
`build-onion-merkle`, and for a delta `build-grouped-delta`,
`build-delta-chunks`, `build-delta-onion-pack`); the payload and the
evidence are written by `build-root-bundle-payload-v3` and
`write-build-evidence-v3`, or `build-delta-root-bundle-payload-v3` and
`write-delta-build-evidence-v3`. The two schemas cannot be mixed by
accident:

- A DB V3 record file is installed with a `<file>.schema` marker (`3\n`)
  beside it: `utxo_set.bin` (`from_utxo_set.bin` and `to_utxo_set.bin` in a
  delta), `delta_grouped.bin`, `utxo_chunks_index_nodust.bin`,
  `onion_index.bin`. A DB V2 stage refuses a marked input and a DB V3 stage
  an unmarked one. Chunks and packed entries go by the marker of their
  INDEX records, cuckoo tables by their header magic.
- The marker of the Direct ORAM INDEX is staged with it in
  `oram-direct-inputs/`.
- `build-root-bundle-payload` (v1) and `-v2` refuse DB V3 tables, and the
  `-v3` commands refuse DB V2 ones.

`build-onion-merkle --schema-v3` writes the Merkle paths into
`onion_index_bins.bin` and `onion_packed_entries.bin` in place. It first
requires every path area to be zero, so it runs once per build, and the two
files have their final bytes only after it. The wrapper therefore hashes,
links and stages them after step 09 only (step 12 of a delta). A DB V3 `server-db/` holds no
`onion_*_bin_hashes.bin` and no `merkle_onion_sib_rows_*.bin`.

### Agreement with the BitcoinPIR reference

The format was checked against the frozen BitcoinPIR DB V3 reference
binaries (8-byte tag) on the regtest fixture, on synthetic snapshots with
whales and multi-level trees, and on mainnet height 976083:

- `utxo_set.bin`, the anchor and every OnionPIR file, including
  `merkle_onion_root.bin`, are byte-identical to the reference build.
- The reference `gen_1_build_utxo_chunks` writes script groups in the
  iteration order of a randomly seeded `HashMap`, so its chunk and INDEX
  files, both DPF cuckoo tables and the bucket Merkle files differ between
  two of its own runs. This builder writes them in a fixed order
  (partition, then script key). Its chunk and INDEX files hold the same
  groups as the reference files, and the reference cuckoo and bucket Merkle
  tools reproduce its DPF tables and roots byte for byte from them.
- The reference Onion INDEX cuckoo stops after 5,000 kicks and aborts; this
  builder tries 10,000 and then retries with more bins, as it does for
  DB V2. The outputs differ only on inputs the reference cannot build.
- BitcoinPIR's verifiers (`BuildEvidenceV3`, `BuildParamsV3`,
  `onion_merkle_v3::verify_path`, `DbManifest::load_and_verify` and
  `bpir-admin db-proof verify`) accept the output.

A delta has one more difference. The reference derives its grouped delta
from block files (`delta_gen_0`) and writes the scripts in `HashMap` order;
this builder derives it from the two snapshots and writes them sorted by
script key, as it does for DB V2. Given this builder's grouped delta, the
reference delta tools (`delta_gen_1`, `delta_gen_1_onion`, then the cuckoo
and Merkle stages) write the same chunk, INDEX, DPF and OnionPIR files byte
for byte, on the regtest-derived delta and on a synthetic delta with
too-large scripts and an Onion whale. The grouped delta itself was checked
against an independent set-diff of the two flat files, not against the
reference. No mainnet delta was built.

`scripts/local-regtest-e2e-v3.sh` pins these values for the committed
fixture.

### DB V3 resources

Measured on mainnet height 976083 (the snapshot of the disk-budget table
above, `ONION_ENTRY_SIZE=7680`, `PRUNE_INTERMEDIATES=0`, evidence v3, no TEE
quote) on the same machine, the output on an external volume, sampled every
15 seconds, hardlinks counted once:

| | Output | With the snapshot |
| --- | ---: | ---: |
| Peak (step 06, Onion packing) | 51.85 GB | 61.16 GB |
| Retained at the end | 45.01 GB | 54.33 GB |

The run took 2,148 seconds, 1,533 of them in step 01, with a peak resident
set of 4.41 GB. The retained output includes `utxo_set.bin` (13.06 GB,
80-byte records) and `onion_index.bin` (2.14 GB), which
`PRUNE_INTERMEDIATES=1` releases; a pruned DB V3 build was not measured at
this height. `server-db/` is 24.45 GB and the Direct ORAM inputs 5.34 GB,
both hardlinks of files counted above.

## Commands

```bash
cargo test --workspace
scripts/local-regtest-e2e.sh
```

Inspect or verify a finished output:

```bash
pir-attested-builder inspect-build-evidence OUT/build-evidence.bin
pir-attested-builder verify-build-evidence OUT/build-evidence.bin \
  --snapshot SNAPSHOT --builder-bin BIN \
  --payload OUT/root-bundle-payload.bin \
  --database-manifest OUT/database.manifest.sha256 \
  --all-artifacts-manifest OUT/all-artifacts.manifest.sha256 \
  --server-db-manifest OUT/server-db/MANIFEST.toml \
  --expected-muhash MUHASH \
  --expected-anchor-height HEIGHT \
  --sev-snp-report OUT/build-evidence.sev-snp-report.bin
```

`--expect-*` values come from the independently accepted generation
record, never from a live PIR server.

Wire-format changes to `rootbundle` follow
`rootbundle/COMPATIBILITY.md`.
