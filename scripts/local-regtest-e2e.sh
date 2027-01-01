#!/usr/bin/env bash
# Deterministic local end-to-end smoke of the DB V4 pipeline on the tiny
# committed regtest fixture.
#
# DB V4 is OnionPIR-only: it keys scripts by SHA-256(scriptPubKey), tags INDEX
# slots with a keyed SHA-256, and stores the OnionPIR Merkle paths inside the
# bins. This runs the snapshot wrapper as a native full build with
# BuildEvidence v4, twice (once with DB_SCHEMA=4, once with DB_SCHEMA unset),
# then the delta wrapper on a second snapshot derived from the fixture, and
# pins what they must produce.
#
# It also checks what the wrappers and the stages refuse, and a signed root
# bundle's build receipt. A plain-host smoke: no SEV device, so no platform
# quote; the test-only Ed25519 key is not production trust.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)

case "${DB_SCHEMA:-4}" in
    4) ;;
    *) printf 'error: DB_SCHEMA must be 4 (DB V4 is the only schema), got: %s\n' "$DB_SCHEMA" >&2; exit 1 ;;
esac

FIXTURE=${FIXTURE:-"$REPO_ROOT/fixtures/txoutset_regtest_111.dat"}
EXPECTED_MUHASH=${EXPECTED_MUHASH:-"5b93564046e31a3798231c767eb24e45dd818b77ae022cbe8861e2af9d4a8c09"}
NETWORK_MAGIC=${NETWORK_MAGIC:-"fabfb5da"}
ANCHOR_HEIGHT=${ANCHOR_HEIGHT:-"111"}
CORE_VERSION=${CORE_VERSION:-"Bitcoin Core v31.0.0"}
ONION_ENTRY_SIZE=${ONION_ENTRY_SIZE:-"7680"}
ISSUED_AT=${ISSUED_AT:-"1800000000"}
PARTITIONS=${PARTITIONS:-"4"}
KEEP_TMP=${KEEP_TMP:-"0"}

# Fixed test-only Ed25519 seed. Never use this key for production bundles.
TEST_BUILDER_SEED_HEX=${TEST_BUILDER_SEED_HEX:-"0707070707070707070707070707070707070707070707070707070707070707"}

# Golden values for the committed fixture, the fixed test key and 7680-byte
# bins. Another bin size runs the same checks without Onion/bundle pins.
case "$ONION_ENTRY_SIZE" in
    7680)
        EXPECTED_ONION_ROOT=${EXPECTED_ONION_ROOT:-"78546012e5be5a331abc1b173c9544a6d3ecccfd2883aef71dd093328cfd7e9b"}
        EXPECTED_PARAMS_HASH=${EXPECTED_PARAMS_HASH:-"b0ea512864451f95638a8ae2977ce406b30c7893401c34a627d9bc08ed5334c7"}
        EXPECTED_PAYLOAD_SHA256=${EXPECTED_PAYLOAD_SHA256:-"b4ef9ded72410b4adcfbe1f0560ebf68680027ccebecd4c90410f6682360f15b"}
        EXPECTED_BUNDLE_SHA256=${EXPECTED_BUNDLE_SHA256:-"8c54a1b0764ba88f7b0b0bba85158cee7c0547f9bdc4224dcc4d9814a1490a1f"}
        EXPECTED_SERVER_DB_MANIFEST_SHA256=${EXPECTED_SERVER_DB_MANIFEST_SHA256:-"27d83b26a779c2f0fbb532aaa4574efd973b3ae32f5dee5abaf43d11f65a6627"}
        EXPECTED_DELTA_ONION_ROOT=${EXPECTED_DELTA_ONION_ROOT:-"b24dc405a1747fc2ddf6192d68d0af10038bdb10e46b99892b293232dcf57e36"}
        EXPECTED_DELTA_PARAMS_HASH=${EXPECTED_DELTA_PARAMS_HASH:-"b0ea512864451f95638a8ae2977ce406b30c7893401c34a627d9bc08ed5334c7"}
        EXPECTED_DELTA_PAYLOAD_SHA256=${EXPECTED_DELTA_PAYLOAD_SHA256:-"7d04adf713abd854a0b447e82dbef2c35434676afeea1edb74cf061da741e6e3"}
        EXPECTED_DELTA_SERVER_DB_MANIFEST_SHA256=${EXPECTED_DELTA_SERVER_DB_MANIFEST_SHA256:-"5714881995267906e9660158041150ac5ae89342d479da56fe66e4f387c85a6c"}
        PIN_FILES=1
        ;;
    *)
        EXPECTED_ONION_ROOT=${EXPECTED_ONION_ROOT:-""}
        EXPECTED_PARAMS_HASH=${EXPECTED_PARAMS_HASH:-""}
        EXPECTED_PAYLOAD_SHA256=${EXPECTED_PAYLOAD_SHA256:-""}
        EXPECTED_BUNDLE_SHA256=${EXPECTED_BUNDLE_SHA256:-""}
        EXPECTED_SERVER_DB_MANIFEST_SHA256=${EXPECTED_SERVER_DB_MANIFEST_SHA256:-""}
        EXPECTED_DELTA_ONION_ROOT=${EXPECTED_DELTA_ONION_ROOT:-""}
        EXPECTED_DELTA_PARAMS_HASH=${EXPECTED_DELTA_PARAMS_HASH:-""}
        EXPECTED_DELTA_PAYLOAD_SHA256=${EXPECTED_DELTA_PAYLOAD_SHA256:-""}
        EXPECTED_DELTA_SERVER_DB_MANIFEST_SHA256=${EXPECTED_DELTA_SERVER_DB_MANIFEST_SHA256:-""}
        PIN_FILES=0
        ;;
esac

# SHA-256 of the deterministic DB V4 snapshot files for this fixture.
REFERENCE_FILES="
b43c35ec049a5c82cee2f89af521d9be290ddec86ee6beb0893534763ac8e044  utxo_set.bin
7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d  utxo_set.bin.schema
7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d  utxo_chunks_index_nodust.bin.schema
b851a4fd09c0dd67f7fa2f998bbdccf905498b7a3bf4a091c5002d38835030f2  chain_anchor.bin
fa30d9871b24990ca256d9241bc1c2a837582065a1cf00b69db447300c252e40  top100_addresses.bin
d681dbaccb9d4dce4579c9332901f96852bdef5014bce9e1185779d18b541c3b  whale_addresses.txt
ad77d43d031f6efc42da0b9dbc8bf5c184f5a0a672473ea3f6060381c5b03417  onion_index.bin
7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d  onion_index.bin.schema
33cf38ab95fcfc4ace2d888ff0009bda9b5379131803202952b2bda4e0c8b5c7  onion_packed_entries.bin
697305ebc50d3761166f97f8717a9bcdfb27a0da24af7258dd3a2683c14f28ee  onion_chunk_cuckoo.bin
2132ed922e9131511bf5ee6ff1f26cdc2ba0ed82c7ed8ab17d256126ee6985e3  onion_index_bins.bin
f23c061a55b8e61970c4fcbff57db87991f404d7020782da21047f4774db13fd  onion_index_meta.bin
4bb345a307c49344f09eff7dd1c1ec7dd2b0486a4a07df2ba14624d601a7fa7a  merkle_onion_root.bin
006d74a4bdd08ff0711287c9c77514fc01829d31b0810f07445c946d8a362967  merkle_onion_roots.bin
6263aa3b8a7d6dd4c548a26d71445f9d3e668f6c6f90ed13f846d882db67231d  merkle_onion_tree_tops.bin
"
# SHA-256 of the sorted chunk/INDEX files (independent of Onion bin size).
BUILDER_FILES="
ff70fd8d1b18a684a3e1ff43ffed755a567aa910dda9d769851bb3054c34466f  utxo_chunks_index_nodust.bin
3ecc4639fd88d3ef91653d6c1e3fb24c845328413fcf326b05c9a8ad0f9106c7  utxo_chunks_nodust.bin
"
# The delta of the fixture and the snapshot derived from it below: one
# outpoint spent and one created, under one script.
DELTA_FILES="
b402e900e7a9a421de2c219ecd541b025851ed21254e954ee777f6be8bcafbd2  delta_grouped.bin
7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d  delta_grouped.bin.schema
f5ce80f50237dc11500d92fed7620bdc353695d9d3c0ed1e636d28b3d043cf77  delta_anchor.bin
0deff3847981330a0d0aeeedbec4556de1811be2e7afa83f1ed78cbb767eb715  utxo_chunks_nodust.bin
60205921d6f1ae3011c6fd48458c38f5b777362869fe015a14b293c6b3541340  utxo_chunks_index_nodust.bin
7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d  utxo_chunks_index_nodust.bin.schema
"
DELTA_ONION_FILES="
762bb5f7477a0bf8dd56ffc33c1535e1f671896319a1ee7d753e10d1b1e0fcdf  onion_index.bin
7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d  onion_index.bin.schema
35fc094975cf56284e41de3a334215e885d2bab523151c5d1caa76f75e78d735  onion_packed_entries.bin
8f5be39cc32e095325d703dc8181aa9120c58496b42479cef9fd52f0bca83f91  onion_chunk_cuckoo.bin
403b03d297be16f2bdcd5f02337aa0ab1aa46b90f0092b4fef0118e81fd07c1e  onion_index_bins.bin
fe0a45e119eea6098e35ec6deed0a3c863e94b1fb7add4e8a99759114db08e2a  onion_index_meta.bin
ff9a6ccb2a3bc3a54aebb5c5ddddfee5d7b5dd2e3c9a1e18e961eef38aa3276f  merkle_onion_root.bin
8de0b4a2c103d327bf4a00ad95b1b7bf2aca810b5a7ea52f6e5239952371a14a  merkle_onion_roots.bin
92ae65ca2014aee757ab0dba04b79c83672986b70f0068f5f54d7bda84a41912  merkle_onion_tree_tops.bin
"
# What a DB V4 server-db holds, MANIFEST.toml aside: OnionPIR raw tables and
# anchor only (no DPF cuckoo, no bucket Merkle, no bin hashes, no sibling rows).
SERVER_DB_FILES="chain_anchor.bin
merkle_onion_root.bin
merkle_onion_roots.bin
merkle_onion_tree_tops.bin
onion_chunk_cuckoo.bin
onion_index_bins.bin
onion_index_meta.bin
onion_packed_entries.bin"
ABSENT_FILES="batch_pir_cuckoo.bin chunk_pir_cuckoo.bin
merkle_bucket_root.bin merkle_bucket_roots.bin merkle_bucket_tree_tops.bin
onion_data_bin_hashes.bin onion_index_bin_hashes.bin
merkle_onion_sib_rows_index.bin merkle_onion_sib_rows_data.bin
onion_shared_ntt.bin onion_index_all.bin merkle_onion_sib_index.bin merkle_onion_sib_data.bin"

WORK=${WORK:-"$(mktemp -d /tmp/attested-builder-regtest-e2e.XXXXXX)"}
LOG_DIR="$WORK/logs"
KEY_FILE="$WORK/test-builder-key.txt"

cleanup() {
    if [[ "$KEEP_TMP" != "1" ]]; then
        rm -rf "$WORK"
    else
        printf 'kept_tmp=%s\n' "$WORK"
    fi
}
trap cleanup EXIT

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

hash_one() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

hex_file() {
    if command -v xxd >/dev/null 2>&1; then
        xxd -p -c 256 "$1"
    else
        od -An -tx1 -v "$1" | tr -d ' \n'
        printf '\n'
    fi
}

kv() {
    local file=$1
    local key=$2
    awk -F= -v key="$key" '$1 == key {print substr($0, length(key) + 2); exit}' "$file"
}

assert_eq() {
    local name=$1
    local expected=$2
    local actual=$3
    if [[ -n "$expected" && "$actual" != "$expected" ]]; then
        printf 'error: %s mismatch\nexpected=%s\nactual=%s\n' "$name" "$expected" "$actual" >&2
        exit 1
    fi
}

# Hashes of every file of a build that does not name its own directory.
write_manifest() {
    local dir=$1
    local out=$2
    (
        cd "$dir"
        find . -type f -print | sed 's#^\./##' | LC_ALL=C sort |
            while IFS= read -r path; do
                case "$path" in
                    logs/*|build-summary.txt|build.env) continue ;;
                esac
                printf '%s  %s\n' "$(hash_one "$path")" "$path"
            done
    ) > "$out"
}

check_pinned_files() {
    local dir=$1
    local list=$2
    local expected name
    while read -r expected name; do
        [[ -n "$name" ]] || continue
        [[ -f "$dir/$name" ]] || fail "missing DB V4 output: $name"
        assert_eq "sha256 of $name" "$expected" "$(hash_one "$dir/$name")"
    done <<< "$list"
}

# Run a command that must fail and say why.
expect_refusal() {
    local label=$1
    local message=$2
    shift 2
    if "$@" > "$LOG_DIR/$label.out" 2>&1; then
        fail "$label: must be refused"
    fi
    grep -q -- "$message" "$LOG_DIR/$label.out" || {
        sed -n '1,40p' "$LOG_DIR/$label.out" >&2
        fail "$label: refused without the expected message: $message"
    }
}

build_snapshot() {
    local out=$1
    shift
    env \
        SNAPSHOT="$FIXTURE" \
        EXPECTED_MUHASH="$EXPECTED_MUHASH" \
        NETWORK_MAGIC="$NETWORK_MAGIC" \
        ANCHOR_HEIGHT="$ANCHOR_HEIGHT" \
        CORE_VERSION="$CORE_VERSION" \
        ONION_ENTRY_SIZE="$ONION_ENTRY_SIZE" \
        ISSUED_AT="$ISSUED_AT" \
        PARTITIONS="$PARTITIONS" \
        OUT_DIR="$out" \
        BIN="$BIN" \
        SKIP_CARGO_BUILD=1 \
        WRITE_RECEIPT=0 \
        EMIT_SEV_SNP_QUOTE=0 \
        BUILDER_GIT_COMMIT=local-regtest-e2e \
        "$@" \
        "$REPO_ROOT/scripts/build-snapshot-database.sh"
}

cd "$REPO_ROOT"
cargo build -q -p pir-attested-builder
BIN=${BIN:-"$REPO_ROOT/target/debug/pir-attested-builder"}

mkdir -p "$WORK" "$LOG_DIR"
printf '# deterministic local-regtest-e2e test key\nsecret_seed_hex=%s\n' "$TEST_BUILDER_SEED_HEX" > "$KEY_FILE"
# The schema switch belongs to each build below, not to this script's caller.
unset DB_SCHEMA BUILD_EVIDENCE_VERSION ROOTS_ONLY STAGE_SERVER_DB PRUNE_INTERMEDIATES RUN_ONION_FFI

# ── A DB V4 full build, twice ───────────────────────────────────────────────
# DB_SCHEMA=4, as the measured runner passes it, and DB_SCHEMA unset: the
# same build.
V4_DIR="$WORK/full-build-v4"
V4_AGAIN="$WORK/full-build-v4-again"
build_snapshot "$V4_DIR" DB_SCHEMA=4 BUILD_EVIDENCE_VERSION=4 ROOTS_ONLY=0 STAGE_SERVER_DB=1 \
    BUILDER_KEY="$KEY_FILE" > "$LOG_DIR/full-build-v4.out"
build_snapshot "$V4_AGAIN" BUILDER_KEY="$KEY_FILE" > "$LOG_DIR/full-build-v4-again.out"
write_manifest "$V4_DIR" "$WORK/manifest-a.sha256"
write_manifest "$V4_AGAIN" "$WORK/manifest-b.sha256"
if ! diff -u "$WORK/manifest-a.sha256" "$WORK/manifest-b.sha256" > "$WORK/manifest.diff"; then
    printf 'error: two DB V4 builds differ; diff follows\n' >&2
    sed -n '1,240p' "$WORK/manifest.diff" >&2
    exit 1
fi

onion_root=$(hex_file "$V4_DIR/merkle_onion_root.bin")
payload_sha256=$(hash_one "$V4_DIR/root-bundle-payload.bin")
bundle_sha256=$(hash_one "$V4_DIR/signed-root-bundle.bin")
server_db_manifest_sha256=$(hash_one "$V4_DIR/server-db/MANIFEST.toml")
params_hash=$(kv "$V4_DIR/logs/11-build-root-bundle-payload.out" "params_hash")

assert_eq "onion_super_root" "$EXPECTED_ONION_ROOT" "$onion_root"
assert_eq "params_hash" "$EXPECTED_PARAMS_HASH" "$params_hash"
assert_eq "payload_sha256" "$EXPECTED_PAYLOAD_SHA256" "$payload_sha256"
assert_eq "bundle_sha256" "$EXPECTED_BUNDLE_SHA256" "$bundle_sha256"
assert_eq "server_db_manifest_sha256" "$EXPECTED_SERVER_DB_MANIFEST_SHA256" "$server_db_manifest_sha256"
if [[ "$PIN_FILES" == "1" ]]; then
    check_pinned_files "$V4_DIR" "$REFERENCE_FILES"
fi
check_pinned_files "$V4_DIR" "$BUILDER_FILES"

grep -qx 'db_schema=4' "$V4_DIR/build.env"
grep -qx 'build_evidence_version=4' "$V4_DIR/build.env"
grep -qx 'params_version=4' "$V4_DIR/logs/11-build-root-bundle-payload.out"
grep -qx "root:merkle/onion/super_root=$onion_root" "$V4_DIR/logs/11-build-root-bundle-payload.out"
# The payload names the Onion tables as they are served: paths written.
for rel in onion_index_bins.bin onion_packed_entries.bin; do
    grep -qx "root:file-sha256/$rel=$(hash_one "$V4_DIR/server-db/$rel")" \
        "$V4_DIR/logs/11-build-root-bundle-payload.out" ||
        fail "root payload does not name the served bytes of $rel"
done

# ── Layout: markers, server-db, Direct ORAM inputs ──────────────────────────
for rel in utxo_set.bin utxo_chunks_index_nodust.bin onion_index.bin \
    oram-direct-inputs/utxo_chunks_index_nodust.bin; do
    [[ "$(cat "$V4_DIR/$rel.schema")" == "4" ]] || fail "missing DB V4 schema marker: $rel.schema"
done
[[ "$(cd "$V4_DIR/server-db" && ls | LC_ALL=C sort)" == "$(printf 'MANIFEST.toml\n%s\n' "$SERVER_DB_FILES" | LC_ALL=C sort)" ]] ||
    fail "server-db does not hold exactly the DB V4 files: $(cd "$V4_DIR/server-db" && ls | tr '\n' ' ')"
while read -r rel; do
    cmp -s "$V4_DIR/$rel" "$V4_DIR/server-db/$rel" || fail "server-db copy differs from the build output: $rel"
    expected_entry=$(hash_one "$V4_DIR/server-db/$rel")
    grep -qx "\"$rel\" = \"$expected_entry\"" "$V4_DIR/server-db/MANIFEST.toml" ||
        fail "server-db manifest does not list $rel"
done <<< "$SERVER_DB_FILES"
for rel in $ABSENT_FILES; do
    if [[ -e "$V4_DIR/$rel" || -e "$V4_DIR/server-db/$rel" ]] ||
        grep -q "$rel" "$V4_DIR/server-db/MANIFEST.toml" "$V4_DIR/all-artifacts.manifest.sha256"; then
        fail "a legacy DPF, DB V2 or NTT-form Onion file was built or listed: $rel"
    fi
done

index_hash=$(hash_one "$V4_DIR/oram-direct-inputs/utxo_chunks_index_nodust.bin")
chunk_hash=$(hash_one "$V4_DIR/oram-direct-inputs/utxo_chunks_nodust.bin")
index_bytes=$(wc -c < "$V4_DIR/oram-direct-inputs/utxo_chunks_index_nodust.bin" | tr -d ' ')
chunk_bytes=$(wc -c < "$V4_DIR/oram-direct-inputs/utxo_chunks_nodust.bin" | tr -d ' ')
((index_bytes > 0 && index_bytes % 37 == 0)) || fail "Direct ORAM INDEX is not 37-byte records"
grep -qx "$index_hash  utxo_chunks_index_nodust.bin" "$V4_DIR/oram-direct-inputs/direct-inputs.sha256"
grep -qx "$chunk_hash  utxo_chunks_nodust.bin" "$V4_DIR/oram-direct-inputs/direct-inputs.sha256"
expected_direct_oram="[direct_oram]
version = 2
script_hash_len = 32
index_sha256 = \"$index_hash\"
index_bytes = $index_bytes
index_records = $((index_bytes / 37))
chunk_sha256 = \"$chunk_hash\"
chunk_bytes = $chunk_bytes
chunk_records = $((chunk_bytes / 40))
index_slots_per_bin = 4
index_hash_fns = 2
index_load_factor_ppb = 950000000
index_seed = 8030603977422561841"
actual_direct_oram=$(awk '/^\[direct_oram\]$/ {on = 1} /^$/ {on = 0} on' "$V4_DIR/server-db/MANIFEST.toml")
[[ "$actual_direct_oram" == "$expected_direct_oram" ]] || {
    printf '%s\n' "$actual_direct_oram" >&2
    fail "server-db manifest [direct_oram] section is not the DB V4 one"
}

# ── Evidence v4 ─────────────────────────────────────────────────────────────
V4_EVIDENCE_LOG="$V4_DIR/logs/15-write-build-evidence.out"
grep -qx 'evidence_version=4' "$V4_EVIDENCE_LOG"
grep -qx 'evidence_mode=full_build' "$V4_EVIDENCE_LOG"
grep -qx 'predecessor_evidence_sha256=none' "$V4_EVIDENCE_LOG"
grep -qx 'predecessor_report_sha256=none' "$V4_EVIDENCE_LOG"
grep -qx "params_hash=$params_hash" "$V4_EVIDENCE_LOG"
grep -qx "onion_super_root=$onion_root" "$V4_EVIDENCE_LOG"
[[ "$(wc -c < "$V4_DIR/build-evidence.report-data" | tr -d ' ')" == "64" ]] || fail "report data is not 64 bytes"

"$BIN" verify-build-evidence \
    "$V4_DIR/build-evidence.bin" \
    --snapshot "$FIXTURE" \
    --builder-bin "$BIN" \
    --payload "$V4_DIR/root-bundle-payload.bin" \
    --database-manifest "$V4_DIR/database.manifest.sha256" \
    --all-artifacts-manifest "$V4_DIR/all-artifacts.manifest.sha256" \
    --server-db-manifest "$V4_DIR/server-db/MANIFEST.toml" \
    --expected-muhash "$EXPECTED_MUHASH" \
    --expected-anchor-height "$ANCHOR_HEIGHT" \
    > "$LOG_DIR/full-build-v4.verify-evidence.out"
grep -qx 'evidence_version=4' "$LOG_DIR/full-build-v4.verify-evidence.out"
"$BIN" verify-tee-report-data "$V4_DIR/build-evidence.bin" "$V4_DIR/build-evidence.report-data" \
    > "$LOG_DIR/full-build-v4.verify-report-data.out"

# Re-staging an existing DB V4 build gives the same server-db files.
"$REPO_ROOT/scripts/build-snapshot-database.sh" stage-server-db "$V4_DIR" "$WORK/restaged" \
    > "$LOG_DIR/restage.out"
[[ "$(cd "$WORK/restaged" && ls | LC_ALL=C sort)" == "$(cd "$V4_DIR/server-db" && ls | LC_ALL=C sort)" ]] ||
    fail "stage-server-db staged other files than the build"
expect_refusal restage-as-v3 'DB_SCHEMA must be 4' \
    env DB_SCHEMA=3 "$REPO_ROOT/scripts/build-snapshot-database.sh" stage-server-db "$V4_DIR" "$WORK/restaged-v3"
mkdir -p "$WORK/not-v4"
expect_refusal restage-not-v4 'is not a DB V4 build output' \
    "$REPO_ROOT/scripts/build-snapshot-database.sh" stage-server-db "$WORK/not-v4" "$WORK/restaged-not-v4"
[[ ! -e "$WORK/restaged-v3" && ! -e "$WORK/restaged-not-v4" ]] || fail "a refused restaging left output"

# ── The signed root bundle and its build receipt ────────────────────────────
signer_pubkey=$(kv "$V4_DIR/logs/12-sign-root-bundle.out" signer_pubkey)
"$BIN" verify-root-bundle "$V4_DIR/signed-root-bundle.bin" 1 "$signer_pubkey" \
    > "$LOG_DIR/verify-root-bundle.out"
for dir in "$V4_DIR" "$V4_AGAIN"; do
    "$BIN" write-build-receipt "$dir/signed-root-bundle.bin" "$FIXTURE" "$CORE_VERSION" \
        "$dir.receipt.txt" > "$LOG_DIR/$(basename "$dir").receipt.out"
done
# A receipt names the path of its bundle; everything else is the same.
diff <(grep -v '^bundle_path=' "$V4_DIR.receipt.txt") <(grep -v '^bundle_path=' "$V4_AGAIN.receipt.txt") \
    > "$LOG_DIR/receipt.diff" || fail "the build receipts of two builds differ"
grep -qx "bundle_sha256=$bundle_sha256" "$V4_DIR.receipt.txt" ||
    fail "the build receipt does not name the signed bundle"

# ── What the wrapper refuses ────────────────────────────────────────────────
expect_refusal roots-only 'a DB V4 build is a full snapshot build' \
    build_snapshot "$WORK/rejected-roots-only" ROOTS_ONLY=1
expect_refusal evidence-v3 'BUILD_EVIDENCE_VERSION must be 4' \
    build_snapshot "$WORK/rejected-evidence-v3" BUILD_EVIDENCE_VERSION=3
expect_refusal evidence-v2 'BUILD_EVIDENCE_VERSION must be 4' \
    build_snapshot "$WORK/rejected-evidence-v2" DB_SCHEMA=4 BUILD_EVIDENCE_VERSION=2
expect_refusal schema-v3 'DB_SCHEMA must be 4' \
    build_snapshot "$WORK/rejected-schema-v3" DB_SCHEMA=3
expect_refusal schema-v2 'DB_SCHEMA must be 4' \
    build_snapshot "$WORK/rejected-schema-v2" DB_SCHEMA=2
expect_refusal no-server-db 'STAGE_SERVER_DB=1 is required' \
    build_snapshot "$WORK/rejected-no-server-db" STAGE_SERVER_DB=0
expect_refusal onion-ffi 'RUN_ONION_FFI is gone' \
    build_snapshot "$WORK/rejected-onion-ffi" RUN_ONION_FFI=1
for rejected in roots-only evidence-v3 evidence-v2 schema-v3 schema-v2 no-server-db onion-ffi; do
    [[ ! -e "$WORK/rejected-$rejected" ]] || fail "a refused build left output: rejected-$rejected"
done

# ── What the stages refuse ──────────────────────────────────────────────────
# Records without their DB V4 marker: copies of the build's files in BARE.
BARE="$WORK/bare"
MIX="$WORK/mix"
mkdir -p "$BARE" "$MIX"
for rel in utxo_set.bin utxo_chunks_index_nodust.bin utxo_chunks_nodust.bin onion_index.bin \
    onion_packed_entries.bin; do
    cp "$V4_DIR/$rel" "$BARE/$rel"
done
anchor="$V4_DIR/chain_anchor.bin"
expect_refusal unmarked-chunks 'is not marked DB V4' \
    "$BIN" build-utxo-chunks "$BARE/utxo_set.bin" "$MIX/a"
expect_refusal unmarked-onion-pack 'is not marked DB V4' \
    "$BIN" build-onion-pack "$BARE/utxo_set.bin" "$MIX/b" "$ONION_ENTRY_SIZE"
expect_refusal unmarked-onion-data 'is not marked DB V4' \
    "$BIN" build-onion-data-cuckoo "$BARE/onion_packed_entries.bin" "$MIX/e" "$ONION_ENTRY_SIZE" --anchor "$anchor"
expect_refusal unmarked-onion-index 'is not marked DB V4' \
    "$BIN" build-onion-index-cuckoo "$BARE/onion_index.bin" "$MIX/f" "$ONION_ENTRY_SIZE" --anchor "$anchor"
# A table is seeded from its anchor: no anchor, no table.
expect_refusal onion-data-without-anchor 'requires --anchor' \
    "$BIN" build-onion-data-cuckoo "$V4_DIR/onion_packed_entries.bin" "$MIX/i" "$ONION_ENTRY_SIZE"
expect_refusal schema-flag-elsewhere 'verify-snapshot does not take --schema-v4' \
    "$BIN" verify-snapshot "$FIXTURE" "$EXPECTED_MUHASH" --schema-v4
# Payload and evidence commands over a directory that is no DB V4 build.
mkdir -p "$MIX/not-a-build"
payload_args=("$NETWORK_MAGIC" "$anchor" "$EXPECTED_MUHASH" "$ONION_ENTRY_SIZE" "$ISSUED_AT")
expect_refusal payload-of-non-build 'final Onion layout check failed' \
    "$BIN" build-root-bundle-payload-v4 "$MIX/not-a-build" "${payload_args[@]}" "$MIX/k.bin"
evidence_args=("$FIXTURE" "$CORE_VERSION" local-regtest-e2e "$BIN" none none)
cp "$V4_DIR/root-bundle-payload.bin" "$MIX/not-a-build/"
expect_refusal evidence-of-non-build 'final Onion layout check failed' \
    "$BIN" write-build-evidence-v4 "$MIX/not-a-build" "${evidence_args[@]}" "$MIX/l.bin"
rm -r "$MIX/not-a-build"
[[ -z "$(find "$MIX" -type f)" ]] || fail "a refused stage left output: $(find "$MIX" -type f | head -3)"

# `--schema-v4` is accepted, and changes nothing, on a stage.
"$BIN" build-utxo-chunks "$V4_DIR/utxo_set.bin" "$WORK/flag-a" "$PARTITIONS" > "$LOG_DIR/flag-a.out"
"$BIN" build-utxo-chunks "$V4_DIR/utxo_set.bin" "$WORK/flag-b" "$PARTITIONS" --schema-v4 > "$LOG_DIR/flag-b.out"
for rel in utxo_chunks_nodust.bin utxo_chunks_index_nodust.bin utxo_chunks_index_nodust.bin.schema \
    top100_addresses.bin whale_addresses.txt; do
    cmp -s "$WORK/flag-a/$rel" "$WORK/flag-b/$rel" || fail "--schema-v4 changed $rel"
    cmp -s "$WORK/flag-a/$rel" "$V4_DIR/$rel" || fail "a stage run differs from the build: $rel"
done

# ── A DB V4 delta ───────────────────────────────────────────────────────────
# Derive a second, syntactically valid regtest snapshot deterministically from
# the committed fixture. The builder recomputes its MuHash below; this keeps a
# non-empty delta fixture local to the E2E rather than committing generated
# chain data.
DELTA_TO_SNAPSHOT="$WORK/txoutset_regtest_112-derived.dat"
node - "$FIXTURE" "$DELTA_TO_SNAPSHOT" <<'NODE'
const fs = require('fs');
const [from, to] = process.argv.slice(2);
const data = fs.readFileSync(from);
if (data.length < 84) throw new Error('snapshot is too short');
data[11] ^= 0x5a; // Base block hash: derive a distinct test-only anchor.
data[51] ^= 0xa5; // First outpoint txid: force a deterministic spent/created delta.
fs.writeFileSync(to, data);
NODE
DELTA_TO_MUHASH=$("$BIN" compute-muhash "$DELTA_TO_SNAPSHOT" | awk -F= '$1 == "muhash" {print $2}')
DELTA_TO_ANCHOR_HASH=$("$BIN" compute-muhash "$DELTA_TO_SNAPSHOT" | awk -F= '$1 == "base_hash" {print $2}')
[[ "$DELTA_TO_MUHASH" =~ ^[0-9a-f]{64}$ && "$DELTA_TO_MUHASH" != "$EXPECTED_MUHASH" ]] ||
    fail "derived snapshot did not produce a MuHash of its own"

build_delta() {
    local out=$1
    shift
    env \
        FROM_SNAPSHOT="$FIXTURE" \
        FROM_EXPECTED_MUHASH="$EXPECTED_MUHASH" \
        FROM_ANCHOR_HEIGHT="$ANCHOR_HEIGHT" \
        TO_SNAPSHOT="$DELTA_TO_SNAPSHOT" \
        TO_EXPECTED_MUHASH="$DELTA_TO_MUHASH" \
        TO_ANCHOR_HEIGHT="$((ANCHOR_HEIGHT + 1))" \
        NETWORK_MAGIC="$NETWORK_MAGIC" \
        CORE_VERSION="$CORE_VERSION" \
        ONION_ENTRY_SIZE="$ONION_ENTRY_SIZE" \
        ISSUED_AT="$ISSUED_AT" \
        OUT_DIR="$out" \
        BIN="$BIN" \
        SKIP_CARGO_BUILD=1 \
        WRITE_RECEIPT=0 \
        EMIT_SEV_SNP_QUOTE=0 \
        BUILDER_GIT_COMMIT=local-regtest-e2e \
        "$@" \
        "$REPO_ROOT/scripts/build-delta-database.sh"
}

DELTA_DIR="$WORK/full-build-v4-delta"
build_delta "$DELTA_DIR" DB_SCHEMA=4 BUILD_EVIDENCE_VERSION=4 ROOTS_ONLY=0 \
    > "$LOG_DIR/full-build-v4-delta.out"

delta_onion_root=$(hex_file "$DELTA_DIR/merkle_onion_root.bin")
delta_payload_sha256=$(hash_one "$DELTA_DIR/root-bundle-payload.bin")
delta_server_db_manifest_sha256=$(hash_one "$DELTA_DIR/server-db/MANIFEST.toml")
DELTA_PAYLOAD_LOG="$DELTA_DIR/logs/13-build-delta-root-bundle-payload.out"
DELTA_EVIDENCE_LOG="$DELTA_DIR/logs/17-write-build-evidence.out"
delta_params_hash=$(kv "$DELTA_PAYLOAD_LOG" "params_hash")
assert_eq "delta onion_super_root" "$EXPECTED_DELTA_ONION_ROOT" "$delta_onion_root"
assert_eq "delta params_hash" "$EXPECTED_DELTA_PARAMS_HASH" "$delta_params_hash"
assert_eq "delta payload_sha256" "$EXPECTED_DELTA_PAYLOAD_SHA256" "$delta_payload_sha256"
assert_eq "delta server_db_manifest_sha256" "$EXPECTED_DELTA_SERVER_DB_MANIFEST_SHA256" "$delta_server_db_manifest_sha256"
check_pinned_files "$DELTA_DIR" "$DELTA_FILES"
if [[ "$PIN_FILES" == "1" ]]; then
    check_pinned_files "$DELTA_DIR" "$DELTA_ONION_FILES"
fi

grep -qx 'db_schema=4' "$DELTA_DIR/build.env"
grep -qx 'roots_only=0' "$DELTA_DIR/build.env"
grep -qx 'params_version=4' "$DELTA_PAYLOAD_LOG"
grep -qx 'build_kind=delta' "$DELTA_PAYLOAD_LOG"
grep -qx "from_anchor_height=$ANCHOR_HEIGHT" "$DELTA_PAYLOAD_LOG"
grep -qx "anchor_height=$((ANCHOR_HEIGHT + 1))" "$DELTA_PAYLOAD_LOG"
grep -qx "muhash=$DELTA_TO_MUHASH" "$DELTA_PAYLOAD_LOG"
FROM_MUHASH_INTERNAL=$(node -e 'process.stdout.write(Buffer.from(process.argv[1], "hex").reverse().toString("hex"))' "$EXPECTED_MUHASH")
grep -qx "root:input/from-utxo-muhash=$FROM_MUHASH_INTERNAL" "$DELTA_PAYLOAD_LOG"
grep -qx 'evidence_version=4' "$DELTA_EVIDENCE_LOG"
grep -qx 'build_kind=delta' "$DELTA_EVIDENCE_LOG"
grep -qx 'evidence_mode=full_build' "$DELTA_EVIDENCE_LOG"
grep -qx 'predecessor_evidence_sha256=none' "$DELTA_EVIDENCE_LOG"
grep -qx 'predecessor_report_sha256=none' "$DELTA_EVIDENCE_LOG"
grep -qx "params_hash=$delta_params_hash" "$DELTA_EVIDENCE_LOG"
grep -qx 'spent_entries=1' "$DELTA_DIR/logs/04-build-grouped-delta.out"
grep -qx 'created_entries=1' "$DELTA_DIR/logs/04-build-grouped-delta.out"

for rel in from_utxo_set.bin to_utxo_set.bin delta_grouped.bin utxo_chunks_index_nodust.bin \
    onion_index.bin oram-direct-inputs/utxo_chunks_index_nodust.bin; do
    [[ "$(cat "$DELTA_DIR/$rel.schema")" == "4" ]] || fail "missing DB V4 schema marker: $rel.schema"
done
DELTA_SERVER_DB_FILES=$(printf '%s\n' "$SERVER_DB_FILES" | sed 's/^chain_anchor\.bin$/delta_anchor.bin/')
[[ "$(cd "$DELTA_DIR/server-db" && ls | LC_ALL=C sort)" == "$(printf 'MANIFEST.toml\n%s\n' "$DELTA_SERVER_DB_FILES" | LC_ALL=C sort)" ]] ||
    fail "delta server-db does not hold exactly the DB V4 files: $(cd "$DELTA_DIR/server-db" && ls | tr '\n' ' ')"
while read -r rel; do
    cmp -s "$DELTA_DIR/$rel" "$DELTA_DIR/server-db/$rel" || fail "delta server-db copy differs from the build output: $rel"
    expected_entry=$(hash_one "$DELTA_DIR/server-db/$rel")
    grep -qx "\"$rel\" = \"$expected_entry\"" "$DELTA_DIR/server-db/MANIFEST.toml" ||
        fail "delta server-db manifest does not list $rel"
done <<< "$DELTA_SERVER_DB_FILES"
for rel in $ABSENT_FILES; do
    if [[ -e "$DELTA_DIR/$rel" || -e "$DELTA_DIR/server-db/$rel" ]] ||
        grep -q "$rel" "$DELTA_DIR/server-db/MANIFEST.toml" "$DELTA_DIR/all-artifacts.manifest.sha256"; then
        fail "a legacy DPF, DB V2 or NTT-form Onion file was built or listed in the delta: $rel"
    fi
done
delta_index_hash=$(hash_one "$DELTA_DIR/oram-direct-inputs/utxo_chunks_index_nodust.bin")
delta_index_bytes=$(wc -c < "$DELTA_DIR/oram-direct-inputs/utxo_chunks_index_nodust.bin" | tr -d ' ')
((delta_index_bytes > 0 && delta_index_bytes % 37 == 0)) || fail "delta Direct ORAM INDEX is not 37-byte records"
delta_direct_oram=$(awk '/^\[direct_oram\]$/ {on = 1} /^$/ {on = 0} on' "$DELTA_DIR/server-db/MANIFEST.toml" | sed -n '1,6p')
[[ "$delta_direct_oram" == "[direct_oram]
version = 2
script_hash_len = 32
index_sha256 = \"$delta_index_hash\"
index_bytes = $delta_index_bytes
index_records = $((delta_index_bytes / 37))" ]] || fail "delta server-db manifest [direct_oram] section is not the DB V4 one"

"$BIN" verify-build-evidence \
    "$DELTA_DIR/build-evidence.bin" \
    --snapshot "$DELTA_TO_SNAPSHOT" \
    --builder-bin "$BIN" \
    --payload "$DELTA_DIR/root-bundle-payload.bin" \
    --database-manifest "$DELTA_DIR/database.manifest.sha256" \
    --all-artifacts-manifest "$DELTA_DIR/all-artifacts.manifest.sha256" \
    --server-db-manifest "$DELTA_DIR/server-db/MANIFEST.toml" \
    --expected-muhash "$DELTA_TO_MUHASH" \
    --expected-anchor-height "$((ANCHOR_HEIGHT + 1))" \
    --expected-anchor-hash "$DELTA_TO_ANCHOR_HASH" \
    > "$LOG_DIR/full-build-v4-delta.verify-evidence.out"
grep -qx 'evidence_version=4' "$LOG_DIR/full-build-v4-delta.verify-evidence.out"

# What the delta wrapper and the delta stages refuse.
expect_refusal delta-roots-only 'a DB V4 delta is a full delta build' \
    build_delta "$WORK/rejected-delta-roots-only" ROOTS_ONLY=1
expect_refusal delta-evidence-v3 'BUILD_EVIDENCE_VERSION must be 4' \
    build_delta "$WORK/rejected-delta-evidence-v3" BUILD_EVIDENCE_VERSION=3
expect_refusal delta-schema-v3 'DB_SCHEMA must be 4' \
    build_delta "$WORK/rejected-delta-schema-v3" DB_SCHEMA=3
expect_refusal delta-onion-ffi 'RUN_ONION_FFI is gone' \
    build_delta "$WORK/rejected-delta-onion-ffi" RUN_ONION_FFI=1
for rejected in delta-roots-only delta-evidence-v3 delta-schema-v3 delta-onion-ffi; do
    [[ ! -e "$WORK/rejected-$rejected" ]] || fail "a refused delta build left output: rejected-$rejected"
done
DMIX="$WORK/delta-mix"
mkdir -p "$DMIX" "$BARE/delta"
cp "$DELTA_DIR/from_utxo_set.bin" "$BARE/delta/from_utxo_set.bin"
cp "$DELTA_DIR/delta_grouped.bin" "$BARE/delta/delta_grouped.bin"
expect_refusal unmarked-set-diff 'is not marked DB V4' \
    "$BIN" build-grouped-delta "$BARE/delta/from_utxo_set.bin" "$DELTA_DIR/to_utxo_set.bin" "$DMIX/a.bin"
expect_refusal unmarked-delta-chunks 'is not marked DB V4' \
    "$BIN" build-delta-chunks "$BARE/delta/delta_grouped.bin" "$DMIX/b.bin" "$DMIX/c.bin"
expect_refusal unmarked-delta-onion-pack 'is not marked DB V4' \
    "$BIN" build-delta-onion-pack "$BARE/delta/delta_grouped.bin" "$DMIX/d" "$ONION_ENTRY_SIZE"
delta_payload_args=("$NETWORK_MAGIC" "$DELTA_DIR/delta_anchor.bin" "$EXPECTED_MUHASH" "$DELTA_TO_MUHASH" "$ONION_ENTRY_SIZE" "$ISSUED_AT")
mkdir -p "$DMIX/not-a-build"
expect_refusal delta-payload-of-non-build 'final Onion layout check failed' \
    "$BIN" build-delta-root-bundle-payload-v4 "$DMIX/not-a-build" "${delta_payload_args[@]}" "$DMIX/e.bin"
rm -r "$DMIX/not-a-build"
# A snapshot evidence command does not attest a delta.
expect_refusal snapshot-evidence-of-delta 'expected snapshot, got delta' \
    "$BIN" write-build-evidence-v4 "$DELTA_DIR" "$DELTA_TO_SNAPSHOT" "$CORE_VERSION" local-regtest-e2e "$BIN" none none "$DMIX/f.bin"
[[ -z "$(find "$DMIX" -type f)" ]] || fail "a refused delta stage left output: $(find "$DMIX" -type f | head -3)"

printf 'status=ok\n'
printf 'db_schema=4\n'
printf 'fixture=%s\n' "$FIXTURE"
printf 'muhash=%s\n' "$EXPECTED_MUHASH"
printf 'anchor_height=%s\n' "$ANCHOR_HEIGHT"
printf 'core_version=%s\n' "$CORE_VERSION"
printf 'onion_entry_size=%s\n' "$ONION_ENTRY_SIZE"
printf 'onion_super_root=%s\n' "$onion_root"
printf 'params_hash=%s\n' "$params_hash"
printf 'payload_sha256=%s\n' "$payload_sha256"
printf 'bundle_sha256=%s\n' "$bundle_sha256"
printf 'server_db_manifest_sha256=%s\n' "$server_db_manifest_sha256"
printf 'native_full_build_v4=%s\n' "$V4_DIR"
printf 'delta_onion_super_root=%s\n' "$delta_onion_root"
printf 'delta_params_hash=%s\n' "$delta_params_hash"
printf 'delta_payload_sha256=%s\n' "$delta_payload_sha256"
printf 'delta_server_db_manifest_sha256=%s\n' "$delta_server_db_manifest_sha256"
printf 'native_full_build_v4_delta=%s\n' "$DELTA_DIR"
