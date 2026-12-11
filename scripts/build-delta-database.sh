#!/usr/bin/env bash
# Build a deterministic BitcoinPIR delta database from two Core dumptxoutset snapshots.
#
# Required environment:
#   FROM_SNAPSHOT          Core dumptxoutset v2 snapshot path at base height.
#   FROM_EXPECTED_MUHASH   Core gettxoutsetinfo muhash display hex at base height.
#   FROM_ANCHOR_HEIGHT     Base snapshot block height.
#   TO_SNAPSHOT            Core dumptxoutset v2 snapshot path at target height.
#   TO_EXPECTED_MUHASH     Core gettxoutsetinfo muhash display hex at target height.
#   TO_ANCHOR_HEIGHT       Target snapshot block height.
#   NETWORK_MAGIC          4-byte network magic hex, e.g. f9beb4d9.
#
# The trusted delta proof shape is:
#   verify FROM_SNAPSHOT MuHash -> materialize from_utxo_set.bin
#   verify TO_SNAPSHOT MuHash   -> materialize to_utxo_set.bin
#   deterministic set-diff inside this process -> delta_grouped.bin
#   delta_grouped.bin -> PIR DB Merkle roots -> root bundle/evidence.
#
# Common optional environment mirrors build-snapshot-database.sh:
#   OUT_DIR, CORE_VERSION, ONION_ENTRY_SIZE, ISSUED_AT, BUILDER_KEY,
#   WRITE_RECEIPT, BIN, SKIP_CARGO_BUILD, RELEASE, ROOTS_ONLY,
#   WRITE_BUILD_EVIDENCE, BUILDER_GIT_COMMIT, TEE_PLATFORM,
#   TEE_IMAGE_MEASUREMENT, EMIT_SEV_SNP_QUOTE.
#   BUILD_EVIDENCE_VERSION 1 for the legacy/v1-compatible path; 2 for a
#                     native full-build v2 delta (default 1).
#   ONION_ENTRY_SIZE defaults to 7680.
#   DB_SCHEMA         2 (default): 20-byte HASH160 script keys. 3: DB V3, as in
#                     build-snapshot-database.sh. A DB V3 delta is a native
#                     full build with BuildEvidence v3: ROOTS_ONLY defaults to
#                     0 and BUILD_EVIDENCE_VERSION to 3, and no other value of
#                     either is accepted.
#
# OnionPIR: as in build-snapshot-database.sh, this script produces and binds
# the raw Onion tables. The NTT-form tables are derived on the serving host.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)

usage() {
    sed -n '1,34p' "$0" >&2
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

require_env() {
    local name=$1
    if [[ -z "${!name:-}" ]]; then
        fail "$name is required"
    fi
}

hash_one() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

zero_hash() {
    printf '0000000000000000000000000000000000000000000000000000000000000000'
}

file_bytes() {
    local path=$1 size
    [[ "$path" == -* ]] && path="./$path"
    [[ -f "$path" && ! -L "$path" ]] || fail "not a regular file: $path"
    size=$(stat -c '%s' "$path" 2>/dev/null || stat -f '%z' "$path" 2>/dev/null || true)
    [[ "$size" =~ ^[0-9]+$ ]] || fail "could not read byte size of $path"
    printf '%s\n' "$size"
}

check_file_bytes_helper() {
    local dir=$1
    local probe="$dir/.file-bytes-probe.$$"
    printf '12345' > "$probe"
    [[ "$(file_bytes "$probe")" == "5" ]] || {
        rm -f -- "$probe"
        fail "file_bytes self-test failed on 5-byte probe"
    }
    if command -v truncate >/dev/null 2>&1 && truncate -s 4294967297 "$probe" 2>/dev/null; then
        [[ "$(file_bytes "$probe")" == "4294967297" ]] || {
            rm -f -- "$probe"
            fail "file_bytes self-test failed on 64-bit (>4 GiB) sparse probe"
        }
    fi
    rm -f -- "$probe"
}

kv() {
    local file=$1
    local key=$2
    awk -F= -v key="$key" '$1 == key {print substr($0, length(key) + 2); exit}' "$file"
}

is_truthy() {
    case "${1:-}" in
        1|true|TRUE|yes|YES|y|Y) return 0 ;;
        *) return 1 ;;
    esac
}

current_git_commit() {
    local rev
    rev=$(git -C "$REPO_ROOT" rev-parse --verify HEAD 2>/dev/null || printf unknown)
    if [[ "$rev" != "unknown" ]] &&
        { ! git -C "$REPO_ROOT" diff --quiet -- 2>/dev/null ||
          ! git -C "$REPO_ROOT" diff --cached --quiet -- 2>/dev/null; }; then
        printf '%s-dirty\n' "$rev"
    else
        printf '%s\n' "$rev"
    fi
}

ensure_empty_or_absent_dir() {
    local dir=$1
    if [[ -e "$dir" && ! -d "$dir" ]]; then
        fail "OUT_DIR exists and is not a directory: $dir"
    fi
    if [[ -d "$dir" ]]; then
        local existing=()
        shopt -s nullglob dotglob
        existing=("$dir"/*)
        shopt -u nullglob dotglob
        if ((${#existing[@]} != 0)); then
            fail "OUT_DIR must be empty to avoid overwriting prior artifacts: $dir"
        fi
    else
        mkdir -p "$dir"
    fi
}

quote_command() {
    local first=1
    for arg in "$@"; do
        if ((first)); then
            first=0
        else
            printf ' '
        fi
        printf '%q' "$arg"
    done
    printf '\n'
}

run_step() {
    local label=$1
    shift
    local log="$LOG_DIR/$label.out"

    printf 'step=%s status=running log=%s\n' "$label" "$log" | tee -a "$SUMMARY"
    {
        printf 'started_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf 'command='
        quote_command "$@"
    } > "$log"

    set +e
    "$@" >> "$log" 2>&1
    local status=$?
    set -e

    printf 'finished_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log"
    printf 'exit_code=%s\n' "$status" >> "$log"
    if ((status != 0)); then
        printf 'step=%s status=failed log=%s\n' "$label" "$log" | tee -a "$SUMMARY" >&2
        sed -n '1,220p' "$log" >&2
        exit "$status"
    fi
    printf 'step=%s status=ok log=%s\n' "$label" "$log" | tee -a "$SUMMARY"
}

remove_roots_only_files() {
    if ! is_truthy "$ROOTS_ONLY"; then
        return
    fi
    local path
    for path in "$@"; do
        if [[ -e "$path" ]]; then
            rm -f -- "$path"
        fi
    done
}

write_manifest() {
    local dir=$1
    local out=$2
    local mode=$3
    local exclude_rel=${4:-}
    (
        cd "$dir"
        find . -type f -print | LC_ALL=C sort |
            while IFS= read -r path; do
                case "$path" in
                    ./logs/*|./server-db/*|*.manifest.sha256|*.manifest.diff|./build-summary.txt|./build.env|./build-receipt.txt)
                        continue
                        ;;
                esac
                if [[ -n "$exclude_rel" ]]; then
                    case "$path" in
                        ./"$exclude_rel"|./"$exclude_rel"/*)
                            continue
                            ;;
                    esac
                fi
                if [[ "$mode" == "database" ]]; then
                    case "$path" in
                        ./root-bundle-payload.bin|./signed-root-bundle.bin|./delta-inputs.txt)
                            continue
                            ;;
                    esac
                fi
                path=${path#./}
                printf '%s  %s\n' "$(hash_one "$path")" "$path"
            done
    ) > "$out"
}

link_or_copy() {
    local src=$1
    local dst=$2
    ln "$src" "$dst" 2>/dev/null || cp -p "$src" "$dst"
}

stage_server_db_file() {
    local out_dir=$1
    local server_dir=$2
    local rel=$3
    local src="$out_dir/$rel"
    if [[ ! -f "$src" ]]; then
        return
    fi
    mkdir -p "$server_dir/$(dirname "$rel")"
    link_or_copy "$src" "$server_dir/$rel"
}

write_server_db_manifest() {
    local dir=$1
    local out="$dir/MANIFEST.toml"
    local files_list
    files_list=$(mktemp)
    (
        cd "$dir"
        find . -type f ! -name MANIFEST.toml -print |
            sed 's#^\./##' |
            LC_ALL=C sort
    ) > "$files_list"

    local n
    n=$(wc -l < "$files_list" | tr -d ' ')
    if [[ "$n" == "0" ]]; then
        rm -f "$files_list"
        fail "server DB staging dir has no files: $dir"
    fi

    local tmp="$dir/.MANIFEST.toml.$$"
    {
        printf '# Auto-generated by attested-builder scripts/build-delta-database.sh; do not hand-edit.\n'
        printf '# Files:        %s\n\n' "$n"
        printf '[manifest]\n'
        printf 'version = 1\n'
        printf 'kind = "delta"\n\n'
        printf '[files]\n'
        while IFS= read -r rel; do
            case "$rel" in
                *_cuckoo.bin)
                    printf '"%s" = "%s"\n' "$rel" "$(zero_hash)"
                    ;;
                *)
                    printf '"%s" = "%s"\n' "$rel" "$(hash_one "$dir/$rel")"
                    ;;
            esac
        done < "$files_list"
    } > "$tmp"
    mv -f "$tmp" "$out"
    chmod 0644 "$out"
    rm -f "$files_list"
}

write_roots_only_manifest() {
    local out_dir=$1
    local server_dir=$2
    mkdir -p "$server_dir"
    local out="$server_dir/MANIFEST.toml"
    local tmp="$server_dir/.MANIFEST.toml.$$"
    local bucket_root
    local onion_root
    bucket_root=$(kv "$LOG_DIR/08-build-bucket-merkle.out" "super_root")
    onion_root=$(kv "$LOG_DIR/12-build-onion-merkle.out" "super_root")
    [[ -n "$bucket_root" ]] || fail "could not parse bucket super root"
    [[ -n "$onion_root" ]] || fail "could not parse onion super root"
    {
        printf '# Auto-generated by attested-builder roots-only delta mode; do not hand-edit.\n'
        printf '# This is NOT a server-loadable database manifest.\n\n'
        printf '[manifest]\n'
        printf 'version = 1\n'
        printf 'kind = "delta-roots-only"\n'
        printf 'server_loadable = false\n\n'
        printf '[roots]\n'
        printf 'bucket_super_root = "%s"\n' "$bucket_root"
        printf 'onion_super_root = "%s"\n\n' "$onion_root"
        printf '[files]\n'
        for rel in \
            from_chain_anchor.bin \
            to_chain_anchor.bin \
            delta_anchor.bin \
            delta-inputs.txt \
            merkle_bucket_root.bin \
            merkle_onion_root.bin \
            root-bundle-payload.bin; do
            if [[ -f "$out_dir/$rel" ]]; then
                printf '"%s" = "%s"\n' "$rel" "$(hash_one "$out_dir/$rel")"
            fi
        done
    } > "$tmp"
    mv -f "$tmp" "$out"
    chmod 0644 "$out"
}

stage_server_db() {
    local out_dir=$1
    local server_dir=$2
    if [[ -e "$server_dir" ]]; then
        fail "server DB staging dir already exists: $server_dir"
    fi
    mkdir -p "$server_dir"

    local ntt_rel
    for ntt_rel in \
        onion_shared_ntt.bin \
        onion_index_all.bin \
        merkle_onion_sib_index.bin \
        merkle_onion_sib_data.bin; do
        [[ ! -e "$out_dir/$ntt_rel" ]] ||
            fail "refusing to stage legacy NTT-form Onion artifact in raw server-db layout: $out_dir/$ntt_rel"
    done

    local raw_onion_files=(
        onion_chunk_cuckoo.bin
        onion_data_bin_hashes.bin
        onion_index_bin_hashes.bin
        onion_index_bins.bin
        onion_index_meta.bin
        onion_packed_entries.bin
        merkle_onion_root.bin
        merkle_onion_roots.bin
        merkle_onion_sib_rows_data.bin
        merkle_onion_sib_rows_index.bin
        merkle_onion_tree_tops.bin
    )
    if [[ "$DB_SCHEMA" == "3" ]]; then
        # DB V3: the bins carry their Merkle paths. There are no bin hashes
        # and no sibling rows, and none may be staged from a DB V2 build.
        local v2_rel
        for v2_rel in \
            onion_data_bin_hashes.bin \
            onion_index_bin_hashes.bin \
            merkle_onion_sib_rows_data.bin \
            merkle_onion_sib_rows_index.bin; do
            [[ ! -e "$out_dir/$v2_rel" ]] ||
                fail "refusing to stage DB V2 Onion artifact in a DB V3 server-db: $out_dir/$v2_rel"
        done
        raw_onion_files=(
            onion_chunk_cuckoo.bin
            onion_index_bins.bin
            onion_index_meta.bin
            onion_packed_entries.bin
            merkle_onion_root.bin
            merkle_onion_roots.bin
            merkle_onion_tree_tops.bin
        )
    fi
    local fixed_files=(
        delta_anchor.bin
        batch_pir_cuckoo.bin
        chunk_pir_cuckoo.bin
        merkle_bucket_root.bin
        merkle_bucket_roots.bin
        merkle_bucket_tree_tops.bin
        "${raw_onion_files[@]}"
    )

    local rel
    for rel in "${fixed_files[@]}"; do
        stage_server_db_file "$out_dir" "$server_dir" "$rel"
    done

    [[ -f "$server_dir/batch_pir_cuckoo.bin" ]] || fail "server DB missing batch_pir_cuckoo.bin"
    [[ -f "$server_dir/chunk_pir_cuckoo.bin" ]] || fail "server DB missing chunk_pir_cuckoo.bin"
    for rel in "${raw_onion_files[@]}"; do
        [[ -f "$server_dir/$rel" ]] || fail "server DB missing required raw Onion file: $rel"
    done
    write_server_db_manifest "$server_dir"
}

stage_direct_oram_inputs() {
    local out_dir=$1
    local server_dir=$2
    local direct_dir="$out_dir/oram-direct-inputs"
    local index_src="$out_dir/utxo_chunks_index_nodust.bin"
    local chunk_src="$out_dir/utxo_chunks_nodust.bin"
    local index_bytes chunk_bytes index_records chunk_records
    # DB V3: 32-byte script keys, 37-byte INDEX records, [direct_oram] version 2.
    local index_record_size=25 direct_version=1 script_hash_len=
    if [[ "$DB_SCHEMA" == "3" ]]; then
        index_record_size=37
        direct_version=2
        script_hash_len=32
        [[ -f "$index_src.schema" ]] || fail "Direct ORAM INDEX source is not marked DB V3: $index_src"
    else
        [[ ! -e "$index_src.schema" ]] || fail "Direct ORAM INDEX source is a DB V3 artifact: $index_src"
    fi

    [[ -f "$index_src" ]] || fail "Direct ORAM source missing: $index_src"
    [[ -f "$chunk_src" ]] || fail "Direct ORAM source missing: $chunk_src"
    [[ ! -e "$direct_dir" ]] || fail "Direct ORAM staging dir already exists: $direct_dir"
    mkdir -p "$direct_dir"
    link_or_copy "$index_src" "$direct_dir/utxo_chunks_index_nodust.bin"
    link_or_copy "$chunk_src" "$direct_dir/utxo_chunks_nodust.bin"
    if [[ "$DB_SCHEMA" == "3" ]]; then
        # The marker travels with the records it describes.
        link_or_copy "$index_src.schema" "$direct_dir/utxo_chunks_index_nodust.bin.schema"
    fi
    {
        printf '%s  %s\n' "$(hash_one "$direct_dir/utxo_chunks_index_nodust.bin")" utxo_chunks_index_nodust.bin
        printf '%s  %s\n' "$(hash_one "$direct_dir/utxo_chunks_nodust.bin")" utxo_chunks_nodust.bin
    } > "$direct_dir/direct-inputs.sha256"
    chmod 0644 "$direct_dir/direct-inputs.sha256"

    index_bytes=$(file_bytes "$direct_dir/utxo_chunks_index_nodust.bin")
    chunk_bytes=$(file_bytes "$direct_dir/utxo_chunks_nodust.bin")
    ((index_bytes > 0 && index_bytes % index_record_size == 0)) || fail "Direct ORAM index must contain ${index_record_size}-byte records"
    ((chunk_bytes > 0 && chunk_bytes % 40 == 0)) || fail "Direct ORAM chunk must contain 40-byte records"
    index_records=$((index_bytes / index_record_size))
    chunk_records=$((chunk_bytes / 40))

    local manifest="$server_dir/MANIFEST.toml"
    local tmp="$server_dir/.MANIFEST.toml.$$"
    grep -qx '\[files\]' "$manifest" || fail "server DB manifest lacks [files] section"
    awk \
        -v direct_version="$direct_version" \
        -v script_hash_len="$script_hash_len" \
        -v index_sha256="$(hash_one "$direct_dir/utxo_chunks_index_nodust.bin")" \
        -v index_bytes="$index_bytes" \
        -v index_records="$index_records" \
        -v chunk_sha256="$(hash_one "$direct_dir/utxo_chunks_nodust.bin")" \
        -v chunk_bytes="$chunk_bytes" \
        -v chunk_records="$chunk_records" \
        -v index_slots_per_bin="$DIRECT_ORAM_INDEX_SLOTS_PER_BIN" \
        -v index_hash_fns="$DIRECT_ORAM_INDEX_HASH_FNS" \
        -v index_load_factor_ppb="$DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB" \
        -v index_seed="$DIRECT_ORAM_INDEX_SEED" '
        /^\[files\]$/ {
            print "[direct_oram]"
            print "version = " direct_version
            if (script_hash_len != "") print "script_hash_len = " script_hash_len
            print "index_sha256 = \"" index_sha256 "\""
            print "index_bytes = " index_bytes
            print "index_records = " index_records
            print "chunk_sha256 = \"" chunk_sha256 "\""
            print "chunk_bytes = " chunk_bytes
            print "chunk_records = " chunk_records
            print "index_slots_per_bin = " index_slots_per_bin
            print "index_hash_fns = " index_hash_fns
            print "index_load_factor_ppb = " index_load_factor_ppb
            print "index_seed = " index_seed
            print ""
        }
        { print }
    ' "$manifest" > "$tmp"
    mv -f "$tmp" "$manifest"
    chmod 0644 "$manifest"
}

diff_manifest_if_requested() {
    local label=$1
    local expected=${2:-}
    local actual=$3
    local diff_out=$4
    if [[ -z "$expected" ]]; then
        return
    fi
    if ! diff -u "$expected" "$actual" > "$diff_out"; then
        printf 'error: %s manifest differs; diff: %s\n' "$label" "$diff_out" >&2
        sed -n '1,240p' "$diff_out" >&2
        exit 1
    fi
    printf '%s_manifest_matches=%s\n' "$label" "$expected" | tee -a "$SUMMARY"
}

if [[ "${1:-}" == "file-bytes" ]]; then
    [[ $# -eq 2 ]] || fail "usage: $0 file-bytes <path>"
    file_bytes "$2"
    exit 0
fi

require_env FROM_SNAPSHOT
require_env FROM_EXPECTED_MUHASH
require_env FROM_ANCHOR_HEIGHT
require_env TO_SNAPSHOT
require_env TO_EXPECTED_MUHASH
require_env TO_ANCHOR_HEIGHT
require_env NETWORK_MAGIC

[[ -f "$FROM_SNAPSHOT" ]] || fail "FROM_SNAPSHOT does not exist: $FROM_SNAPSHOT"
[[ -f "$TO_SNAPSHOT" ]] || fail "TO_SNAPSHOT does not exist: $TO_SNAPSHOT"
[[ "$FROM_EXPECTED_MUHASH" =~ ^[0-9a-fA-F]{64}$ ]] || fail "FROM_EXPECTED_MUHASH must be 64 hex chars"
[[ "$TO_EXPECTED_MUHASH" =~ ^[0-9a-fA-F]{64}$ ]] || fail "TO_EXPECTED_MUHASH must be 64 hex chars"
[[ "$NETWORK_MAGIC" =~ ^[0-9a-fA-F]{8}$ ]] || fail "NETWORK_MAGIC must be 8 hex chars"
[[ "$FROM_ANCHOR_HEIGHT" =~ ^[0-9]+$ ]] || fail "FROM_ANCHOR_HEIGHT must be an integer"
[[ "$TO_ANCHOR_HEIGHT" =~ ^[0-9]+$ ]] || fail "TO_ANCHOR_HEIGHT must be an integer"
((FROM_ANCHOR_HEIGHT < TO_ANCHOR_HEIGHT)) || fail "FROM_ANCHOR_HEIGHT must be < TO_ANCHOR_HEIGHT"

DB_SCHEMA=${DB_SCHEMA:-2}
# An empty array is expanded as ${a[@]+"${a[@]}"}: under `set -u`, bash 3.2
# (macOS) rejects a plain "${a[@]}" of an empty array as unbound.
case "$DB_SCHEMA" in
    2) SCHEMA_FLAG=() ;;
    3) SCHEMA_FLAG=(--schema-v3) ;;
    *) fail "DB_SCHEMA must be 2 or 3, got: $DB_SCHEMA" ;;
esac
CORE_VERSION=${CORE_VERSION:-unknown}
ONION_ENTRY_SIZE=${ONION_ENTRY_SIZE:-7680}
ISSUED_AT=${ISSUED_AT:-0}
RELEASE=${RELEASE:-1}
SKIP_CARGO_BUILD=${SKIP_CARGO_BUILD:-0}
WRITE_RECEIPT=${WRITE_RECEIPT:-auto}
if [[ "$DB_SCHEMA" == "3" ]]; then
    # DB V3 has one contract: a full build attested by BuildEvidence v3.
    ROOTS_ONLY=${ROOTS_ONLY:-0}
    BUILD_EVIDENCE_VERSION=${BUILD_EVIDENCE_VERSION:-3}
    if is_truthy "$ROOTS_ONLY"; then
        fail "DB_SCHEMA=3 requires a full delta build, not ROOTS_ONLY=1"
    fi
    [[ "$BUILD_EVIDENCE_VERSION" == "3" ]] ||
        fail "DB_SCHEMA=3 requires BUILD_EVIDENCE_VERSION=3, got: $BUILD_EVIDENCE_VERSION"
    is_truthy "${STAGE_SERVER_DB:-1}" || fail "DB_SCHEMA=3 requires STAGE_SERVER_DB=1"
fi
ROOTS_ONLY=${ROOTS_ONLY:-1}
STAGE_SERVER_DB=${STAGE_SERVER_DB:-1}
if is_truthy "${RUN_ONION_FFI:-0}"; then
    fail "RUN_ONION_FFI is gone: the NTT tables are derived on the serving host, not built here"
fi
if is_truthy "$ROOTS_ONLY"; then
    STAGE_SERVER_DB=0
fi
WRITE_BUILD_EVIDENCE=${WRITE_BUILD_EVIDENCE:-1}
BUILD_EVIDENCE_VERSION=${BUILD_EVIDENCE_VERSION:-1}
BUILDER_GIT_COMMIT=${BUILDER_GIT_COMMIT:-$(current_git_commit)}
TEE_PLATFORM=${TEE_PLATFORM:-none}
TEE_IMAGE_MEASUREMENT=${TEE_IMAGE_MEASUREMENT:-none}
EMIT_SEV_SNP_QUOTE=${EMIT_SEV_SNP_QUOTE:-0}
OUT_DIR=${OUT_DIR:-"/tmp/attested-builder-delta-${FROM_ANCHOR_HEIGHT}-${TO_ANCHOR_HEIGHT}-$(date -u +%Y%m%dT%H%M%SZ)"}
SERVER_DB_DIR=${SERVER_DB_DIR:-"$OUT_DIR/server-db"}

[[ "$ONION_ENTRY_SIZE" =~ ^[1-9][0-9]*$ ]] || fail "ONION_ENTRY_SIZE must be positive"
[[ "$ISSUED_AT" =~ ^-?[0-9]+$ ]] || fail "ISSUED_AT must be an integer"
if [[ "$DB_SCHEMA" == "2" ]]; then
    [[ "$BUILD_EVIDENCE_VERSION" != "3" ]] ||
        fail "BUILD_EVIDENCE_VERSION=3 attests a DB V3 build: set DB_SCHEMA=3"
    [[ "$BUILD_EVIDENCE_VERSION" == "1" || "$BUILD_EVIDENCE_VERSION" == "2" ]] ||
        fail "BUILD_EVIDENCE_VERSION must be 1 or 2"
fi
if [[ "$BUILD_EVIDENCE_VERSION" == "2" ]] && is_truthy "$ROOTS_ONLY"; then
    fail "BUILD_EVIDENCE_VERSION=2 requires a full delta build, not ROOTS_ONLY=1"
fi
DIRECT_ORAM_INDEX_SLOTS_PER_BIN=${DIRECT_ORAM_INDEX_SLOTS_PER_BIN:-4}
DIRECT_ORAM_INDEX_HASH_FNS=${DIRECT_ORAM_INDEX_HASH_FNS:-2}
DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB=${DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB:-950000000}
DIRECT_ORAM_INDEX_SEED=${DIRECT_ORAM_INDEX_SEED:-8030603977422561841}
[[ "$DIRECT_ORAM_INDEX_SLOTS_PER_BIN" =~ ^[1-9][0-9]*$ ]] || fail "DIRECT_ORAM_INDEX_SLOTS_PER_BIN must be positive"
[[ "$DIRECT_ORAM_INDEX_HASH_FNS" =~ ^[1-9][0-9]*$ ]] || fail "DIRECT_ORAM_INDEX_HASH_FNS must be positive"
[[ "$DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB" =~ ^[1-9][0-9]*$ ]] || fail "DIRECT_ORAM_INDEX_LOAD_FACTOR_PPB must be positive"
[[ "$DIRECT_ORAM_INDEX_SEED" =~ ^[0-9]+$ ]] || fail "DIRECT_ORAM_INDEX_SEED must be an integer"

ensure_empty_or_absent_dir "$OUT_DIR"
LOG_DIR="$OUT_DIR/logs"
mkdir -p "$LOG_DIR"
check_file_bytes_helper "$LOG_DIR"
SUMMARY="$OUT_DIR/build-summary.txt"
ENV_FILE="$OUT_DIR/build.env"

{
    printf 'repo_root=%s\n' "$REPO_ROOT"
    printf 'from_snapshot=%s\n' "$FROM_SNAPSHOT"
    printf 'from_expected_muhash=%s\n' "$FROM_EXPECTED_MUHASH"
    printf 'from_anchor_height=%s\n' "$FROM_ANCHOR_HEIGHT"
    printf 'to_snapshot=%s\n' "$TO_SNAPSHOT"
    printf 'to_expected_muhash=%s\n' "$TO_EXPECTED_MUHASH"
    printf 'to_anchor_height=%s\n' "$TO_ANCHOR_HEIGHT"
    printf 'network_magic=%s\n' "$NETWORK_MAGIC"
    printf 'core_version=%s\n' "$CORE_VERSION"
    printf 'onion_entry_size=%s\n' "$ONION_ENTRY_SIZE"
    printf 'issued_at=%s\n' "$ISSUED_AT"
    printf 'roots_only=%s\n' "$ROOTS_ONLY"
    printf 'build_evidence_version=%s\n' "$BUILD_EVIDENCE_VERSION"
    printf 'builder_git_commit=%s\n' "$BUILDER_GIT_COMMIT"
    printf 'tee_platform=%s\n' "$TEE_PLATFORM"
    printf 'tee_image_measurement=%s\n' "$TEE_IMAGE_MEASUREMENT"
    # Absent for DB V2, whose build.env is unchanged.
    if [[ "$DB_SCHEMA" == "3" ]]; then
        printf 'db_schema=3\n'
    fi
} > "$ENV_FILE"
cp "$ENV_FILE" "$SUMMARY"

cd "$REPO_ROOT"

if ! is_truthy "$SKIP_CARGO_BUILD"; then
    if is_truthy "$RELEASE"; then
        cargo build -q --release -p pir-attested-builder
        BIN=${BIN:-"$REPO_ROOT/target/release/pir-attested-builder"}
    else
        cargo build -q -p pir-attested-builder
        BIN=${BIN:-"$REPO_ROOT/target/debug/pir-attested-builder"}
    fi
else
    require_env BIN
fi
[[ -x "$BIN" ]] || fail "pir-attested-builder binary is not executable: $BIN"
printf 'builder_bin=%s\n' "$BIN" | tee -a "$SUMMARY"

run_step 01-materialize-from-utxo-set \
    "$BIN" materialize-utxo-set \
    "$FROM_SNAPSHOT" \
    "$FROM_EXPECTED_MUHASH" \
    "$OUT_DIR/from_utxo_set.bin" \
    "$FROM_ANCHOR_HEIGHT" \
    "$OUT_DIR/from_chain_anchor.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

run_step 02-materialize-to-utxo-set \
    "$BIN" materialize-utxo-set \
    "$TO_SNAPSHOT" \
    "$TO_EXPECTED_MUHASH" \
    "$OUT_DIR/to_utxo_set.bin" \
    "$TO_ANCHOR_HEIGHT" \
    "$OUT_DIR/to_chain_anchor.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

run_step 03-write-delta-anchor \
    "$BIN" write-delta-anchor \
    "$OUT_DIR/from_chain_anchor.bin" \
    "$OUT_DIR/to_chain_anchor.bin" \
    "$OUT_DIR/delta_anchor.bin"

{
    printf 'from_snapshot=%s\n' "$FROM_SNAPSHOT"
    printf 'from_snapshot_sha256=%s\n' "$(hash_one "$FROM_SNAPSHOT")"
    printf 'from_snapshot_bytes=%s\n' "$(file_bytes "$FROM_SNAPSHOT")"
    printf 'from_muhash=%s\n' "$FROM_EXPECTED_MUHASH"
    printf 'from_anchor_height=%s\n' "$FROM_ANCHOR_HEIGHT"
    printf 'from_anchor_hash=%s\n' "$(kv "$LOG_DIR/01-materialize-from-utxo-set.out" base_hash)"
    printf 'to_snapshot=%s\n' "$TO_SNAPSHOT"
    printf 'to_snapshot_sha256=%s\n' "$(hash_one "$TO_SNAPSHOT")"
    printf 'to_snapshot_bytes=%s\n' "$(file_bytes "$TO_SNAPSHOT")"
    printf 'to_muhash=%s\n' "$TO_EXPECTED_MUHASH"
    printf 'to_anchor_height=%s\n' "$TO_ANCHOR_HEIGHT"
    printf 'to_anchor_hash=%s\n' "$(kv "$LOG_DIR/02-materialize-to-utxo-set.out" base_hash)"
    printf 'delta_anchor_sha256=%s\n' "$(hash_one "$OUT_DIR/delta_anchor.bin")"
} > "$OUT_DIR/delta-inputs.txt"

run_step 04-build-grouped-delta \
    "$BIN" build-grouped-delta \
    "$OUT_DIR/from_utxo_set.bin" \
    "$OUT_DIR/to_utxo_set.bin" \
    "$OUT_DIR/delta_grouped.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

run_step 05-build-delta-chunks \
    "$BIN" build-delta-chunks \
    "$OUT_DIR/delta_grouped.bin" \
    "$OUT_DIR/utxo_chunks_nodust.bin" \
    "$OUT_DIR/utxo_chunks_index_nodust.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

run_step 06-build-index-cuckoo \
    "$BIN" build-index-cuckoo \
    "$OUT_DIR/utxo_chunks_index_nodust.bin" \
    "$OUT_DIR/batch_pir_cuckoo.bin" \
    --anchor "$OUT_DIR/delta_anchor.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

run_step 07-build-chunk-cuckoo \
    "$BIN" build-chunk-cuckoo \
    "$OUT_DIR/utxo_chunks_nodust.bin" \
    "$OUT_DIR/chunk_pir_cuckoo.bin" \
    --anchor "$OUT_DIR/delta_anchor.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

bucket_merkle_args=(
    "$BIN" build-bucket-merkle
    "$OUT_DIR/batch_pir_cuckoo.bin"
    "$OUT_DIR/chunk_pir_cuckoo.bin"
    "$OUT_DIR"
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}
)
if is_truthy "$ROOTS_ONLY"; then
    bucket_merkle_args+=(--root-only)
fi
run_step 08-build-bucket-merkle "${bucket_merkle_args[@]}"

run_step 09-build-delta-onion-pack \
    "$BIN" build-delta-onion-pack "$OUT_DIR/delta_grouped.bin" "$OUT_DIR" "$ONION_ENTRY_SIZE" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

remove_roots_only_files \
    "$OUT_DIR/from_utxo_set.bin" \
    "$OUT_DIR/to_utxo_set.bin" \
    "$OUT_DIR/utxo_chunks_index_nodust.bin" \
    "$OUT_DIR/utxo_chunks_nodust.bin" \
    "$OUT_DIR/batch_pir_cuckoo.bin" \
    "$OUT_DIR/chunk_pir_cuckoo.bin" \
    "$OUT_DIR/merkle_bucket_tree_tops.bin" \
    "$OUT_DIR/merkle_bucket_roots.bin" \
    "$OUT_DIR"/merkle_bucket_index_sib_L*.bin \
    "$OUT_DIR"/merkle_bucket_chunk_sib_L*.bin

run_step 10-build-onion-data-cuckoo \
    "$BIN" build-onion-data-cuckoo \
    "$OUT_DIR/onion_packed_entries.bin" \
    "$OUT_DIR" \
    "$ONION_ENTRY_SIZE" \
    --anchor "$OUT_DIR/delta_anchor.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

remove_roots_only_files \
    "$OUT_DIR/onion_packed_entries.bin" \
    "$OUT_DIR/onion_chunk_cuckoo.bin"

run_step 11-build-onion-index-cuckoo \
    "$BIN" build-onion-index-cuckoo \
    "$OUT_DIR/onion_index.bin" \
    "$OUT_DIR" \
    "$ONION_ENTRY_SIZE" \
    --anchor "$OUT_DIR/delta_anchor.bin" \
    ${SCHEMA_FLAG[@]+"${SCHEMA_FLAG[@]}"}

remove_roots_only_files \
    "$OUT_DIR/onion_index.bin" \
    "$OUT_DIR/onion_index_bins.bin" \
    "$OUT_DIR/onion_index_meta.bin"

onion_merkle_args=(
    "$BIN" build-onion-merkle
    "$OUT_DIR/onion_index_bin_hashes.bin"
    "$OUT_DIR/onion_data_bin_hashes.bin"
    "$OUT_DIR"
    "$ONION_ENTRY_SIZE"
)
if [[ "$DB_SCHEMA" == "3" ]]; then
    # DB V3: the Merkle paths are written into the INDEX bins and the packed
    # entries in place. Nothing may hash, link or stage those two files
    # before this step: their final bytes exist only after it.
    onion_merkle_args=(
        "$BIN" build-onion-merkle --schema-v3
        "$OUT_DIR/onion_index_bins.bin"
        "$OUT_DIR/onion_packed_entries.bin"
        "$OUT_DIR"
        "$ONION_ENTRY_SIZE"
    )
fi
if is_truthy "$ROOTS_ONLY"; then
    onion_merkle_args+=(--root-only)
fi
run_step 12-build-onion-merkle "${onion_merkle_args[@]}"

remove_roots_only_files \
    "$OUT_DIR/delta_grouped.bin" \
    "$OUT_DIR/onion_index_bin_hashes.bin" \
    "$OUT_DIR/onion_data_bin_hashes.bin" \
    "$OUT_DIR/merkle_onion_tree_tops.bin" \
    "$OUT_DIR/merkle_onion_roots.bin" \
    "$OUT_DIR/merkle_onion_sib_rows_index.bin" \
    "$OUT_DIR/merkle_onion_sib_rows_data.bin"

index_bins=$(kv "$LOG_DIR/06-build-index-cuckoo.out" "bins_per_table")
chunk_bins=$(kv "$LOG_DIR/07-build-chunk-cuckoo.out" "bins_per_table")
[[ -n "$index_bins" ]] || fail "could not parse index bins from 06-build-index-cuckoo.out"
[[ -n "$chunk_bins" ]] || fail "could not parse chunk bins from 07-build-chunk-cuckoo.out"

if [[ "$BUILD_EVIDENCE_VERSION" == "2" || "$BUILD_EVIDENCE_VERSION" == "3" ]]; then
    is_truthy "$STAGE_SERVER_DB" || fail "BUILD_EVIDENCE_VERSION=$BUILD_EVIDENCE_VERSION requires STAGE_SERVER_DB=1"
    stage_server_db "$OUT_DIR" "$SERVER_DB_DIR"
    stage_direct_oram_inputs "$OUT_DIR" "$SERVER_DB_DIR"
    printf 'server_db_dir=%s\n' "$SERVER_DB_DIR" | tee -a "$SUMMARY"
    printf 'server_db_manifest=%s\n' "$SERVER_DB_DIR/MANIFEST.toml" | tee -a "$SUMMARY"
    printf 'server_db_manifest_sha256=%s\n' "$(hash_one "$SERVER_DB_DIR/MANIFEST.toml")" | tee -a "$SUMMARY"
    printf 'direct_oram_inputs=%s\n' "$OUT_DIR/oram-direct-inputs" | tee -a "$SUMMARY"
fi

ROOT_PAYLOAD_COMMAND=build-delta-root-bundle-payload
EVIDENCE_COMMAND=write-build-evidence
if [[ "$BUILD_EVIDENCE_VERSION" == "2" ]]; then
    ROOT_PAYLOAD_COMMAND=build-delta-root-bundle-payload-v2
    EVIDENCE_COMMAND=write-delta-build-evidence-v2
elif [[ "$BUILD_EVIDENCE_VERSION" == "3" ]]; then
    ROOT_PAYLOAD_COMMAND=build-delta-root-bundle-payload-v3
    EVIDENCE_COMMAND=write-delta-build-evidence-v3
fi

run_step 13-build-delta-root-bundle-payload \
    "$BIN" "$ROOT_PAYLOAD_COMMAND" \
    "$OUT_DIR" \
    "$NETWORK_MAGIC" \
    "$OUT_DIR/delta_anchor.bin" \
    "$FROM_EXPECTED_MUHASH" \
    "$TO_EXPECTED_MUHASH" \
    "$index_bins" \
    "$chunk_bins" \
    "$ONION_ENTRY_SIZE" \
    "$ISSUED_AT" \
    "$OUT_DIR/root-bundle-payload.bin"

if [[ -n "${BUILDER_KEY:-}" ]]; then
    [[ -f "$BUILDER_KEY" ]] || fail "BUILDER_KEY does not exist: $BUILDER_KEY"
    run_step 14-sign-root-bundle \
        "$BIN" sign-root-bundle \
        "$OUT_DIR/root-bundle-payload.bin" \
        "$BUILDER_KEY" \
        "$OUT_DIR/signed-root-bundle.bin"

    signer_pubkey=$(kv "$LOG_DIR/14-sign-root-bundle.out" "signer_pubkey")
    [[ -n "$signer_pubkey" ]] || fail "could not parse signer_pubkey"
    BUNDLE_THRESHOLD=${BUNDLE_THRESHOLD:-1}
    if [[ -n "${TRUSTED_PUBKEYS:-}" ]]; then
        read -r -a trusted_pubkeys <<< "$TRUSTED_PUBKEYS"
    else
        trusted_pubkeys=("$signer_pubkey")
    fi
    run_step 15-verify-root-bundle \
        "$BIN" verify-root-bundle \
        "$OUT_DIR/signed-root-bundle.bin" \
        "$BUNDLE_THRESHOLD" \
        "${trusted_pubkeys[@]}"
fi

if [[ "$WRITE_RECEIPT" == "auto" ]]; then
    if [[ -n "${BUILDER_KEY:-}" ]]; then
        WRITE_RECEIPT=1
    else
        WRITE_RECEIPT=0
    fi
fi

if is_truthy "$WRITE_RECEIPT"; then
    [[ -f "$OUT_DIR/signed-root-bundle.bin" ]] ||
        fail "WRITE_RECEIPT=1 requires BUILDER_KEY / signed-root-bundle.bin"
    run_step 16-write-build-receipt \
        "$BIN" write-build-receipt \
        "$OUT_DIR/signed-root-bundle.bin" \
        "$TO_SNAPSHOT" \
        "$CORE_VERSION" \
        "$OUT_DIR/build-receipt.txt"
fi

if [[ "$BUILD_EVIDENCE_VERSION" == "1" ]] && is_truthy "$STAGE_SERVER_DB"; then
    stage_server_db "$OUT_DIR" "$SERVER_DB_DIR"
    printf 'server_db_dir=%s\n' "$SERVER_DB_DIR" | tee -a "$SUMMARY"
    printf 'server_db_manifest=%s\n' "$SERVER_DB_DIR/MANIFEST.toml" | tee -a "$SUMMARY"
    printf 'server_db_manifest_sha256=%s\n' "$(hash_one "$SERVER_DB_DIR/MANIFEST.toml")" | tee -a "$SUMMARY"
elif is_truthy "$ROOTS_ONLY"; then
    write_roots_only_manifest "$OUT_DIR" "$SERVER_DB_DIR"
    printf 'server_db_dir=%s\n' "$SERVER_DB_DIR" | tee -a "$SUMMARY"
    printf 'server_db_manifest=%s\n' "$SERVER_DB_DIR/MANIFEST.toml" | tee -a "$SUMMARY"
    printf 'server_db_manifest_kind=delta-roots-only\n' | tee -a "$SUMMARY"
    printf 'server_db_manifest_sha256=%s\n' "$(hash_one "$SERVER_DB_DIR/MANIFEST.toml")" | tee -a "$SUMMARY"
fi

DATABASE_MANIFEST="$OUT_DIR/database.manifest.sha256"
ALL_ARTIFACTS_MANIFEST="$OUT_DIR/all-artifacts.manifest.sha256"
server_db_exclude_rel=
case "$SERVER_DB_DIR/" in
    "$OUT_DIR"/*) server_db_exclude_rel=${SERVER_DB_DIR#"$OUT_DIR"/} ;;
esac
write_manifest "$OUT_DIR" "$DATABASE_MANIFEST" database "$server_db_exclude_rel"
write_manifest "$OUT_DIR" "$ALL_ARTIFACTS_MANIFEST" all "$server_db_exclude_rel"

diff_manifest_if_requested \
    database \
    "${REFERENCE_DATABASE_MANIFEST:-}" \
    "$DATABASE_MANIFEST" \
    "$OUT_DIR/database.manifest.diff"
diff_manifest_if_requested \
    all_artifacts \
    "${REFERENCE_ALL_ARTIFACTS_MANIFEST:-}" \
    "$ALL_ARTIFACTS_MANIFEST" \
    "$OUT_DIR/all-artifacts.manifest.diff"

if is_truthy "$WRITE_BUILD_EVIDENCE"; then
    run_step 17-write-build-evidence \
        "$BIN" "$EVIDENCE_COMMAND" \
        "$OUT_DIR" \
        "$TO_SNAPSHOT" \
        "$CORE_VERSION" \
        "$BUILDER_GIT_COMMIT" \
        "$BIN" \
        "$TEE_PLATFORM" \
        "$TEE_IMAGE_MEASUREMENT" \
        "$OUT_DIR/build-evidence.bin"

    run_step 18-write-tee-report-data \
        "$BIN" write-tee-report-data \
        "$OUT_DIR/build-evidence.bin" \
        "$OUT_DIR/build-evidence.report-data"

    if is_truthy "$EMIT_SEV_SNP_QUOTE"; then
        run_step 19-emit-sev-snp-quote \
            "$BIN" emit-sev-snp-quote \
            "$OUT_DIR/build-evidence.bin" \
            "$OUT_DIR/build-evidence.sev-snp-report.bin" \
            "$OUT_DIR/build-evidence.report-data"
    fi
fi

bucket_root=$(kv "$LOG_DIR/08-build-bucket-merkle.out" "super_root")
onion_root=$(kv "$LOG_DIR/12-build-onion-merkle.out" "super_root")
payload_sha256=$(kv "$LOG_DIR/13-build-delta-root-bundle-payload.out" "payload_sha256")
evidence_file_sha256=
evidence_digest=
report_data=
sev_snp_report_sha256=
if [[ -f "$LOG_DIR/17-write-build-evidence.out" ]]; then
    evidence_file_sha256=$(kv "$LOG_DIR/17-write-build-evidence.out" "evidence_file_sha256")
    evidence_digest=$(kv "$LOG_DIR/17-write-build-evidence.out" "evidence_digest")
fi
if [[ -f "$LOG_DIR/18-write-tee-report-data.out" ]]; then
    report_data=$(kv "$LOG_DIR/18-write-tee-report-data.out" "report_data")
fi
if [[ -f "$LOG_DIR/19-emit-sev-snp-quote.out" ]]; then
    sev_snp_report_sha256=$(kv "$LOG_DIR/19-emit-sev-snp-quote.out" "sev_snp_report_sha256")
fi

{
    printf 'status=ok\n'
    printf 'out_dir=%s\n' "$OUT_DIR"
    if [[ "$DB_SCHEMA" == "3" ]]; then
        printf 'db_schema=3\n'
    fi
    printf 'roots_only=%s\n' "$ROOTS_ONLY"
    printf 'from_muhash=%s\n' "$FROM_EXPECTED_MUHASH"
    printf 'to_muhash=%s\n' "$TO_EXPECTED_MUHASH"
    printf 'from_anchor_height=%s\n' "$FROM_ANCHOR_HEIGHT"
    printf 'to_anchor_height=%s\n' "$TO_ANCHOR_HEIGHT"
    printf 'index_bins_per_table=%s\n' "$index_bins"
    printf 'chunk_bins_per_table=%s\n' "$chunk_bins"
    printf 'bucket_super_root=%s\n' "$bucket_root"
    printf 'onion_super_root=%s\n' "$onion_root"
    printf 'payload_sha256=%s\n' "$payload_sha256"
    if [[ -n "$evidence_digest" ]]; then
        printf 'build_evidence=%s\n' "$OUT_DIR/build-evidence.bin"
        printf 'build_evidence_file_sha256=%s\n' "$evidence_file_sha256"
        printf 'build_evidence_digest=%s\n' "$evidence_digest"
    fi
    if [[ -n "$report_data" ]]; then
        printf 'build_evidence_report_data=%s\n' "$report_data"
    fi
    if [[ -n "$sev_snp_report_sha256" ]]; then
        printf 'build_evidence_sev_snp_report=%s\n' "$OUT_DIR/build-evidence.sev-snp-report.bin"
        printf 'build_evidence_sev_snp_report_sha256=%s\n' "$sev_snp_report_sha256"
    fi
    if [[ -f "$OUT_DIR/signed-root-bundle.bin" ]]; then
        printf 'bundle_sha256=%s\n' "$(hash_one "$OUT_DIR/signed-root-bundle.bin")"
    fi
    if [[ -f "$OUT_DIR/build-receipt.txt" ]]; then
        printf 'receipt_sha256=%s\n' "$(hash_one "$OUT_DIR/build-receipt.txt")"
    fi
    printf 'database_manifest=%s\n' "$DATABASE_MANIFEST"
    printf 'database_manifest_sha256=%s\n' "$(hash_one "$DATABASE_MANIFEST")"
    printf 'all_artifacts_manifest=%s\n' "$ALL_ARTIFACTS_MANIFEST"
    printf 'all_artifacts_manifest_sha256=%s\n' "$(hash_one "$ALL_ARTIFACTS_MANIFEST")"
} | tee -a "$SUMMARY"
