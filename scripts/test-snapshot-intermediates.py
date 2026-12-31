#!/usr/bin/env python3
"""Exercise pruning/rebuilding through the real regtest snapshot pipeline."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
BUILDER = Path(os.environ.get("BIN", REPO / "target/release/pir-attested-builder")).resolve()
FIXTURE = REPO / "fixtures/txoutset_regtest_111.dat"
MUHASH = "5b93564046e31a3798231c767eb24e45dd818b77ae022cbe8861e2af9d4a8c09"
PRUNED = {"utxo_set.bin", "onion_index.bin"}
# The raw Onion tables a full build serves; the Merkle paths are in the bins.
RAW_ONION = ("onion_packed_entries.bin", "onion_index_bins.bin", "onion_chunk_cuckoo.bin",
             "onion_index_meta.bin", "merkle_onion_tree_tops.bin", "merkle_onion_roots.bin",
             "merkle_onion_root.bin")
# The NTT-form tables the serving host derives, and the leaf-hash and
# sibling-row files of the DB V2 Onion Merkle: none may appear here.
NTT_FORM = ("onion_shared_ntt.bin", "onion_index_all.bin",
            "merkle_onion_sib_index.bin", "merkle_onion_sib_data.bin")
V2_ONLY_ONION = ("onion_index_bin_hashes.bin", "onion_data_bin_hashes.bin",
                 "merkle_onion_sib_rows_index.bin", "merkle_onion_sib_rows_data.bin")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()  # Tiny regtest files only.


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="snapshot-lifecycle-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        # Lifecycle assertions at each command: the in-bin Merkle step is the
        # last writer of the two Onion tables, so nothing may have staged
        # them before it.
        self.wrapper = self.work / "builder-wrapper"
        self.wrapper.write_text(f'''#!{sys.executable}
import os, sys
from pathlib import Path
out = Path(os.environ["OUT_DIR"])
command = sys.argv[1]
prune = os.environ["PRUNE_INTERMEDIATES"] == "1"
if command == "build-onion-data-cuckoo":
    assert (out / "utxo_set.bin").exists() != prune
    assert (out / "utxo_set.bin.schema").exists() != prune
if command == "build-onion-merkle":
    assert not (out / "server-db").exists()
    assert not (out / "oram-direct-inputs").exists()
if command == "build-root-bundle-payload-v4":
    assert (out / "onion_index.bin").exists()
    assert (out / "onion_index.bin.schema").exists()
    assert (out / "server-db" / "onion_packed_entries.bin").exists()
if command == "write-build-evidence-v4":
    assert (out / "onion_index.bin").exists() != prune
    assert (out / "onion_index.bin.schema").exists() != prune
    assert (out / "onion_packed_entries.bin").exists()
    assert (out / "onion_index_bins.bin").exists()
if command == os.environ.get("FAIL_COMMAND"):
    sys.exit(70)
os.execv({str(BUILDER)!r}, [{str(BUILDER)!r}, *sys.argv[1:]])
''')
        self.wrapper.chmod(0o755)

    def run_command(self, args, label, env=None, success=True):
        log = self.work / f"{label}.log"
        with log.open("w") as out:
            result = subprocess.run(list(map(str, args)), env=env, stdout=out,
                                    stderr=subprocess.STDOUT, timeout=120)
        if success:
            self.assertEqual(result.returncode, 0, log.read_text()[-12000:])
        else:
            self.assertNotEqual(result.returncode, 0)

    def build(self, label, prune, fail="", extra_env=None):
        out = self.work / label
        env = os.environ.copy()
        for key in ("BUILDER_KEY", "TRUSTED_PUBKEYS", "REFERENCE_DATABASE_MANIFEST", "REFERENCE_ALL_ARTIFACTS_MANIFEST"):
            env.pop(key, None)
        env.update({
            "SNAPSHOT": str(FIXTURE), "EXPECTED_MUHASH": MUHASH,
            "NETWORK_MAGIC": "fabfb5da", "ANCHOR_HEIGHT": "111", "CORE_VERSION": "fixture",
            "OUT_DIR": str(out), "SERVER_DB_DIR": str(out / "server-db"),
            "SKIP_CARGO_BUILD": "1", "BIN": str(self.wrapper),
            "PRUNE_INTERMEDIATES": str(int(prune)),
            "WRITE_RECEIPT": "0", "WRITE_BUILD_EVIDENCE": "1", "BUILD_EVIDENCE_VERSION": "4",
            "ROOTS_ONLY": "0", "STAGE_SERVER_DB": "1", "ONION_ENTRY_SIZE": "7680",
            "PARTITIONS": "4", "ISSUED_AT": "0",
            "TEE_PLATFORM": "none", "TEE_IMAGE_MEASUREMENT": "none", "EMIT_SEV_SNP_QUOTE": "0",
            "BUILDER_GIT_COMMIT": "local-lifecycle-test", "FAIL_COMMAND": fail,
            "DB_SCHEMA": "4",
        })
        env.pop("RUN_ONION_FFI", None)
        env.update(extra_env or {})
        self.run_command(["bash", REPO / "scripts/build-snapshot-database.sh"], label, env,
                         success=not (fail or extra_env))
        return out

    def test_pruning_preserves_payload_serving_files_and_rebuilds(self):
        keep = self.build("keep", False)
        pruned = self.build("pruned", True)
        self.assertEqual((keep / "root-bundle-payload.bin").read_bytes(), (pruned / "root-bundle-payload.bin").read_bytes())
        for folder in ("server-db", "oram-direct-inputs"):
            self.assertEqual(sorted(p.name for p in (keep / folder).iterdir()),
                             sorted(p.name for p in (pruned / folder).iterdir()))
            for old in (keep / folder).iterdir():
                self.assertEqual(old.read_bytes(), (pruned / folder / old.name).read_bytes(), old.name)
        for manifest in ("database.manifest.sha256", "all-artifacts.manifest.sha256"):
            listed = set()
            for line in (pruned / manifest).read_text().splitlines():
                expected, name = line.split(None, 1)
                self.assertEqual(digest(pruned / name), expected, name)
                listed.add(name)
            # A marker is pruned with the records it describes.
            self.assertNotIn("utxo_set.bin.schema", listed)
            self.assertNotIn("onion_index.bin.schema", listed)
            self.assertIn("utxo_chunks_index_nodust.bin.schema", listed)
        ledger = {}
        for line in (pruned / "pruned-intermediates.tsv").read_text().splitlines():
            name, size, sha, after = line.split("\t")
            self.assertFalse((pruned / name).exists())
            self.assertFalse((pruned / f"{name}.schema").exists())
            self.assertEqual((keep / f"{name}.schema").read_bytes(), b"4\n")
            self.assertEqual((keep / name).stat().st_size, int(size))
            self.assertEqual(digest(keep / name), sha)
            ledger[name] = after
        self.assertEqual(ledger, {"utxo_set.bin": "06-build-onion-pack",
                                  "onion_index.bin": "11-build-root-bundle-payload"})
        # 80-byte flat records and 39-byte Onion INDEX records.
        self.assertEqual((keep / "utxo_set.bin").stat().st_size, 115 * 80)
        self.assertEqual((keep / "onion_index.bin").stat().st_size, 9 * 39)
        for output in (keep, pruned):
            manifest = (output / "server-db/MANIFEST.toml").read_text()
            for name in RAW_ONION:
                self.assertEqual((output / name).read_bytes(), (output / "server-db" / name).read_bytes(), name)
                self.assertIn(f'"{name}" = "', manifest)
            self.assertIn("[direct_oram]\nversion = 2\nscript_hash_len = 32\n", manifest)
            listed = manifest + (output / "all-artifacts.manifest.sha256").read_text()
            for name in (*V2_ONLY_ONION, *NTT_FORM):
                self.assertFalse((output / name).exists(), name)
                self.assertFalse((output / "server-db" / name).exists(), name)
                self.assertNotIn(name, listed)
        self.run_command([BUILDER, "verify-build-evidence", pruned / "build-evidence.bin",
                          "--snapshot", FIXTURE, "--builder-bin", self.wrapper,
                          "--payload", pruned / "root-bundle-payload.bin",
                          "--database-manifest", pruned / "database.manifest.sha256",
                          "--all-artifacts-manifest", pruned / "all-artifacts.manifest.sha256",
                          "--server-db-manifest", pruned / "server-db/MANIFEST.toml",
                          "--expected-muhash", MUHASH, "--expected-anchor-height", "111"], "verify")
        self.assertIn("evidence_version=4", (self.work / "verify.log").read_text())
        restore = self.work / "restore"
        rebuild = REPO / "scripts/rebuild-snapshot-intermediates.py"
        self.run_command([sys.executable, rebuild, pruned, restore, "--builder", BUILDER], "rebuild")
        self.assertEqual(set(p.name for p in restore.iterdir()),
                         {*PRUNED, *(f"{name}.schema" for name in PRUNED), "rebuild-report.json"})
        for name in PRUNED:
            self.assertEqual((keep / name).read_bytes(), (restore / name).read_bytes())
            self.assertEqual((restore / f"{name}.schema").read_bytes(), b"4\n")
            self.assertFalse((pruned / name).exists())
        # An existing destination is refused and left as it is.
        self.run_command([sys.executable, rebuild, pruned, restore, "--builder", BUILDER], "refuse-existing", success=False)
        self.assertEqual((keep / "utxo_set.bin").read_bytes(), (restore / "utxo_set.bin").read_bytes())

        # A build.env that records no DB V4 build is refused.
        unmarked = self.work / "ledger-without-schema"
        unmarked.mkdir()
        (unmarked / "build.env").write_text("".join(
            line + "\n" for line in (pruned / "build.env").read_text().splitlines() if line != "db_schema=4"))
        shutil.copyfile(pruned / "pruned-intermediates.tsv", unmarked / "pruned-intermediates.tsv")
        rejected = self.work / "rejected-schema"
        self.run_command([sys.executable, rebuild, unmarked, rejected, "--builder", BUILDER, "--kind", "flat"],
                         "reject-schema", success=False)
        self.assertFalse(rejected.exists())

        # Wrong recorded hash must fail before any regenerated output is published.
        bad = self.work / "bad-ledger"
        bad.mkdir()
        shutil.copyfile(pruned / "build.env", bad / "build.env")
        (bad / "pruned-intermediates.tsv").write_text(f"utxo_set.bin\t{(keep / 'utxo_set.bin').stat().st_size}\t{'0' * 64}\t06-build-onion-pack\n")
        rejected = self.work / "rejected"
        self.run_command([sys.executable, rebuild, bad, rejected, "--builder", BUILDER, "--kind", "flat"], "reject-hash", success=False)
        self.assertFalse(rejected.exists())

    def test_failed_merkle_leaves_nothing_staged(self):
        failed = self.build("failed-merkle", True, "build-onion-merkle")
        self.assertFalse((failed / "server-db").exists())
        self.assertFalse((failed / "root-bundle-payload.bin").exists())
        self.assertFalse((failed / "build-evidence.bin").exists())
        self.assertFalse((failed / "merkle_onion_root.bin").exists())
        failed_payload = self.build("failed-payload", True, "build-root-bundle-payload-v4")
        self.assertFalse((failed_payload / "utxo_set.bin").exists())
        self.assertTrue((failed_payload / "onion_index.bin").is_file())
        self.assertTrue((failed_payload / "onion_index.bin.schema").is_file())
        self.assertFalse((failed_payload / "build-evidence.bin").exists())

    def test_failed_consumers_keep_their_inputs(self):
        failed_pack = self.build("failed-pack", True, "build-onion-pack")
        self.assertTrue((failed_pack / "utxo_set.bin").is_file())
        self.assertTrue((failed_pack / "utxo_set.bin.schema").is_file())
        self.assertFalse((failed_pack / "pruned-intermediates.tsv").exists())

    def test_onion_ffi_request_is_refused(self):
        output = self.build("ffi", False, extra_env={"RUN_ONION_FFI": "1"})
        self.assertIn("RUN_ONION_FFI is gone", (self.work / "ffi.log").read_text())
        self.assertFalse(output.exists())

    def test_file_bytes_handles_64bit_sparse_file_and_busybox_stat(self):
        big = self.work / "sparse-4gib-plus-1.bin"
        want = (1 << 32) + 1
        with big.open("wb") as handle:
            os.truncate(handle.fileno(), want)
        self.assertEqual(big.stat().st_size, want)

        envs = [("default", os.environ.copy())]
        busybox = shutil.which("busybox") or ("/usr/bin/busybox" if Path("/usr/bin/busybox").is_file() else None)
        if busybox:
            bb_dir = self.work / "busybox-bin"
            bb_dir.mkdir()
            os.symlink(busybox, bb_dir / "stat")
            bb_env = os.environ.copy()
            bb_env["PATH"] = f"{bb_dir}:{bb_env.get('PATH', '')}"
            envs.append(("busybox-stat", bb_env))

        for label, env in envs:
            for script in ("build-snapshot-database.sh", "build-delta-database.sh"):
                out = subprocess.check_output(
                    ["bash", str(REPO / "scripts" / script), "file-bytes", str(big)],
                    env=env,
                    text=True,
                ).strip()
                self.assertEqual(out, str(want), f"{script} ({label})")

    def test_stage_server_db_refuses_legacy_ntt_or_missing_raw_files(self):
        keep = self.build("stage-src", False)
        # The build stages again from its output.
        self.run_command(
            ["bash", REPO / "scripts/build-snapshot-database.sh", "stage-server-db", keep, self.work / "staged"],
            "stage-again",
        )
        self.assertEqual(sorted(p.name for p in (self.work / "staged").iterdir()),
                         sorted(p.name for p in (keep / "server-db").iterdir()))
        # A DB V2 Onion file present -> stage-server-db must fail closed.
        for name in V2_ONLY_ONION:
            (keep / name).write_bytes(b"v2")
            self.run_command(
                ["bash", REPO / "scripts/build-snapshot-database.sh", "stage-server-db", keep, self.work / f"staged-{name}"],
                f"stage-refuse-{name}",
                success=False,
            )
            (keep / name).unlink()
        # A legacy DPF artifact present -> stage-server-db must fail closed.
        for name in ("batch_pir_cuckoo.bin", "chunk_pir_cuckoo.bin", "merkle_bucket_root.bin",
                     "merkle_bucket_roots.bin", "merkle_bucket_tree_tops.bin"):
            (keep / name).write_bytes(b"dpf")
            self.run_command(
                ["bash", REPO / "scripts/build-snapshot-database.sh", "stage-server-db", keep, self.work / f"staged-{name}"],
                f"stage-refuse-{name}",
                success=False,
            )
            (keep / name).unlink()
        # Legacy NTT file present -> stage-server-db must fail closed.
        (keep / "onion_shared_ntt.bin").write_bytes(b"legacy")
        self.run_command(
            ["bash", REPO / "scripts/build-snapshot-database.sh", "stage-server-db", keep, self.work / "staged-ntt"],
            "stage-refuse-ntt",
            success=False,
        )
        (keep / "onion_shared_ntt.bin").unlink()
        # Missing required raw Onion file -> stage-server-db must fail closed.
        (keep / "onion_packed_entries.bin").unlink()
        self.run_command(
            ["bash", REPO / "scripts/build-snapshot-database.sh", "stage-server-db", keep, self.work / "staged-missing"],
            "stage-refuse-missing",
            success=False,
        )


if __name__ == "__main__":
    unittest.main()
