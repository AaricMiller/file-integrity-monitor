import hashlib
import json
import os
import unittest

from fim.baseline import Baseline, BaselineError, TamperedBaselineError, load, save
from fim.scanner import is_excluded, normalize, scan

from .helpers import TempDirTestCase


class TestScanner(TempDirTestCase):
    def test_hashes_match_hashlib(self):
        path = self.write("a.txt", "hello\n")
        record = scan([self.root]).records[normalize(path)]
        self.assertEqual(record.hash, hashlib.sha256(b"hello\n").hexdigest())
        self.assertEqual(record.size, 6)

    def test_other_algorithms(self):
        path = self.write("a.txt", "hello\n")
        record = scan([self.root], algorithm="sha512").records[normalize(path)]
        self.assertEqual(record.hash, hashlib.sha512(b"hello\n").hexdigest())

    def test_records_permissions_including_setuid(self):
        path = self.write("tool", mode=0o4755)
        self.assertEqual(scan([self.root]).records[normalize(path)].mode, 0o4755)

    def test_walks_subfolders(self):
        self.write("a/b/c/deep.txt")
        self.assertEqual(len(scan([self.root]).records), 1)

    def test_excludes_by_name_and_path(self):
        self.write("keep.txt")
        self.write("skip.swp")
        self.write(".git/config")
        self.write("cache/x.bin")
        result = scan([self.root], excludes=["*.swp", "*/.git/*", "cache"])
        names = {p.rsplit("/", 1)[-1] for p in result.records}
        self.assertEqual(names, {"keep.txt"})

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_symlinks_are_recorded_not_followed(self):
        outside = os.path.join(self.tmp, "outside.txt")
        with open(outside, "w") as f:
            f.write("secret")
        link = os.path.join(self.root, "link")
        os.symlink(outside, link)
        records = scan([self.root]).records
        self.assertEqual(records[normalize(link)].kind, "symlink")
        self.assertEqual(records[normalize(link)].link_target, outside)
        self.assertNotIn(normalize(outside), records)

    def test_missing_root_is_an_error_not_a_crash(self):
        result = scan([os.path.join(self.tmp, "nope")])
        self.assertEqual(len(result.errors), 1)

    def test_skip_paths(self):
        path = self.write("baseline.json")
        self.assertNotIn(normalize(path), scan([self.root], skip_paths=[path]).records)

    def test_quick_mode_reuses_hashes(self):
        self.write("a.txt")
        first = scan([self.root]).records
        second = scan([self.root], previous=first)
        self.assertEqual(second.reused_hashes, 1)

    def test_is_excluded(self):
        self.assertTrue(is_excluded("/x/y/file.swp", ["*.swp"]))
        self.assertFalse(is_excluded("/x/y/file.txt", ["*.swp"]))


class TestBaselineSigning(TempDirTestCase):
    def make(self, key=None):
        self.write("a.txt")
        baseline = Baseline(roots=[self.root], excludes=[], files=scan([self.root]).records)
        save(baseline, self.db, key)

    def tamper(self):
        with open(self.db) as f:
            data = json.load(f)
        record = next(iter(data["files"].values()))
        record["hash"] = "0" * 64
        with open(self.db, "w") as f:
            json.dump(data, f)
        return data

    def test_round_trip(self):
        self.make()
        baseline = load(self.db)
        self.assertEqual(len(baseline.files), 1)
        self.assertEqual(baseline.signature_status, "unsigned")

    def test_signed_baseline_verifies(self):
        self.make(key=b"k")
        self.assertEqual(load(self.db, b"k").signature_status, "verified")

    def test_signed_baseline_without_key_is_unverified(self):
        self.make(key=b"k")
        self.assertEqual(load(self.db).signature_status, "unverified")

    def test_tampering_is_detected(self):
        self.make(key=b"k")
        self.tamper()
        with self.assertRaises(TamperedBaselineError):
            load(self.db, b"k")

    def test_wrong_key_is_rejected(self):
        self.make(key=b"k")
        with self.assertRaises(TamperedBaselineError):
            load(self.db, b"other")

    def test_stripped_signature_is_detected(self):
        self.make(key=b"k")
        data = self.tamper()
        del data["signature"]
        with open(self.db, "w") as f:
            json.dump(data, f)
        with self.assertRaises(TamperedBaselineError):
            load(self.db, b"k")

    def test_baseline_file_is_private(self):
        self.make()
        if os.name == "posix":
            self.assertEqual(os.stat(self.db).st_mode & 0o777, 0o600)

    def test_missing_and_invalid_baselines(self):
        with self.assertRaises(BaselineError):
            load(self.db)
        with open(self.db, "w") as f:
            f.write("{not json")
        with self.assertRaises(BaselineError):
            load(self.db)


if __name__ == "__main__":
    unittest.main()
