import io
import json
import os
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from fim.baseline import load
from fim.cli import cmd_watch, build_parser, main

from .helpers import TempDirTestCase

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CliTestCase(TempDirTestCase):
    def fim(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([*args, "--db", self.db])
        return code, out.getvalue(), err.getvalue()


class TestInitAndCheck(CliTestCase):
    def setUp(self):
        super().setUp()
        self.write("etc/passwd", "root:x:0:0\n")
        self.write("srv/index.html")

    def test_clean_check_exits_0(self):
        self.assertEqual(self.fim("init", self.root)[0], 0)
        code, out, _ = self.fim("check", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("No changes", out)

    def test_changes_exit_1(self):
        self.fim("init", self.root)
        self.write("etc/passwd", "root:x:0:0\nevil:x:0:0\n")
        code, out, _ = self.fim("check", "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("CRITICAL", out)

    def test_fail_on_threshold(self):
        self.fim("init", self.root)
        self.write("srv/index.html", "new content\n")  # medium
        self.assertEqual(self.fim("check", "--fail-on", "high")[0], 0)
        self.assertEqual(self.fim("check", "--fail-on", "medium")[0], 1)

    def test_json_output_and_log(self):
        self.fim("init", self.root)
        self.write("srv/new.txt")
        log = os.path.join(self.tmp, "alerts.jsonl")
        code, out, _ = self.fim("check", "--format", "json", "--log", log)
        data = json.loads(out)
        self.assertEqual(data["changes"][0]["kind"], "added")
        with open(log) as f:
            entry = json.loads(f.readline())
        self.assertEqual((entry["source"], entry["kind"]), ("fim", "added"))

    def test_init_refuses_to_overwrite(self):
        self.fim("init", self.root)
        code, _, err = self.fim("init", self.root)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        self.assertEqual(self.fim("init", self.root, "--force")[0], 0)

    def test_baseline_inside_monitored_folder_is_ignored(self):
        self.db = os.path.join(self.root, "baseline.json")
        self.fim("init", self.root)
        self.assertEqual(self.fim("check")[0], 0)

    def test_missing_baseline(self):
        code, _, err = self.fim("check")
        self.assertEqual(code, 2)
        self.assertIn("fim init", err)

    def test_tampered_baseline_exits_3(self):
        with mock.patch.dict(os.environ, {"FIM_KEY": "secret"}):
            self.fim("init", self.root)
            with open(self.db) as f:
                data = json.load(f)
            for record in data["files"].values():
                record["size"] += 1
            with open(self.db, "w") as f:
                json.dump(data, f)
            code, _, err = self.fim("check")
        self.assertEqual(code, 3)
        self.assertIn("INTEGRITY FAILURE", err)

    def test_key_file(self):
        key_file = os.path.join(self.tmp, "key")
        with open(key_file, "w") as f:
            f.write("from-a-file\n")
        self.fim("init", self.root, "--key-file", key_file)
        self.assertEqual(load(self.db, b"from-a-file").signature_status, "verified")


class TestUpdate(CliTestCase):
    def setUp(self):
        super().setUp()
        self.write("a/one.txt")
        self.write("b/two.txt")
        self.fim("init", self.root)

    def test_update_accepts_changes(self):
        self.write("a/one.txt", "changed\n")
        self.assertEqual(self.fim("update", "--yes")[0], 0)
        self.assertEqual(self.fim("check")[0], 0)

    def test_update_only_some_paths(self):
        self.write("a/one.txt", "changed\n")
        self.write("b/two.txt", "changed\n")
        self.fim("update", "--yes", "--path", os.path.join(self.root, "a"))
        code, out, _ = self.fim("check", "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("b/two.txt", out)
        self.assertNotIn("a/one.txt", out)

    def test_update_needs_confirmation_when_not_interactive(self):
        self.write("a/one.txt", "changed\n")
        with mock.patch("sys.stdin.isatty", return_value=False):
            self.fim("update")
        self.assertEqual(self.fim("check")[0], 1)  # nothing was accepted

    def test_signed_baseline_needs_key_to_update(self):
        with mock.patch.dict(os.environ, {"FIM_KEY": "secret"}):
            self.fim("init", self.root, "--force")
        self.write("a/one.txt", "changed\n")
        code, _, err = self.fim("update", "--yes")
        self.assertEqual(code, 2)
        self.assertIn("provide the key", err)


class TestWatch(CliTestCase):
    def test_watch_reports_changes(self):
        self.write("a.txt")
        self.fim("init", self.root)
        self.write("b.php")
        args = build_parser().parse_args(["watch", "--db", self.db, "--interval", "0", "--no-color"])
        out = io.StringIO()
        with redirect_stdout(out):
            cmd_watch(args, None, max_rounds=2)
        lines = [line for line in out.getvalue().splitlines() if "b.php" in line]
        self.assertEqual(len(lines), 1)  # reported once, not on every round
        self.assertIn("HIGH", lines[0])


class TestDemo(TempDirTestCase):
    def test_demo_runs_and_catches_everything(self):
        result = subprocess.run([sys.executable, os.path.join(REPO, "demo", "simulate_attack.py")],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3 critical · 6 high · 1 medium", result.stdout)
        self.assertIn("exit code 3", result.stdout)
