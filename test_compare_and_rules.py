import os
import unittest

from fim.compare import compare
from fim.scanner import FileRecord, scan

from .helpers import TempDirTestCase


def rec(path, content="x", mode=0o644, mtime=1, kind="file", target=None, uid=0):
    return FileRecord(path=path, kind=kind, size=len(content), mode=mode, uid=uid, gid=0,
                      mtime_ns=mtime, hash=None if kind == "symlink" else f"h-{content}",
                      link_target=target)


def one(old, new, **kwargs):
    changes = compare({r.path: r for r in old}, {r.path: r for r in new}, **kwargs)
    return changes


class TestChangeKinds(unittest.TestCase):
    def test_no_changes(self):
        self.assertEqual(one([rec("/a")], [rec("/a")]), [])

    def test_added_removed_modified(self):
        changes = one([rec("/a"), rec("/b")], [rec("/a", "new", mtime=2), rec("/c", "other")])
        kinds = {c.path: c.kind for c in changes}
        self.assertEqual(kinds, {"/a": "modified", "/b": "removed", "/c": "added"})

    def test_metadata_only(self):
        [change] = one([rec("/a")], [rec("/a", mode=0o600)])
        self.assertEqual(change.kind, "metadata")
        self.assertIn("-rw-r--r-- → -rw-------", change.details[0])

    def test_owner_change(self):
        [change] = one([rec("/a")], [rec("/a", uid=1000)])
        self.assertIn("owner 0:0 → 1000:0", change.details[0])

    def test_mtime_only_is_ignored(self):
        self.assertEqual(one([rec("/a", mtime=1)], [rec("/a", mtime=99)]), [])

    def test_move_detected(self):
        [change] = one([rec("/old/name", "same")], [rec("/new/name", "same")])
        self.assertEqual((change.kind, change.old_path), ("moved", "/old/name"))

    def test_symlink_retarget(self):
        [change] = one([rec("/l", kind="symlink", target="/a")], [rec("/l", kind="symlink", target="/b")])
        self.assertEqual(change.kind, "modified")

    def test_sorted_by_severity(self):
        changes = one([rec("/x/etc/passwd"), rec("/x/readme")],
                      [rec("/x/etc/passwd", "y", mtime=2), rec("/x/readme", "y", mtime=2)])
        self.assertEqual([c.severity for c in changes], ["critical", "medium"])


class TestRiskRules(unittest.TestCase):
    def severity(self, old, new, **kw):
        [change] = one(old, new, **kw)
        return change.severity, " ".join(change.findings)

    def test_authorized_keys_is_critical(self):
        sev, why = self.severity([rec("/home/a/.ssh/authorized_keys")],
                                 [rec("/home/a/.ssh/authorized_keys", "more", mtime=2)])
        self.assertEqual(sev, "critical")
        self.assertIn("T1098.004", why)

    def test_setuid_added_is_critical(self):
        sev, why = self.severity([rec("/opt/tool", mode=0o755)], [rec("/opt/tool", mode=0o4755)])
        self.assertEqual(sev, "critical")
        self.assertIn("T1548.001", why)

    def test_setuid_removed_is_not_critical(self):
        sev, _ = self.severity([rec("/opt/tool", mode=0o4755)], [rec("/opt/tool", mode=0o755)])
        self.assertEqual(sev, "medium")

    def test_world_writable_is_high(self):
        sev, _ = self.severity([rec("/opt/app.conf")], [rec("/opt/app.conf", mode=0o666)])
        self.assertEqual(sev, "high")

    def test_new_web_script_is_high(self):
        sev, why = self.severity([], [rec("/var/www/uploads/x.php")])
        self.assertEqual(sev, "high")
        self.assertIn("web shell", why)

    def test_new_executable_is_medium(self):
        sev, _ = self.severity([], [rec("/opt/run", mode=0o755)])
        self.assertEqual(sev, "medium")

    def test_ordinary_new_file_is_low(self):
        sev, _ = self.severity([], [rec("/srv/notes.txt")])
        self.assertEqual(sev, "low")

    def test_timestomping_is_high(self):
        sev, why = self.severity([rec("/opt/f", "a", mtime=5)], [rec("/opt/f", "b", mtime=5)])
        self.assertEqual(sev, "high")
        self.assertIn("T1070.006", why)

    def test_deleted_log_is_high(self):
        sev, why = self.severity([rec("/var/log/auth.log")], [])
        self.assertEqual(sev, "high")
        self.assertIn("T1070.002", why)

    def test_cron_and_systemd(self):
        self.assertEqual(self.severity([], [rec("/etc/cron.d/job")])[0], "high")
        self.assertEqual(self.severity([], [rec("/etc/systemd/system/evil.service")])[0], "high")

    def test_custom_critical_pattern(self):
        sev, _ = self.severity([rec("/srv/app/settings.py")], [rec("/srv/app/settings.py", "y", mtime=2)],
                               critical_patterns=["*/settings.py"])
        self.assertEqual(sev, "critical")


class TestRealFiles(TempDirTestCase):
    def test_timestomp_caught_by_full_scan_but_missed_by_quick_scan(self):
        path = self.write("usr/bin/tool", "original\n")
        before = scan([self.root]).records
        stat = os.stat(path)
        with open(path, "w") as f:
            f.write("trojaned\n")  # same length, so the size doesn't change either
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))

        full = compare(before, scan([self.root]).records)
        self.assertEqual(len(full), 1)
        self.assertIn("Timestomp", " ".join(full[0].findings))

        quick = compare(before, scan([self.root], previous=before).records)
        self.assertEqual(quick, [])  # the trade-off quick mode makes


if __name__ == "__main__":
    unittest.main()
