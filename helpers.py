import os
import shutil
import tempfile
import unittest


class TempDirTestCase(unittest.TestCase):
    """Gives each test a fresh folder: self.root (monitored) and self.db (baseline path)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fim-test-")
        self.root = os.path.join(self.tmp, "root")
        os.makedirs(self.root)
        self.db = os.path.join(self.tmp, "baseline.json")
        self._env = os.environ.pop("FIM_KEY", None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        if self._env is not None:
            os.environ["FIM_KEY"] = self._env

    def write(self, rel, content="data\n", mode=None):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(content)
        if mode is not None:
            os.chmod(path, mode)
        return path
