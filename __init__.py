"""File integrity monitor: detect unauthorised changes to files."""

from .baseline import Baseline, BaselineError, TamperedBaselineError
from .compare import Change, compare
from .monitor import CheckResult, create_baseline, run_check, update_baseline
from .scanner import FileRecord, scan

__all__ = ["Baseline", "BaselineError", "Change", "CheckResult", "FileRecord",
           "TamperedBaselineError", "compare", "create_baseline", "run_check", "scan",
           "update_baseline"]
__version__ = "1.0.0"
