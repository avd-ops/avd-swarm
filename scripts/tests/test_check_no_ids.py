# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Unit tests for scripts/check-no-ids.sh."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_SRC = REPO_ROOT / "scripts" / "check-no-ids.sh"

# Construct synthetic GUIDs dynamically so check-no-ids.sh stays clean.
ALLOWED_GUID = "-".join(  # noqa: FLY002
    ["11111111", "2222", "3333", "4444", "555555555555"]
)
UNLISTED_GUID = "-".join(  # noqa: FLY002
    ["aaaaaaaa", "bbbb", "cccc", "dddd", "eeeeeeeeeeee"]
)


def _find_bash() -> str | None:
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            return str(git_bash)
        candidate = shutil.which("bash")
        if candidate and "system32" not in candidate.lower():
            return candidate
        return None
    return shutil.which("bash")


class TestCheckNoIds(unittest.TestCase):
    def setUp(self) -> None:
        self.bash = _find_bash()
        if not self.bash:
            self.skipTest("bash not available")
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.repo = Path(self._tmp.name)
        scripts_dir = self.repo / "scripts"
        scripts_dir.mkdir()
        (scripts_dir / "check-no-ids.sh").write_bytes(SCRIPT_SRC.read_bytes())
        (scripts_dir / "public-ids.txt").write_text(
            f"{ALLOWED_GUID} # synthetic allowed test ID\n",
            encoding="utf-8",
            newline="\n",
        )
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(
            ["git", "add", "scripts/check-no-ids.sh", "scripts/public-ids.txt"],
            cwd=self.repo,
            check=True,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_check(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.bash, "scripts/check-no-ids.sh"],
            cwd=self.repo,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_catches_unlisted_guid_in_untracked_file(self) -> None:
        (self.repo / "new_file.py").write_text(
            f'ID = "{UNLISTED_GUID}"\n', encoding="utf-8", newline="\n"
        )
        res = self._run_check()
        self.assertEqual(res.returncode, 1, msg=res.stdout + res.stderr)
        self.assertIn("Hardcoded ID: new_file.py:", res.stdout)

    def test_allows_listed_guid_in_untracked_file(self) -> None:
        (self.repo / "ok_file.py").write_text(
            f'ID = "{ALLOWED_GUID}"\n', encoding="utf-8", newline="\n"
        )
        res = self._run_check()
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("No hardcoded IDs.", res.stdout)

    def test_skips_gitignored_untracked_file(self) -> None:
        (self.repo / ".gitignore").write_text(
            "*.local.json\n", encoding="utf-8", newline="\n"
        )
        (self.repo / "dev.local.json").write_text(
            f'{{"id": "{UNLISTED_GUID}"}}\n', encoding="utf-8", newline="\n"
        )
        res = self._run_check()
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("No hardcoded IDs.", res.stdout)

    def test_catches_unlisted_guid_in_tracked_file(self) -> None:
        (self.repo / "tracked.py").write_text(
            f'ID = "{UNLISTED_GUID}"\n', encoding="utf-8", newline="\n"
        )
        subprocess.run(["git", "add", "tracked.py"], cwd=self.repo, check=True)
        res = self._run_check()
        self.assertEqual(res.returncode, 1, msg=res.stdout + res.stderr)
        self.assertIn("Hardcoded ID: tracked.py:", res.stdout)


if __name__ == "__main__":
    unittest.main()
