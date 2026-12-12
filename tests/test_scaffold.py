import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ScaffoldTest(unittest.TestCase):
    def run_service(
        self, op: str, config: str = "examples/config.json"
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(ROOT / "bin/service"), op, "--config", str(ROOT / config), "--format", "json"],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_validate_and_status(self) -> None:
        for op, result in [("validate", "valid"), ("status", "release_candidate")]:
            p = self.run_service(op)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout)["result"], result)

    def test_unimplemented_fails(self) -> None:
        for op in ("plan", "apply", "health", "backup", "restore", "upgrade", "destroy"):
            p = self.run_service(op)
            self.assertEqual(p.returncode, 3)
            self.assertEqual(json.loads(p.stdout)["result"], "not_implemented")

    def test_missing_config_fails(self) -> None:
        self.assertEqual(self.run_service("validate", "missing.json").returncode, 2)


if __name__ == "__main__":
    unittest.main()
