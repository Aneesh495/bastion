"""Drive the installed CLI with isolated suite packages and a disposable DB."""
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest


class SuiteDiscovery(unittest.TestCase):
    def test_missing_blank_and_valid_suites(self):
        import bastion.cli
        source = Path(bastion.cli.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(source, root / "bastion")
            db = root / "fixture.sqlite"
            # The CLI should run the supplied suites, not require real telemetry.
            with sqlite3.connect(db) as connection:
                connection.executescript(
                    "CREATE TABLE core_cloud_accounts (id INTEGER);"
                    "INSERT INTO core_cloud_accounts VALUES (1);"
                )
            env = {**os.environ, "PYTHONPATH": str(root)}
            for sql, expected, message in [
                (None, 1, "No SQL verification suites found"),
                (" ; \n", 1, "no SQL statements"),
                ("SELECT 'PASS' WHERE 0;", 1, "no assertion rows"),
                ("SELECT 'PASS';", 0, "1 test suites passed, 0 failed"),
            ]:
                with self.subTest(sql=sql):
                    if sql is not None:
                        (root / "tests").mkdir(exist_ok=True)
                        (root / "tests" / "fixture.sql").write_text(sql, encoding="utf-8")
                    result = subprocess.run(
                        [sys.executable, "-m", "bastion.cli", "--engine", "sqlite",
                         "--db-path", str(db), "test"],
                        cwd=root, env=env, text=True, capture_output=True, check=False,
                    )
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, expected, output)
                    self.assertIn(message, output)


if __name__ == "__main__":
    unittest.main()
