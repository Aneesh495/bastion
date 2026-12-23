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
                ("SELECT 'PASS' AS status, 'a;b' AS detail; -- trailing comment", 0, "1 test suites passed, 0 failed"),
                ("-- only a comment;\n/* another */", 1, "no SQL statements"),
                ("SELECT 'PASS' AS status; -- comment;\nSELECT 'FAIL' AS status;", 1, "invalid assertion status"),
                ("SELECT 'SKIPPED' AS status;", 1, "invalid assertion status"),
                ("SELECT NULL AS status;", 1, "invalid assertion status"),
                ("SELECT 1 AS value;", 1, "invalid assertion status"),
                ("SELECT 'PASS' AS status WHERE 0; SELECT 'PASS';", 1, "no assertion rows"),
                ("SELECT 'PASS' AS status, 'FAIL' AS expected;", 0, "1 test suites passed, 0 failed"),
                ("SELECT 'FAIL' AS status, 'PASS' AS expected;", 1, "invalid assertion status"),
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

    def test_sql_source_read_error_is_reported_without_traceback(self):
        import bastion.cli
        source = Path(bastion.cli.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(source, root / "bastion")
            (root / "sql").mkdir()
            (root / "sql" / "invalid.sql").write_bytes(bytes([255]))
            (root / "sql" / "empty.sql").write_text("", encoding="utf-8")
            db = root / "must-not-be-created.sqlite"
            command = [sys.executable, "-m", "bastion.cli", "--engine", "sqlite",
                       "--db-path", str(db), "verify-syntax"]
            env = {**os.environ, "PYTHONPATH": str(root)}
            result = subprocess.run(command, cwd=root, env=env, text=True,
                                    capture_output=True, check=False)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("cannot read SQL file sql/invalid.sql", result.stderr)
            self.assertIn("empty file sql/empty.sql", output)
            self.assertIn("(2 errors)", output)
            self.assertNotIn("Traceback", output)
            self.assertFalse(db.exists())


if __name__ == "__main__":
    unittest.main()
