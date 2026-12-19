"""The CLI reports database files it cannot open without a traceback."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class DatabaseOpenErrors(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "bin" / "bastion"), *args, "stats"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )

    def assert_clean_failure(self, result, db_path):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn(f"cannot open database {db_path}", result.stderr)

    def test_missing_parent_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "missing" / "x.db")
            for engine in ([], ["--engine", "sqlite"]):
                with self.subTest(engine=engine):
                    self.assert_clean_failure(self.run_cli(*engine, "--db-path", db), db)
            self.assertFalse(Path(db).parent.exists())

    def test_path_is_a_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assert_clean_failure(self.run_cli("--db-path", tmp), tmp)

    def test_file_is_not_a_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "notes.txt"
            db.write_text("this is not a sqlite database\n" * 20, encoding="utf-8")
            self.assert_clean_failure(self.run_cli("--engine", "sqlite", "--db-path", str(db)), str(db))

    def test_memory_database_still_works(self):
        result = self.run_cli("--db-path", ":memory:")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("cannot open database", result.stderr)


if __name__ == "__main__":
    unittest.main()
