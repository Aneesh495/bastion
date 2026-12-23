"""Persist SQLite mutations that also return rows."""
import tempfile
import unittest
from pathlib import Path

from bastion.engine import SQLiteEngine


class ReturningTests(unittest.TestCase):
    def test_returning_mutation_is_committed_before_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "data.db")
            engine = SQLiteEngine(path)
            try:
                engine.execute("CREATE TABLE readings (value INTEGER)")
                result = engine.execute("INSERT INTO readings VALUES (?) RETURNING value", (7,))
                self.assertEqual(result.rows, [[7]])
                self.assertEqual(engine.execute("SELECT value FROM readings").rows, [[7]])
            finally:
                engine.close()
            reopened = SQLiteEngine(path)
            try:
                self.assertEqual(reopened.execute("SELECT value FROM readings").rows, [[7]])
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
