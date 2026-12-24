import io
import json
import os
import unittest

os.environ.setdefault("ZAPPROOF_PEPPER", "pepper-de-teste")
from zapproof.tracing import log_verify, trace_issue  # noqa: E402


class TracingTest(unittest.TestCase):
    def test_issue_ok_sem_pii(self):
        stream = io.StringIO()
        with trace_issue("quote", stream=stream) as box:
            box["receipt"] = {"hash": "abcdef0123456789"}
        record = json.loads(stream.getvalue())
        self.assertEqual(record["event"], "issue_ok")
        self.assertEqual(record["receipt_hash_prefix"], "abcdef012345")
        self.assertNotIn("48999999999", stream.getvalue())

    def test_issue_negado_registra_e_repropaga(self):
        stream = io.StringIO()
        with self.assertRaises(ValueError):
            with trace_issue("discount", stream=stream):
                raise ValueError("fora da alçada")
        self.assertEqual(json.loads(stream.getvalue())["event"], "issue_denied")

    def test_log_verify(self):
        stream = io.StringIO()
        log_verify(3, [], stream=stream)
        record = json.loads(stream.getvalue())
        self.assertTrue(record["ok"])
        self.assertEqual(record["receipts"], 3)


if __name__ == "__main__":
    unittest.main()
