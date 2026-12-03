"""The published platform-seal records the verifier is held to, by verdict.

``conformance/published-platform-seal-vectors`` holds published records, each
with the verdict the verifier gives it under the fixture seal key of the
shared seal vectors. A verified record names the shared seal it was published
from: its ``statement_sha256`` is that seal statement's SHA-256 and its seal
signature verifies over those bytes, so the record is the one DevMatrix
publishes for that seal. ``published-platform-seal/5`` records a seal one of
whose services a QA run graded B only for failed tests outside the security
categories; a seal at A or better is still a ``/4``.

Run from the repository root: python -m unittest discover -s tests
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
vf = importlib.import_module("verify_fingerprint")

RECORDS = ROOT / "conformance" / "published-platform-seal-vectors"
SEALS = ROOT / "conformance" / "seal-verifier-vectors"
VECTORS_SCHEMA = "published-platform-seal-vectors/1"


def _document() -> dict:
    return json.loads((RECORDS / "VECTORS.json").read_text(encoding="utf-8"))


class ThePublishedRecordVectors(unittest.TestCase):
    def test_every_record_is_judged_as_it_expects(self) -> None:
        """MUT-RED: a /5 rule of the verifier removed, or /5 unknown to it."""
        document = _document()
        self.assertEqual(document["schema"], VECTORS_SCHEMA)
        keys = json.loads((RECORDS / document["keys"]).read_text(encoding="utf-8"))["keys"]
        vectors = document["vectors"]
        self.assertGreater(len(vectors), 0, "no vector loaded: nothing was compared")
        ids = [vector["id"] for vector in vectors]
        self.assertEqual(len(ids), len(set(ids)), "a vector id is repeated")
        held = {path.relative_to(RECORDS).as_posix() for path in (RECORDS / "records").glob("*.json")}
        self.assertEqual(held, {vector["record"] for vector in vectors}, "a record file is held by no vector")
        for vector in vectors:
            with self.subTest(vector=vector["id"]):
                record = json.loads((RECORDS / vector["record"]).read_text(encoding="utf-8"))
                if vector["expect"] == "VERIFIED":
                    lines = vf.check_published_platform_seal(record, keys, document["key_class"])
                    self.assertIn(f"[OK] platform seal: {record['schema']} of a", lines[0])
                else:
                    self.assertEqual(vector["expect"], "FAILED")
                    with self.assertRaises(vf.AttestationRefused) as raised:
                        vf.check_published_platform_seal(record, keys, document["key_class"])
                    self.assertTrue(str(raised.exception).startswith(vector["refused_at"]), str(raised.exception))

    def test_a_verified_record_is_the_record_of_its_shared_seal(self) -> None:
        verified = [vector for vector in _document()["vectors"] if vector["expect"] == "VERIFIED"]
        self.assertEqual({"published-platform-seal/4", "published-platform-seal/5"},
                         {json.loads((RECORDS / v["record"]).read_text(encoding="utf-8"))["schema"] for v in verified})
        for vector in verified:
            with self.subTest(vector=vector["id"]):
                record = json.loads((RECORDS / vector["record"]).read_text(encoding="utf-8"))
                seal = SEALS / vector["from_seal_vector"] / "seal"
                body = (seal / "seal-statement.json").read_bytes()
                self.assertEqual(record["statement_sha256"], hashlib.sha256(body).hexdigest())
                statement = json.loads(body)
                self.assertEqual((record["seal_hash"], record["statement_schema_id"]),
                                 (statement["seal_hash"], statement["schema_id"]))
                signature = record["seal_signature"]["signature_b64"]
                self.assertEqual(signature, (seal / "seal-statement.sig.b64").read_text(encoding="utf-8").strip())
                key = Ed25519PublicKey.from_public_bytes(base64.b64decode(record["seal_public_key"]["public_key_b64"]))
                key.verify(base64.b64decode(signature), body)

    def test_a_b_record_says_it_is_sealed_at_b(self) -> None:
        document = _document()
        keys = json.loads((RECORDS / document["keys"]).read_text(encoding="utf-8"))["keys"]
        record = json.loads((RECORDS / "records" / "v5_qa_b_for_failed_tests.json").read_text(encoding="utf-8"))
        lines = vf.check_published_platform_seal(record, keys, document["key_class"])
        self.assertIn(
            "[OK] platform seal: services[0] graded B, sealed at grade B for failed tests outside the security "
            "categories, below the grade A, 1 failed test(s)", lines)


if __name__ == "__main__":
    unittest.main()
