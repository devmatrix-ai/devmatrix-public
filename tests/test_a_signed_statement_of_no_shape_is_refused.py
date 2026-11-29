"""A signature says who wrote a seal statement, not what it holds: the verifier
refuses a signed statement of another shape by its class, and no statement or
keys file stops it on a traceback."""

import base64
import contextlib
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import verify_fingerprint as vf

VECTORS = Path(__file__).resolve().parents[1] / "conformance" / "seal-verifier-vectors"
VERIFIED = (
    "v8_qa_run_scored_to_two_decimals", "v8_qa_run_listed_seals_its_passes_by_count", "v8_client_run_client",
    "v7_qa_run_deferred", "v7_compile_devmatrix", "v6_self_attested_client", "v4_share_met",
)
KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"a statement of no shape: the test key").digest())
#: What each value of a document is replaced with.
OTHER = (None, 5, 1.5, True, [], {}, "x", ["x"], {"a": 1}, [[]])


def paths(value: object, at: tuple = ()) -> Iterator[tuple]:
    """Every value of the document, the first item standing for a list's."""
    if isinstance(value, dict):
        for key, held in value.items():
            yield (*at, key)
            yield from paths(held, (*at, key))
    elif isinstance(value, list) and value:
        yield (*at, 0)
        yield from paths(value[0], (*at, 0))


def edits(document: object) -> Iterator[tuple[str, object]]:
    """The document with each value removed, and replaced by one of every kind."""
    for at in paths(document):
        for gone, other in [(True, None), *((False, other) for other in OTHER)]:
            changed = json.loads(json.dumps(document))
            held = changed
            for step in at[:-1]:
                held = held[step]
            if gone:
                del held[at[-1]]
            else:
                held[at[-1]] = other
            yield f"{at} {'gone' if gone else other!r}", changed


def keys_document() -> dict:
    """The fixture keys file, its seal key replaced by this test's."""
    raw = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    document = json.loads((VECTORS / "keys.fixture.json").read_text(encoding="utf-8"))
    for key in document["keys"]:
        if key["purpose"] == "seal-signing":
            key.update(public_key=base64.b64encode(raw).decode("ascii"), kid="sha256:" + hashlib.sha256(raw).hexdigest())
    return document


class AStatementOfNoShape(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.trusted = vf.trusted_keys_of(keys_document(), "keys")

    def _vector(self, name: str) -> tuple[Path, Path | None, list[tuple[str, Path]], dict]:
        root = self.work / name
        shutil.copytree(VECTORS / name, root)
        evidence = root / "evidence" if (root / "evidence").is_dir() else None
        for held in filter(None, (root / "seal", evidence)):
            (held / "seal-public-key.pem").write_bytes(
                KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        downloads = [(path.stem, path) for path in sorted((root / "downloads").iterdir())]
        return root / "seal", evidence, downloads, json.loads((root / "seal" / "seal-statement.json").read_bytes())

    def _judged(self, seal: Path, evidence: Path | None, downloads: list, statement: object) -> list[str]:
        data = json.dumps(statement).encode()
        for held in filter(None, (seal, evidence)):
            (held / "seal-statement.json").write_bytes(data)
            (held / "seal-statement.sig.b64").write_text(base64.b64encode(KEY.sign(data)).decode("ascii"))
        if evidence is not None:
            # The manifest names the files as they are now: only the statement can fail.
            manifest = json.loads((evidence / "MANIFEST.json").read_bytes())
            for entry in manifest["files"]:
                held = (evidence / entry["path"]).read_bytes()
                entry.update(sha256=hashlib.sha256(held).hexdigest(), size_bytes=len(held))
            (evidence / "MANIFEST.json").write_text(json.dumps(manifest))
        failed: list = []
        with contextlib.redirect_stdout(io.StringIO()):
            vf.verify_binding(seal, downloads, None, self.trusted.keys, self.trusted.key_class, evidence, failed)
        return [failure.reason_class for failure in failed]

    def test_no_signed_statement_stops_the_verifier(self) -> None:
        """With and without its evidence. MUT-RED: do not read the shape."""
        for name in VERIFIED:
            seal, evidence, downloads, statement = self._vector(name)
            stopped, judged = [], 0
            with self.subTest(vector=name):
                for held in {None, evidence}:
                    for what, changed in edits(statement):
                        try:
                            self._judged(seal, held, downloads, changed)
                        except Exception as stop:  # every kind of stop is the defect
                            stopped.append(f"{what}: {stop!r}")
                        judged += 1
                self.assertGreater(judged, 200)
                self.assertEqual(stopped, [], f"{len(stopped)} of {judged}")

    def test_the_vectors_signed_anew_still_verify(self) -> None:
        for name in VERIFIED:
            with self.subTest(vector=name):
                self.assertEqual(self._judged(*self._vector(name)), [])

    def test_a_statement_of_another_shape_is_refused_by_its_class(self) -> None:
        """MUT-RED: one of the checks dropped."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        service = statement["services"][0]
        for change in (
            {"platform": None}, {"services": []}, {"services": ["x"]}, {"services": None},
            {"services": [service | {"name": 5}]}, {"services": [service | {"verification": ["x"]}]},
            {"services": [service | {"basis": ["x"]}]},
            {"services": [{key: value for key, value in service.items() if key != "proven_not_applicable_count"}]},
        ):
            with self.subTest(change=sorted(change)):
                self.assertEqual(self._judged(seal, evidence, downloads, statement | change), ["statement_version"])

    def test_no_keys_file_stops_its_reader(self) -> None:
        """Read whole, or refused by ``ValueError``."""
        read = 0
        for what, changed in edits(keys_document()):
            with self.subTest(edit=what), contextlib.suppress(ValueError):
                vf.trusted_keys_of(changed, "keys")
            read += 1
        self.assertGreater(read, 100)


if __name__ == "__main__":
    unittest.main()
