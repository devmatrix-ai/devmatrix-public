"""A signature says who wrote a seal statement, not what it holds: the verifier
refuses a signed statement of another shape by its class, and no statement or
keys file stops it on a traceback."""

import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import tempfile
import time
import unittest
import unittest.mock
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
OTHER = (None, 5, 1.5, True, [], {}, "x", ["x"], {"a": 1}, [[]], "\ud800")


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
            yield f"{at} {'gone' if gone else repr(other)}", changed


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
            {"services": [service | {"merkle_root": ""}]},
        ):
            with self.subTest(change=sorted(change)):
                self.assertEqual(self._judged(seal, evidence, downloads, statement | change), ["statement_version"])

    def test_a_statement_lacking_what_every_version_states_is_refused_by_its_class(self) -> None:
        """MUT-RED: a field off its list of texts."""
        fields = [("seal_hash",), ("sealed_at",), ("platform", "spec_hash"), ("services",)] + [
            ("services", 0, *rest) for rest in (
                ("name",), ("spec_hash",), ("merkle_root",), ("build_fingerprint",), ("fingerprint_attestation",),
                ("evidence",), ("evidence", "key_id"), ("evidence", "verify_key"), ("evidence", "content_hash"),
                ("evidence", "signature"))]
        of_basis = [("services", 0, "proven_not_applicable_count"), ("services", 0, "proof_rows_sha256")]
        for name in ("v4_share_met", "v6_self_attested_client", "v7_compile_devmatrix"):
            seal, evidence, downloads, statement = self._vector(name)
            edited = dict(edits(statement))
            for at in fields + (of_basis if name.startswith("v7") else []):
                # sealed_at is read first, against the key's window.
                expected = ["key"] if at == ("sealed_at",) else ["statement_version"]
                with self.subTest(vector=name, gone=at):
                    self.assertEqual(self._judged(seal, evidence, downloads, edited[f"{at} gone"]), expected)

    def test_a_document_holding_half_a_surrogate_pair_is_not_read(self) -> None:
        """MUT-RED: do not ask whether it is Unicode."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        self.assertEqual(self._judged(seal, evidence, downloads, statement | {"schema_id": "\ud800"}), ["signature"])

    def test_no_keys_file_stops_its_reader(self) -> None:
        """Refused by name, or read and a seal checked against it. MUT-RED: a
        status that is not text read; a file nested too deep read."""
        seal, evidence, downloads, statement = self._vector("v6_self_attested_client")
        path, refused = self.work / "keys.json", 0
        for what, changed in edits(keys_document()):
            path.write_text(json.dumps(changed))
            with self.subTest(edit=what), contextlib.redirect_stdout(io.StringIO()):
                try:
                    self.trusted = vf.load_trusted_keys(path)
                except SystemExit as stop:
                    self.assertEqual(stop.code, 1)
                    refused += 1
                    continue
                for key_id in (statement["key_id"], *OTHER):
                    self._judged(seal, evidence, downloads, statement | {"key_id": key_id})
        self.assertGreater(refused, 50)

    def test_a_document_two_readers_could_read_two_ways_is_not_read(self) -> None:
        """MUT-RED: a key named twice, NaN, another encoding or a byte-order
        mark read."""
        for data in (b'{"a": 1, "a": 2}', b'{"a": NaN}', '{"a": 1}'.encode("utf-16"), b'\xef\xbb\xbf{"a": 1}'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                vf.parsed_json(data)
        self.assertEqual(vf.parsed_json(b'{"a": 1}'), {"a": 1})

    def test_a_signature_or_key_written_otherwise_is_refused(self) -> None:
        """MUT-RED: base64 read by dropping what is not base64; a key file of
        an algorithm this verifier does not read stops it."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        evidence_of = statement["services"][0]["evidence"]
        for changed in (evidence_of | {"signature": evidence_of["signature"] + "!"},
                        evidence_of | {"verify_key": evidence_of["verify_key"] + "!"}):
            self.assertEqual(self._judged(seal, evidence, downloads, statement | {
                "services": [statement["services"][0] | {"evidence": changed}]}), ["signature"])
        der = KEY.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        for body in (der.replace(bytes([0x2B, 0x65, 0x70]), bytes([0x2B, 0x65, 0x77])), b"\x00"):
            (seal / "seal-public-key.pem").write_text(
                "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(body).decode() + "\n-----END PUBLIC KEY-----\n")
            self.assertEqual(self._judged(seal, evidence, downloads, statement), ["key"])

    def test_a_line_prints_what_acts_on_a_terminal_as_its_escape(self) -> None:
        """MUT-RED: printed as read."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        statement["services"][0]["evidence"]["key_id"] = "k\x1b[2J\u202e"
        self._judged(seal, evidence, downloads, statement)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            vf.verify_binding(seal, downloads, None, self.trusted.keys, self.trusted.key_class, evidence, [])
        self.assertIn("k\\x1b[2J\\u202e", said.getvalue())
        self.assertNotIn("\x1b", said.getvalue())

    def test_the_one_verdict_the_bundled_verifier_reaches_otherwise(self) -> None:
        """2026-11-30. A seal-statement/2 states no measurer, so a download
        cannot be bound to who measured it: refused here, VERIFIED by the
        bundled verifier, which read it so when those seals were taken. It
        ends when the seals DevMatrix holds are known to have none of that
        version; until then nothing else may differ (``SWEEP.json``)."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        self.assertEqual(self._judged(seal, evidence, downloads, statement | {"schema_id": "seal-statement/2"}),
                         ["statement_version"])

    def test_a_keys_file_nested_too_deep_is_refused(self) -> None:
        path = self.work / "keys.json"
        path.write_bytes(b"[" * 200_000)
        with contextlib.redirect_stdout(io.StringIO()) as said, self.assertRaises(SystemExit) as stop:
            vf.load_trusted_keys(path)
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("keys file refused", said.getvalue())

    def test_a_number_no_reader_holds_is_not_json(self) -> None:
        """MUT-RED: parsed as infinity, it stops the verifier where it is
        written again; a bound some versions of Python put themselves, others
        do not."""
        for data, why in ((b"[1e400]", "no reader holds"), (b"[-1e400]", "no reader holds"),
                          (b"[" + b"9" * 4301 + b"]", "more digits")):
            with self.subTest(data=data[:8]), self.assertRaisesRegex(ValueError, why):
                vf.parsed_json(data)

    def test_a_file_that_is_a_pipe_or_has_no_end_is_not_read(self) -> None:
        """MUT-RED: read whole -> it never ends."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        self.assertEqual(self._judged(seal, evidence, downloads, statement), [])
        with unittest.mock.patch.object(vf, "SEAL_FILE_MAX_BYTES", 10):
            self.assertEqual(self._judged(seal, evidence, downloads, statement), ["signature"])
        with unittest.mock.patch.object(vf, "DOCUMENT_MAX_BYTES", 10):
            self.assertEqual(self._judged(seal, evidence, downloads, statement), ["attestation_identity"])
        pipe = self.work / "pipe"
        os.mkfifo(pipe)
        self.assertEqual(self._judged(seal, evidence, [("app", pipe)], statement), ["attestation_identity"])
        with self.assertRaises(OSError):
            vf.read_json(pipe)
        (seal / "seal-public-key.pem").unlink()
        os.mkfifo(seal / "seal-public-key.pem")
        self.assertEqual(self._judged(seal, evidence, downloads, statement), ["signature"])

    def test_the_attestation_judged_is_the_one_whose_digest_was_checked(self) -> None:
        """MUT-RED: read again after its digest -> another file put there in
        between is judged."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        ((_, path),) = downloads
        read, reads = vf.read_bounded, []

        def swapped(asked: Path, cap: int) -> bytes:
            data = read(asked, cap)
            if asked == path:
                reads.append(asked)
                path.write_bytes(b"{}")
            return data

        with unittest.mock.patch.object(vf, "read_bounded", swapped):
            self.assertEqual(self._judged(seal, evidence, downloads, statement), [])
        self.assertEqual(len(reads), 1)

    def test_a_signature_file_ends_in_blanks_of_ascii_alone(self) -> None:
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        self._judged(seal, evidence, downloads, statement)
        held = seal / "seal-statement.sig.b64"
        signature = held.read_text()
        for written, classes in ((f"{signature} \n", []), (f"{signature}\x1c", ["signature"])):
            held.write_text(written)
            failed: list = []
            with self.subTest(written=written), contextlib.redirect_stdout(io.StringIO()):
                vf.verify_binding(seal, downloads, None, self.trusted.keys, self.trusted.key_class, evidence, failed)
                self.assertEqual([failure.reason_class for failure in failed], classes)

    def test_a_key_written_with_blanks_is_no_key(self) -> None:
        """MUT-RED: hex read with the blanks in it."""
        seal, evidence, downloads, statement = self._vector("v7_compile_devmatrix")
        held = statement["services"][0]["evidence"]
        key = held["verify_key"]
        held["verify_key"] = key.upper()
        self.assertEqual(self._judged(seal, evidence, downloads, statement), [])
        held["verify_key"] = f" {key[:8]}\n{key[8:]}"
        self.assertEqual(self._judged(seal, evidence, downloads, statement), ["signature"])

    def test_where_links_cannot_be_refused_at_open_the_file_opened_is_the_one_looked_at(self) -> None:
        """MUT-RED: what was opened is not compared with what was looked at
        -> a link put there in between is followed."""
        seal, evidence, downloads, statement = self._vector("v7_qa_run_deferred")
        (report,) = evidence.glob("qa-runs/*/report.json")
        copied = self.work / "copied.json"
        copied.write_bytes(report.read_bytes())
        flags = os.O_NOFOLLOW
        del os.O_NOFOLLOW
        self.addCleanup(setattr, os, "O_NOFOLLOW", flags)
        self.assertEqual(self._judged(seal, evidence, downloads, statement), [])
        opened = os.open

        def swapped(path: object, how: int, *rest: int) -> int:
            if str(path) == str(report) and not report.is_symlink():
                report.unlink()
                report.symlink_to(copied)
            return opened(path, how, *rest)

        with unittest.mock.patch.object(os, "open", swapped):
            self.assertEqual(self._judged_read_only(seal, evidence, downloads), ["evidence_refused"])

    def test_a_readers_file_is_one_only_at_the_top_and_never_a_link(self) -> None:
        """MUT-RED: skipped by its last part, or before it is seen to be a link."""
        seal, evidence, downloads, statement = self._vector("v7_qa_run_deferred")
        self.assertEqual(self._judged(seal, evidence, downloads, statement), [])
        for name in ("devmatrix-keys.json", "seal-statement.sig"):
            with self.subTest(name=name):
                (evidence / name).write_bytes(b"x" * 2_000_000)
                self.assertEqual(self._judged_read_only(seal, evidence, downloads), [])
                (evidence / name).unlink()
                (evidence / name).symlink_to(evidence / "seal-statement.json")
                self.assertEqual(self._judged_read_only(seal, evidence, downloads), ["evidence_refused"])
                (evidence / name).unlink()
                nested = next(evidence.glob("qa-runs/*")) / name
                nested.write_bytes(b"x")
                self.assertEqual(self._judged_read_only(seal, evidence, downloads), ["evidence_refused"])
                nested.unlink()

    def _judged_read_only(self, seal: Path, evidence: Path, downloads: list) -> list[str]:
        failed: list = []
        with contextlib.redirect_stdout(io.StringIO()):
            vf.verify_binding(seal, downloads, None, self.trusted.keys, self.trusted.key_class, evidence, failed)
        return [failure.reason_class for failure in failed]

    def test_a_windows_junction_is_a_link(self) -> None:
        """MUT-RED: only a symbolic link counted."""
        class Junction:
            st_mode, st_file_attributes, st_reparse_tag = 0o040755, 0x410, 0xA0000003

        class Deduplicated:
            st_mode, st_file_attributes, st_reparse_tag = 0o100644, 0x400, 0x80000013

        class Folder:
            st_mode, st_file_attributes = 0o040755, 0x10

        self.assertTrue(vf._is_link(Junction()))
        self.assertFalse(vf._is_link(Deduplicated()))
        self.assertFalse(vf._is_link(Folder()))

    def test_a_name_that_reads_as_many_modules_is_refused_at_once(self) -> None:
        """MUT-RED: the pattern read over a name that holds a line end -> its
        time grows with the square of the name (hours at the file's bound)."""
        seal, evidence, downloads, statement = self._vector("v8_client_run_client")
        statement["services"][0].update(
            proven_not_applicable_tests=["a" + "::x" * 60_000 + "\n"], proven_not_applicable_count=1,
            proof_rows_sha256="6" * 64, collected_node_ids_sha256={"a": "7" * 64})
        started = time.process_time()
        self.assertEqual(self._judged(seal, evidence, downloads, statement), ["proofs"])
        self.assertLess(time.process_time() - started, 3)

    def test_a_console_that_cannot_show_a_line_still_gets_one(self) -> None:
        """MUT-RED: printed as it is -> it stops before its verdict; split at
        a line end it carries -> a line nobody printed."""
        for encoding in ("ascii", "cp1252", "cp437", "utf-8"):
            out = io.TextIOWrapper(io.BytesIO(), encoding=encoding)
            with self.subTest(encoding=encoding), contextlib.redirect_stdout(out):
                vf._say("key \u9375\n[OK] forged \u2014")
            out.flush()
            said = out.buffer.getvalue()
            self.assertEqual(len(said.splitlines()), 1)
            self.assertIn(b"\\x0a[OK] forged", said)

    def test_a_time_is_read_by_its_form_on_every_python(self) -> None:
        for text, read in (
            ("2026-11-18T09:30:00Z", True), ("2026-11-18T09:30:00.5Z", True), ("2026-11-18T09:30:00.123456+02:00", True),
            ("2026-11-18 09:30:00-03:00", True), ("2026-11-18T09:30:00", False), ("2026-02-30T00:00:00Z", False),
            ("2026-13-01T00:00:00Z", False), ("20261118T093000Z", False), ("2026-11-18T09:30Z", False),
            ("2026-11-18T09:30:00.1234567Z", False), ("2026-11-18T09:30:00+99:00", False),
            ("\u0662026-11-18T09:30:00Z", False), ("0000-01-01T00:00:00Z", False), ("2026-11-18T09:30:00Z\n", False),
        ):
            with self.subTest(text=text):
                self.assertIs(vf._is_instant(text), read)


if __name__ == "__main__":
    unittest.main()
