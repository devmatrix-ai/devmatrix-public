"""One-value edits of the shared seal vectors, judged by any seal verifier.

``sweep.py`` of the set is this file byte for byte, so the bundled and the
public verifier run exactly the same edits: every value of every document a
seal bundle holds removed, replaced by a value of each kind, an unknown key
added to each object, the first row of each list doubled. Whatever signs or
digests the edited document is signed and digested again, so each edit shows
what a signed document of that content gets. ``SWEEP.json`` states the
vectors and what each edit is judged.

The key it signs with is the set's fixture key, made from a published text:
it is trusted by the set's own keys file and by no other.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

Json = Union[None, bool, int, float, str, list["Json"], dict[str, "Json"]]
#: The verifier under test: the seal folder, the evidence folder or None, the
#: downloads by service; the sorted classes of its failures, none when it verifies.
Judge = Callable[[Path, Union[Path, None], dict[str, Path]], list[str]]
#: Whether the verifier reads a keys file.
ReadsKeys = Callable[[Path], bool]

SCHEMA = "seal-verifier-sweep/1"
#: What a verifier that raised is said to have answered: never an answer.
RAISED = ["raised"]
_SIGNER = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"seal-verifier-vectors: the fixture seal key").digest())
_REPLACEMENTS: tuple[Json, ...] = (None, -1, True, [], {}, "", "x", 10**12)


#: Where a value is: the keys and indexes that lead to it from the root.
At = tuple[Union[str, int], ...]


def _paths(value: Json, at: At = ()) -> Iterator[tuple[At, Json]]:
    """Every value of the document and where it is, the first row standing
    for a list's."""
    if isinstance(value, dict):
        for key in sorted(value):
            yield (*at, key), value[key]
            yield from _paths(value[key], (*at, key))
    elif isinstance(value, list) and value:
        yield (*at, 0), value[0]
        yield from _paths(value[0], (*at, 0))


def _edited(value: Json, at: At, change: Callable[[Json], Json]) -> Json:
    if not at:
        return change(copy.deepcopy(value))
    step, rest = at[0], at[1:]
    if isinstance(value, dict):
        return {key: _edited(held, rest, change) if key == step else held for key, held in value.items()}
    assert isinstance(value, list)
    return [_edited(held, rest, change) if index == step else held for index, held in enumerate(value)]


def _without(step: Union[str, int]) -> Callable[[Json], Json]:
    def change(held: Json) -> Json:
        if isinstance(held, dict):
            return {key: value for key, value in held.items() if key != step}
        assert isinstance(held, list)
        return held[1:]
    return change


def _grown(held: Json) -> Json:
    """An object with a key no document has, or a list whose first row is twice."""
    if isinstance(held, dict):
        return {**held, "zz": 1}
    assert isinstance(held, list)
    return [*held, held[0]]


def edits(document: Json) -> Iterator[Json]:
    """Every edit of ``document``, always in one order."""
    places: list[tuple[At, Json]] = list(_paths(document))
    for at, _held in places:
        yield _edited(document, at[:-1], _without(at[-1]))
        for other in _REPLACEMENTS:
            yield _edited(document, at, lambda _old, other=other: other)
    for at, held in [((), document), *places]:
        if isinstance(held, dict) or (isinstance(held, list) and held):
            yield _edited(document, at, _grown)


class _Bundle:
    """One vector copied where its documents can be rewritten."""

    def __init__(self, set_root: Path, vector: str, work: Path) -> None:
        self.root = work / vector
        shutil.copytree(set_root / vector, self.root)
        self.seal = self.root / "seal"
        self.evidence = self.root / "evidence" if (self.root / "evidence").is_dir() else None
        self.downloads = {path.stem: path for path in sorted((self.root / "downloads").iterdir())}
        self.statement = json.loads((self.seal / "seal-statement.json").read_bytes())

    def sign(self, statement: Json) -> None:
        data = json.dumps(statement).encode("utf-8")
        for folder in (self.seal, self.evidence):
            if folder is not None:
                (folder / "seal-statement.json").write_bytes(data)
                (folder / "seal-statement.sig.b64").write_text(base64.b64encode(_SIGNER.sign(data)).decode("ascii"))
        if self.evidence is not None:
            listed = self.evidence / "MANIFEST.json"
            manifest = json.loads(listed.read_bytes())
            for entry in manifest["files"]:
                held = (self.evidence / entry["path"]).read_bytes()
                entry.update(sha256=hashlib.sha256(held).hexdigest(), size_bytes=len(held))
            listed.write_text(json.dumps(manifest))

    def judged(self, judge: Judge) -> list[str]:
        try:
            return sorted(judge(self.seal, self.evidence, self.downloads))
        except Exception:  # whatever it raises is no answer
            return RAISED


def _documents(bundle: _Bundle, judge: Judge) -> Iterator[tuple[str, list[list[str]]]]:
    """Every document of the bundle, with what each of its edits is judged."""
    bundle.sign(bundle.statement)
    assert bundle.judged(judge) == [], f"{bundle.root.name} does not verify unedited"
    answers = []
    for edited in edits(bundle.statement):
        bundle.sign(edited)
        answers.append(bundle.judged(judge))
    yield "statement", answers
    bundle.sign(bundle.statement)
    for service, path in bundle.downloads.items():
        kept = path.read_bytes()
        answers = []
        for edited in edits(json.loads(kept)):
            path.write_text(json.dumps(edited))
            statement = copy.deepcopy(bundle.statement)
            for sealed in statement["services"]:
                if sealed["name"] == service:
                    sealed["fingerprint_attestation"]["document_sha256"] = (
                        "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest())
            bundle.sign(statement)
            answers.append(bundle.judged(judge))
        path.write_bytes(kept)
        bundle.sign(bundle.statement)
        yield f"download of {service}", answers
    if bundle.evidence is None:
        return
    listed = bundle.evidence / "MANIFEST.json"
    kept = listed.read_bytes()
    answers = []
    for edited in edits(json.loads(kept)):
        listed.write_text(json.dumps(edited))
        answers.append(bundle.judged(judge))
    listed.write_bytes(kept)
    yield "manifest", answers
    for pattern, signs in (("qa-runs/*/report.json", "report_sha256"), ("proofs/*.json", "proof_rows_sha256")):
        for path in sorted(bundle.evidence.glob(pattern)):
            build = path.parent.name if signs == "report_sha256" else path.stem
            kept = path.read_bytes()
            answers = []
            for edited in edits(json.loads(kept)):
                path.write_text(json.dumps(edited, sort_keys=True, separators=(",", ":")))
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                statement = copy.deepcopy(bundle.statement)
                for sealed in statement["services"]:
                    if sealed["compilation_id"] == build:
                        (sealed["qa_run"] if signs == "report_sha256" else sealed)[signs] = digest
                bundle.sign(statement)
                answers.append(bundle.judged(judge))
            path.write_bytes(kept)
            bundle.sign(bundle.statement)
            yield signs, answers


def swept(
    set_root: Path, vectors: list[str], work: Path, judge: Judge, reads_keys: ReadsKeys,
) -> dict[str, dict[str, list[list[str]]]]:
    """What every edit is judged, by vector and document, edits in order."""
    answers = {vector: dict(_documents(_Bundle(set_root, vector, work), judge)) for vector in vectors}
    keys = work / "keys.json"
    read: list[list[str]] = []
    for edited in edits(json.loads((set_root / "keys.fixture.json").read_bytes())):
        keys.write_text(json.dumps(edited))
        try:
            read.append([] if reads_keys(keys) else ["key"])
        except Exception:  # whatever it raises is no answer
            read.append(RAISED)
    answers["keys.fixture.json"] = {"keys": read}
    return answers


def written(vectors: list[str], answers: dict[str, dict[str, list[list[str]]]]) -> dict[str, Json]:
    """The answers as ``SWEEP.json`` states them: each distinct one once, and
    every edit by its place in that list."""
    distinct = sorted({tuple(answer) for held in answers.values() for each in held.values() for answer in each})
    places = {answer: place for place, answer in enumerate(distinct)}
    return {
        "schema": SCHEMA, "vectors": list(vectors), "answers": [list(answer) for answer in distinct],
        "judged": {vector: {name: [places[tuple(answer)] for answer in each] for name, each in held.items()}
                   for vector, held in answers.items()},
    }


def differences(stated: dict[str, Json], answers: dict[str, dict[str, list[list[str]]]]) -> list[str]:
    """Every edit judged otherwise than stated, or judged and not stated."""
    found = []
    distinct, judged = stated["answers"], stated["judged"]
    assert isinstance(distinct, list) and isinstance(judged, dict)
    for vector in sorted({*judged, *answers}):
        theirs, ours = judged.get(vector), answers.get(vector)
        if not isinstance(theirs, dict) or ours is None or sorted(theirs) != sorted(ours):
            found.append(f"{vector}: other documents are swept")
            continue
        for name, places in theirs.items():
            assert isinstance(places, list)
            if len(places) != len(ours[name]):
                found.append(f"{vector} {name}: {len(ours[name])} edits, {len(places)} stated")
                continue
            found += [f"{vector} {name} edit {index}: {answer}, stated {distinct[place]}"
                      for index, (answer, place) in enumerate(zip(ours[name], places)) if answer != distinct[place]]
    return found
