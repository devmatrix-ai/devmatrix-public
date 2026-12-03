#!/usr/bin/env python3
"""
DevMatrix Build Fingerprint Verification Tool

Verifies that a DevMatrix build is reproducible by checking
cryptographic hashes against the build fingerprint, and that the evidence was
signed by DevMatrix: the Ed25519 signature of a published evidence pack is
checked against the public keys in keys.json.

The hashes use the Python standard library only. The signature needs the
`cryptography` package (pip install cryptography); without it the verification
fails, it is never skipped.

Usage:
    python verify_fingerprint.py --seal <seal bundle dir> --attestation <service>=fingerprint_attestation.json [--published attestations/<job>.json] [--evidence <evidence bundle dir>]
    python verify_fingerprint.py --fingerprint build_fingerprint.json --spec spec.md --output generated/
    python verify_fingerprint.py --fingerprint build_fingerprint.json --compare other_fingerprint.json
    python verify_fingerprint.py --fingerprint fingerprints/run_a.json --compare fingerprints/run_b.json
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

#: The public keys that sign DevMatrix evidence, published with this script.
KEYS_FILE = Path(__file__).resolve().parent / "keys.json"

#: The only class of key that signs a DevMatrix attestation.
PRODUCTION = "production"
#: The exit status when every check passed against keys that are not
#: production keys: not 0, so that whoever reads only the exit status never
#: takes it for a pass. Such a verdict never says PASSED.
NOT_PRODUCTION_EXIT = 3
#: A keys file whose keys are not production keys names them with a label,
#: printed in the verdict: a bounded word that never claims production or a pass.
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")
_CLASS = re.compile(r"[a-z][a-z0-9_-]{0,31}")

#: The registry keys.json is a copy of: DevMatrix publishes every key it signs
#: with there, without sign-in, in the same devmatrix-keys/1 document.
KEYS_URL = "https://devmatrix.dev/.well-known/devmatrix-keys.json"
KEYS_SCHEMA_ID = "devmatrix-keys/1"
#: The statuses a published key can have; only the first two verify.
KEY_STATUSES = frozenset({"active", "retired", "revoked"})
VERIFYING_STATUSES = frozenset({"active", "retired"})
KEY_FIELDS = frozenset({
    "kid", "key_id", "purpose", "class", "algorithm", "public_key",
    "status", "status_since", "created_at", "expires_at",
})


def sha256_file(filepath: Path) -> str:
    """Compute SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def sha256_directory(dirpath: Path) -> str:
    """
    Compute SHA-256 hash of a directory's contents.

    Canonical algorithm (see REPRODUCIBILITY_SPEC.md):
    - List all files recursively
    - Exclude: __pycache__/, node_modules/, .git/, *.pyc
    - Sort lexicographically by relative path (Unix-style separators)
    - Hash stream: rel_path + \n + file_hash + \n for each file
    """
    sha256 = hashlib.sha256()

    # Patterns to exclude
    exclude_patterns = {
        "__pycache__",
        "node_modules",
        ".git",
    }
    exclude_extensions = {".pyc"}

    # List all files
    files = list(dirpath.rglob("*"))

    # Filter to files only, excluding patterns
    def should_include(filepath: Path) -> bool:
        if not filepath.is_file():
            return False
        if filepath.suffix in exclude_extensions:
            return False
        # Check if any parent directory matches exclude patterns
        for part in filepath.relative_to(dirpath).parts:
            if part in exclude_patterns:
                return False
        return True

    files = [f for f in files if should_include(f)]

    # Sort lexicographically by relative path (Unix-style separators)
    files = sorted(files, key=lambda f: str(f.relative_to(dirpath)).replace("\\", "/"))

    # Hash each file with delimiters
    for filepath in files:
        # Use Unix-style separators for cross-platform consistency
        rel_path = str(filepath.relative_to(dirpath)).replace("\\", "/")
        file_hash = sha256_file(filepath)

        # Canonical format: rel_path + \n + file_hash + \n
        sha256.update(rel_path.encode("utf-8"))
        sha256.update(b"\n")
        sha256.update(file_hash.encode("utf-8"))
        sha256.update(b"\n")

    return sha256.hexdigest()


#: The digits of the longest whole number read.
_MAX_DIGITS = 4300
#: The most bytes of a file of a seal, and of any JSON document read: more is
#: not read.
SEAL_FILE_MAX_BYTES = 8 * 1024 * 1024
DOCUMENT_MAX_BYTES = 64 * 1024 * 1024


class NotRead(OSError):
    """The file is not one that is read: not a regular file, or over its bound."""


def read_bounded(path: Path, cap: int) -> bytes:
    """The bytes of the regular file ``path`` (a pipe would never end), at
    most ``cap`` of them; ``OSError`` otherwise."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise NotRead(f"{path} is not a regular file")
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise NotRead(f"{path} is larger than {cap} bytes")
    return data


def parsed_json(data: bytes) -> object:
    """The JSON document ``data`` holds. ``ValueError`` when it is not JSON in
    UTF-8, names one key of an object twice (two readers would read two
    documents), holds a number JSON has not (NaN) or one no reader holds
    (1e400, or a whole number of thousands of digits), is nested too deep to
    read or holds a text that is not Unicode (half a surrogate pair), so no
    file stops a run before its verdict."""
    def once(pairs: list[tuple[str, object]]) -> dict[str, object]:
        held = dict(pairs)
        if len(held) != len(pairs):
            raise ValueError("a key is named twice in one object")
        return held

    def no_number(text: str) -> None:
        raise ValueError(f"{text} is not a JSON number")

    def whole(text: str) -> int:
        if len(text) > _MAX_DIGITS:
            raise ValueError("a number is of more digits than any document states")
        return int(text)

    def decimal(text: str) -> float:
        number = float(text)
        if number in (float("inf"), float("-inf")):
            raise ValueError(f"{text} is a number no reader holds")
        return number

    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=once, parse_constant=no_number,
                              parse_int=whole, parse_float=decimal)
        json.dumps(document, ensure_ascii=False).encode("utf-8")
    except RecursionError:
        raise ValueError("nested too deep to read") from None
    return document


def read_json(filepath: Path) -> dict:
    """Read a JSON object from ``filepath``."""
    data = parsed_json(read_bounded(filepath, DOCUMENT_MAX_BYTES))
    if not isinstance(data, dict):
        raise ValueError(f"{filepath} does not hold a JSON object")
    return data


def load_fingerprint(filepath: Path) -> dict:
    """
    Load and parse a build fingerprint JSON file.

    Supports both:
    - Flat `build_fingerprint.json` objects (generated by the compiler output)
    - Published evidence pack objects with a nested `fingerprint` payload
    """
    return flatten_fingerprint(read_json(filepath))


def flatten_fingerprint(data: dict) -> dict:
    """The fingerprint fields of ``data``, an evidence pack or a flat fingerprint."""

    # Evidence pack format:
    # {
    #   "evidence_version": "...",
    #   "fingerprint": { ... },
    #   "published_at": "...",
    #   "signature": { ... }
    # }
    if isinstance(data, dict) and isinstance(data.get("fingerprint"), dict):
        flattened = dict(data["fingerprint"])
        flattened["evidence_version"] = data.get("evidence_version")
        flattened["published_at"] = data.get("published_at")
        flattened["signature"] = data.get("signature")
        return flattened

    return data


def verify_spec_hash(fingerprint: dict, spec_path: Path) -> tuple[bool, str]:
    """Verify spec_hash matches the specification file."""
    expected = fingerprint.get("spec_hash")
    if not expected:
        return False, "No spec_hash in fingerprint"

    actual = sha256_file(spec_path)

    if actual == expected:
        return True, f"spec_hash matches: {actual[:16]}..."
    else:
        return False, f"spec_hash MISMATCH: expected {expected[:16]}..., got {actual[:16]}..."


def verify_code_bundle_hash(fingerprint: dict, output_dir: Path) -> tuple[bool, str]:
    """Verify code_bundle_hash matches the generated code."""
    expected = fingerprint.get("code_bundle_hash")
    if not expected:
        return False, "No code_bundle_hash in fingerprint"

    actual = sha256_directory(output_dir)

    if actual == expected:
        return True, f"code_bundle_hash matches: {actual[:16]}..."
    else:
        return False, f"code_bundle_hash MISMATCH: expected {expected[:16]}..., got {actual[:16]}..."


def canonical_payload(fingerprint: dict) -> bytes:
    """The bytes DevMatrix signs: the fingerprint as JSON with sorted keys, no
    whitespace, UTF-8."""
    return json.dumps(
        fingerprint, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def load_keys(path: Path) -> list[dict]:
    """The published keys in ``path`` (keys.json, a devmatrix-keys/1 document).

    Each key is identified by ``kid``, the SHA-256 of its public key; one
    ``key_id`` once named two keys, so a key is found by its label and its
    public key together.
    """
    return trusted_keys_of(read_json(path), str(path)).keys


def keys_of(document: object, path: str) -> list[dict]:
    """The keys of a devmatrix-keys/1 ``document`` read from ``path``: the
    exact fields, each ``kid`` recomputed from its public key, no public key
    twice and a known status, or ``ValueError`` naming what is wrong."""
    if (
        not isinstance(document, dict)
        or set(document) != {"schema_id", "keys"}
        or document["schema_id"] != KEYS_SCHEMA_ID
    ):
        raise ValueError(f"{path} is not a {KEYS_SCHEMA_ID} document")
    keys = document["keys"]
    if not isinstance(keys, list) or not keys:
        raise ValueError(f"{path} lists no keys")
    malformed = [i for i, k in enumerate(keys) if not isinstance(k, dict) or set(k) != KEY_FIELDS]
    if malformed:
        raise ValueError(f"{path}: key entries {malformed} are not {KEYS_SCHEMA_ID} keys")
    kids = set()
    for i, key in enumerate(keys):
        if not isinstance(key["key_id"], str):
            raise ValueError(f"{path}: key {i} key_id is not text")
        raw = _b64(key["public_key"], f"key {i} public_key")
        if key["kid"] != "sha256:" + hashlib.sha256(raw).hexdigest():
            raise ValueError(f"{path}: key {i} kid is not the SHA-256 of its public key")
        if key["kid"] in kids:
            raise ValueError(f"{path}: key {i} lists public key {key['kid']} a second time")
        kids.add(key["kid"])
        if not isinstance(key["status"], str) or key["status"] not in KEY_STATUSES:
            raise ValueError(f"{path}: key {i} status {key['status']!r} is not one of {sorted(KEY_STATUSES)}")
        if key["status"] in VERIFYING_STATUSES:
            try:
                _instant(key["created_at"], "created_at")
            except ValueError:
                raise ValueError(
                    f"{path}: key {i} ({key['key_id']!r}) is {key['status']} and states no start "
                    "(created_at, an ISO 8601 instant with a time zone): a key that verifies "
                    "names the instant it started signing"
                ) from None
    return keys


def keys_class(keys: list[dict]) -> str:
    """The one class of every key in ``keys``, or ``ValueError``: a keys file
    holds the keys of one environment."""
    classes = sorted({str(key.get("class")) for key in keys})
    if len(classes) != 1:
        raise ValueError(f"the keys mix {classes} keys: a keys file holds one environment's keys")
    if not _CLASS.fullmatch(classes[0]):
        raise ValueError(f"key class {classes[0]!r} is not a key class")
    return classes[0]


class TrustedKeys:
    """The keys of a keys file, their one class, the label a file of keys
    that are not production keys gives them, and where they were read from."""

    def __init__(self, keys: list[dict], key_class: str, label: str | None, source: str) -> None:
        self.keys = keys
        self.key_class = key_class
        self.label = label
        self.source = source


def trusted_keys_of(document: object, path: str) -> TrustedKeys:
    """The keys of the keys file ``document`` read from ``path``, or
    ``ValueError`` naming why. A file of production keys is exactly a
    devmatrix-keys/1 document. A file of keys of any other class adds
    ``label``, the name its verdict prints; without one it is refused, so
    such keys are never read as production keys."""
    if not isinstance(document, dict):
        raise ValueError(f"{path} is not a {KEYS_SCHEMA_ID} document")
    label = document.get("label")
    keys = keys_of({k: v for k, v in document.items() if k != "label"}, path)
    key_class = keys_class(keys)
    if key_class == PRODUCTION:
        if "label" in document:
            raise ValueError(f"{path} lists production keys and a label: production keys carry none")
        return TrustedKeys(keys, key_class, None, path)
    if label is None:
        raise ValueError(
            f"{path} lists {key_class!r} keys; a {key_class!r} key is NOT a production key, "
            "and the file declares no label for them"
        )
    if (
        not isinstance(label, str)
        or not _LABEL.fullmatch(label)
        or any(word in label.casefold() for word in ("production", "pass"))
    ):
        raise ValueError(f"{path}: label {label!r} is not a label for {key_class!r} keys")
    return TrustedKeys(keys, key_class, label, path)


def class_refusal(entry: dict, key_id: object, accept: str, document: str) -> str | None:
    """Why the key ``entry`` does not count when ``accept`` keys are trusted,
    or ``None`` when it does. ``document`` names what it would sign."""
    if entry.get("class") == accept:
        return None
    if accept == PRODUCTION:
        return f"{key_id!r} is NOT a production key; this is not a DevMatrix {document}"
    return f"{key_id!r} is a {entry.get('class')!r} key; these keys are {accept!r} keys"



_ZONED = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?"
                    r"(?:Z|([+-])([0-9]{2}):([0-9]{2}))")


def _instant(value: object, what: str) -> datetime:
    """The zoned instant ``value`` names, or ``ValueError``: read by its form,
    never by what a version of Python takes for one."""
    match = _ZONED.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(f"{what} names no time zone, or is not a timestamp")
    year, month, day, hour, minute, second, fraction, sign, hours, minutes = match.groups()
    offset = timedelta(hours=int(hours or 0), minutes=int(minutes or 0))
    zone = timezone(-offset if sign == "-" else offset)
    return datetime(int(year), int(month), int(day), int(hour), int(minute), int(second),
                    int((fraction or "").ljust(6, "0")), zone)


#: What acts on the reader's terminal instead of being read: control, format
#: and line-separator characters.
_INERT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def printable(text: object) -> str:
    """``text`` with every control, format and line-separator character
    replaced by its escape, so a line prints as exactly what it says: what is
    printed was read from files anybody may have written."""
    out = []
    for char in str(text):
        if unicodedata.category(char) in _INERT_CATEGORIES:
            code = ord(char)
            out.append(f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            out.append(char)
    return "".join(out)


def _say(text: str = "") -> None:
    """Print ``text`` as exactly one line; what the reader's console cannot
    show is printed as its escape, never a stop before the verdict."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(printable(text).encode(encoding, "backslashreplace").decode(encoding))


def _b64(value: object, what: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{what} is missing")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{what} is not base64") from exc


class KeyRefused(ValueError):
    """The key a document names is not one keys.json publishes for it."""


def published_key(
    keys: list[dict], key_id: object, public_key: object, purpose: str, signs: str,
    at: object, verb: str,
) -> dict:
    """The one entry of keys.json for ``key_id`` and the inline ``public_key``,
    or :class:`KeyRefused`: an Ed25519 key of ``purpose`` (it signs ``signs``)
    that is not revoked and whose window holds ``at``, the instant the signer
    claims (``verb`` names it: signed, sealed). The window bounds the claim; it
    does not protect against a retired private key that leaked."""
    published = [k for k in keys if k.get("key_id") == key_id]
    if not published:
        raise KeyRefused(f"key_id {key_id!r} is not a published DevMatrix key")
    matching = [k for k in published if k.get("public_key") == public_key]
    if not matching:
        raise KeyRefused(f"the public key in the file is not the one published for {key_id!r}")
    if len(matching) != 1:
        raise KeyRefused(f"keys.json lists the key of {key_id!r} more than once")
    entry = matching[0]
    if entry.get("algorithm") != "Ed25519":
        raise KeyRefused(f"the published key {key_id!r} is not an Ed25519 key")
    if entry.get("purpose") != purpose:
        raise KeyRefused(f"the published key {key_id!r} does not sign {signs}")
    if entry.get("status") not in VERIFYING_STATUSES:
        raise KeyRefused(f"the published key {key_id!r} is {str(entry.get('status')).upper()}, not active or retired")
    if entry.get("created_at") is None:
        raise KeyRefused(f"the published key {key_id!r} names no window start (created_at)")
    instant = _instant(at, f"{verb}_at")
    valid_from = _instant(entry.get("created_at"), "created_at")
    valid_until = None if entry.get("expires_at") is None else _instant(entry.get("expires_at"), "expires_at")
    if instant < valid_from or (valid_until is not None and instant > valid_until):
        raise KeyRefused(f"{verb} at {at}, outside the window of {key_id!r}")
    #: A seal key retires at ``status_since``: nothing it seals from then on
    #: is its seal. (An evidence key's ``status_since`` is the instant of its
    #: last signature, so that rule does not hold for it.)
    if purpose == "seal-signing" and entry.get("status") == "retired":
        if entry.get("status_since") is None:
            raise KeyRefused(f"the published key {key_id!r} is retired and names no instant it retired (status_since)")
        if instant >= _instant(entry.get("status_since"), "status_since"):
            raise KeyRefused(f"{verb} at {at}, once {key_id!r} was retired ({entry.get('status_since')})")
    return entry


def verify_signature(
    evidence: dict, keys: list[dict], accept: str = PRODUCTION
) -> tuple[bool, list[str]]:
    """Verify the Ed25519 signature of a published evidence pack.

    Passes only when every step holds:
    1. the pack carries a ``fingerprint`` object and a ``signature`` object;
    2. the algorithm is Ed25519;
    3. ``signed_payload_hash`` is the SHA-256 of the canonical fingerprint;
    4. ``key_id`` and the inline ``public_key`` are one entry of keys.json, an
       evidence-signing key that is not revoked;
    5. ``signed_at`` falls inside that entry's ``created_at`` .. ``expires_at``
       window (``signed_at`` is claimed
       by the signer, not signed: the window bounds the claim, it does not
       protect against a retired private key that leaked);
    6. the signature verifies over the canonical fingerprint with that key;
    7. the key is of the class ``accept`` trusts: a production key, unless
       the caller verifies against a keys file of another class. A key that
       is not a production key never passes as production, with no option to
       accept it.

    Returns whether it passed and the lines to report.
    """
    fingerprint = evidence.get("fingerprint")
    signature = evidence.get("signature")
    if not isinstance(fingerprint, dict) or not isinstance(signature, dict):
        return False, ["[FAIL] signature: this file carries no signed fingerprint"]
    if signature.get("algorithm") != "Ed25519":
        return False, [f"[FAIL] signature: unsupported algorithm {signature.get('algorithm')!r}"]

    payload = canonical_payload(fingerprint)
    payload_hash = "sha256:" + hashlib.sha256(payload).hexdigest()
    if signature.get("signed_payload_hash") != payload_hash:
        return False, ["[FAIL] signature: signed_payload_hash does not match the fingerprint"]

    key_id = signature.get("key_id")
    try:
        entry = published_key(
            keys, key_id, signature.get("public_key"), "evidence-signing", "evidence",
            signature.get("signed_at"), "signed",
        )
        public_key = _b64(entry.get("public_key"), "public_key")
        signature_bytes = _b64(signature.get("signature"), "signature")
    except KeyRefused as refused:
        return False, [f"[FAIL] signature: {refused}"]
    except ValueError as exc:
        return False, [f"[FAIL] signature: {exc}"]

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return False, [
            "[FAIL] signature NOT verified: the 'cryptography' package is required "
            "(pip install cryptography)"
        ]
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature_bytes, payload)
    except (InvalidSignature, ValueError):
        return False, [f"[FAIL] signature: INVALID for key {key_id!r}"]

    lines = [f"[OK] signature: Ed25519, key {key_id!r} ({entry.get('class')}), signed {signature.get('signed_at')}"]
    refusal = class_refusal(entry, key_id, accept, "attestation")
    if refusal is not None:
        return False, lines + [f"[FAIL] signature: {refusal}"]
    if accept != PRODUCTION:
        lines.append(f"[NOTE] signature: {key_id!r} is a {accept!r} key, NOT a production key")
    return True, lines


def check_signature(
    label: str, evidence: dict, keys: list[dict], allow_unsigned: bool, accept: str = PRODUCTION
) -> bool:
    """Print the signature verdict of ``evidence``; an unsigned file fails
    unless ``allow_unsigned``."""
    suffix = f"  ({label})" if label else ""
    if "signature" not in evidence and "fingerprint" not in evidence:
        if allow_unsigned:
            _say(f"[WARN] UNSIGNED: signature not verified (--allow-unsigned); hashes only{suffix}")
            return True
        _say(
            "[FAIL] signature: this file carries no signature; "
            f"--allow-unsigned checks the hashes of an unsigned build{suffix}"
        )
        return False
    passed, lines = verify_signature(evidence, keys, accept)
    for line in lines:
        _say(f"{line}{suffix}")
    return passed


# ---------------------------------------------------------------------------
# Published attestations: the closed schema of the document DevMatrix publishes
# for a delivered build (digests, counts, module identifiers and closed-set
# statuses only). The same rules DevMatrix applies before publishing one.
# ---------------------------------------------------------------------------

ATTESTATION_SCHEMA_V1 = "published-attestation/1"
ATTESTATION_SCHEMA_V2 = "published-attestation/2"
ATTESTATION_SCHEMA_PREFIX = "published-attestation/"

_SHA256 = re.compile(r"(sha256:)?[0-9a-f]{64}")
_MODULE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}")
_JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MAX_COUNT = 10**9
_MAX_ITEMS = 100_000

#: The name of a digest in the identity and the Merkle sub-roots, and of a
#: NOT_VERIFIED cause: a bounded lower-case identifier.
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_MAX_NAMED_DIGESTS = 64
#: Whether a module's emission was shown deterministic: the public claim.
DETERMINISM_NOT_VERIFIED = "NOT_VERIFIED"
DETERMINISM_STATUSES = ("VERIFIED", DETERMINISM_NOT_VERIFIED, "DRIFT")
#: Who ran the build's tests, and the seal class that goes with each:
#: DevMatrix ran them and sealed the build, or the client ran them on its own
#: machine and the build is self-attested. Every other pairing is refused.
RUN_BY_VALUES = ("devmatrix", "client")
SEAL_CLASSES = ("sealed", "self_attested")
SEAL_CLASS_OF_RUN_BY = {"devmatrix": "sealed", "client": "self_attested"}


class AttestationRefused(ValueError):
    """The document is not exactly the published attestation schema it names."""


Check = Callable[[object, str], None]


def _digest(value: object, where: str) -> None:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise AttestationRefused(f"{where}: is not a sha256 digest")


def _pattern(pattern: "re.Pattern[str]") -> Check:
    def check(value: object, where: str) -> None:
        if not isinstance(value, str) or pattern.fullmatch(value) is None:
            raise AttestationRefused(f"{where}: is not an identifier of the declared form")
    return check


def _one_of(allowed: tuple) -> Check:
    def check(value: object, where: str) -> None:
        if not isinstance(value, str) or value not in allowed:
            raise AttestationRefused(f"{where}: is not one of its declared values")
    return check


def _count(value: object, where: str) -> None:
    if type(value) is not int or not 0 <= value <= _MAX_COUNT:
        raise AttestationRefused(f"{where}: is not a count")


def _object(fields: Mapping[str, Check], optional: frozenset = frozenset()) -> Check:
    def check(value: object, where: str) -> None:
        if not isinstance(value, dict):
            raise AttestationRefused(f"{where}: is not an object")
        undeclared = sorted(set(value) - set(fields))
        if undeclared:
            raise AttestationRefused(f"{where}: carries undeclared keys {undeclared}")
        missing = sorted(set(fields) - set(value) - optional)
        if missing:
            raise AttestationRefused(f"{where}: lacks {missing}")
        for key, item in value.items():
            fields[key](item, f"{where}.{key}")
    return check


def _list(item: Check) -> Check:
    def check(value: object, where: str) -> None:
        if not isinstance(value, list) or len(value) > _MAX_ITEMS:
            raise AttestationRefused(f"{where}: is not a bounded list")
        for index, element in enumerate(value):
            item(element, f"{where}[{index}]")
    return check


def _named_digests(value: object, where: str) -> None:
    """A non-empty, bounded object of digests, each under a bounded name."""
    if not isinstance(value, dict) or not 0 < len(value) <= _MAX_NAMED_DIGESTS:
        raise AttestationRefused(f"{where}: is not a bounded object of digests")
    for name, digest in value.items():
        if _NAME.fullmatch(name) is None:
            raise AttestationRefused(f"{where}: {name!r} is not a digest name of the declared form")
        _digest(digest, f"{where}.{name}")


_MODULE = _pattern(_MODULE_ID)

_V1_FIELDS: dict = {
    "schema": _one_of((ATTESTATION_SCHEMA_V1,)),
    "job_id": _pattern(_JOB_ID),
    "attestation_sha256": _digest,
    "reproducible_sha256": _digest,
    "identity": _named_digests,
    "merkle": _object({
        "nested_root": _digest,
        "sub_roots": _named_digests,
        "emit_root": _digest,
        "emit_leaf_sha256": _list(_digest),
    }),
    "modules": _list(_object({"module": _MODULE, "emission_sha256": _digest})),
    "determinism": _list(_object(
        {
            "module": _MODULE,
            "status": _one_of(DETERMINISM_STATUSES),
            "cause": _pattern(_NAME),
        },
        optional=frozenset({"cause"}),
    )),
    "terminal_gate_verdict_hash": _digest,
    "not_tested_count": _count,
    "coverage": _object({"delivered_files": _count, "covered": _count}),
    "certificate_fingerprint": _digest,
}
#: ``/2`` is ``/1`` plus who ran the tests and the seal class. A ``/1`` document
#: states neither, and none is read into it.
_V2_FIELDS: dict = dict(
    _V1_FIELDS,
    schema=_one_of((ATTESTATION_SCHEMA_V2,)),
    run_by=_one_of(RUN_BY_VALUES),
    seal_class=_one_of(SEAL_CLASSES),
)
ATTESTATION_SCHEMA_V3 = "published-attestation/3"
#: The digests ``/3`` states for the build's identity: the platform source's
#: hash, the digest of the module map that travels beside them, and the links
#: of the build. ``/1`` and ``/2`` stated one aggregate ``spec_hash`` instead,
#: a different subject that is never compared with ``platform_spec_hash``.
IDENTITY_LINKS_V3 = (
    "platform_spec_hash",
    "service_spec_hashes_sha256",
    "ir_structural_hash",
    "ir_semantic_hash",
    "compiler_toolchain_hash",
    "deterministic_seed",
    "build_fingerprint",
)
#: The identity key that maps each module to the SHA-256 of its source.
SERVICE_SPEC_HASHES = "service_spec_hashes"
#: The Merkle sub-roots ``/3`` names, a closed set.
SUB_ROOT_NAMES = ("artifact_root", "dependency_root", "model_root", "specification_root")
#: Why a module's determinism is NOT_VERIFIED in ``/3``, a closed set.
NOT_VERIFIED_CAUSES = (
    "not_measured_yet",
    "gate_did_not_run",
    "no_baseline",
    "in_build_unmeasured",
    "gate_row_absent_from_ledger",
)


def _module_map(value: object, where: str) -> None:
    if not isinstance(value, dict) or len(value) > _MAX_ITEMS:
        raise AttestationRefused(f"{where}: is not a bounded module map")
    for module, digest in value.items():
        _MODULE(module, f"{where} key")
        _digest(digest, f"{where}.{module}")


def service_spec_hashes_sha256(service_spec_hashes: Mapping[str, str]) -> str:
    """The digest ``/3`` links for the module map: SHA-256 of the map as JSON
    with sorted keys and no whitespace, UTF-8, as bare hex."""
    canonical = json.dumps(
        dict(sorted(service_spec_hashes.items())), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


#: ``/3`` is ``/2`` with the spec identity of the platform and its modules,
#: named Merkle sub-roots and a closed set of NOT_VERIFIED causes. Its
#: ``attestation_sha256`` is the SHA-256 of the delivered attestation file's
#: bytes, the digest a seal signs; ``/1`` and ``/2`` stated the digest of
#: another serialization.
_V3_FIELDS: dict = dict(
    _V2_FIELDS,
    schema=_one_of((ATTESTATION_SCHEMA_V3,)),
    identity=_object({
        **{name: _digest for name in IDENTITY_LINKS_V3},
        SERVICE_SPEC_HASHES: _module_map,
    }),
    merkle=_object({
        "nested_root": _digest,
        "sub_roots": _object({name: _digest for name in SUB_ROOT_NAMES}),
        "emit_root": _digest,
        "emit_leaf_sha256": _list(_digest),
    }),
    determinism=_list(_object(
        {
            "module": _MODULE,
            "status": _one_of(DETERMINISM_STATUSES),
            "cause": _one_of(NOT_VERIFIED_CAUSES),
        },
        optional=frozenset({"cause"}),
    )),
)
ATTESTATION_SCHEMA_V4 = "published-attestation/4"
#: The runtime a build ran for: a key derived from the platform, with no raw
#: identifier in it, of 20 lower-case hex characters.
_RUNTIME_KEY = re.compile(r"[0-9a-f]{20}")
RUNTIME_KEY = "platform_runtime_key"
#: The frozen input the build's regression gate ruled against: whether the
#: platform declared one (``declared``), had none yet (``absent``, a first
#: build) or had one that could not be read (``unreadable``); how many prior
#: builds DevMatrix declared (a count, or null when it declared none), and
#: ``digest``, the SHA-256 (64 lower-case hex characters, no prefix) of that
#: input. Two builds' gate verdicts are comparable only when they ruled
#: against the same input: equal digests.
REGRESSION_BASELINE = "regression_baseline"
REGRESSION_BASELINE_STATES = ("declared", "absent", "unreadable")
_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


def _prior_builds(value: object, where: str) -> None:
    if value is not None:
        _count(value, where)


_REGRESSION_BASELINE = _object({
    "state": _one_of(REGRESSION_BASELINE_STATES),
    "prior_builds": _prior_builds,
    "digest": _pattern(_HEX_DIGEST),
})
#: The language the build emitted for, as every evidence pack of the run
#: states it, or ``not stated`` when none states one.
TARGET_LANGUAGE = "target_language"
TARGET_LANGUAGE_NOT_STATED = "not stated"
TARGET_LANGUAGES = ("java", "python", TARGET_LANGUAGE_NOT_STATED)
#: The modules the build emitted, sorted: the modules its emission rows name.
EMITTED_MODULES = "emitted_modules"
#: The digest of the run's build inputs record (``sha256:`` + 64 hex), stated
#: in the delivered attested block: the record the runtime key and the
#: baseline were read from. Run-side: never compared between two runs.
BUILD_INPUTS_DIGEST = "build_inputs_sha256"
_SHA256_PREFIXED = re.compile(r"sha256:[0-9a-f]{64}")
#: The identity of ``/4`` and of the delivered attestation it publishes: the
#: links of ``/3``, the runtime key, the language and the emitted modules.
_V4_IDENTITY = _object({
    **{name: _digest for name in IDENTITY_LINKS_V3},
    RUNTIME_KEY: _pattern(_RUNTIME_KEY),
    SERVICE_SPEC_HASHES: _module_map,
    TARGET_LANGUAGE: _one_of(TARGET_LANGUAGES),
    EMITTED_MODULES: _list(_MODULE),
})


def emitted_modules_problem(identity: dict, rows: object, where: str) -> str | None:
    """Why the emitted modules an identity states are not the modules its
    emission rows name, sorted and each once; None when they are."""
    emitted = identity.get(EMITTED_MODULES)
    named = [row.get("module") for row in rows if isinstance(row, dict)] if isinstance(rows, list) else None
    if not isinstance(emitted, list) or emitted != sorted(set(emitted)):
        return f"{where}.{EMITTED_MODULES}: is not a sorted list of distinct modules"
    if named != emitted:
        return f"{where}.{EMITTED_MODULES}: is not the list of modules the emission rows name"
    return None


#: ``/4`` is ``/3`` with the runtime key, the language and the emitted
#: modules in the identity, and the regression baseline the build's gates
#: ruled against.
_V4_FIELDS: dict = dict(
    _V3_FIELDS,
    schema=_one_of((ATTESTATION_SCHEMA_V4,)),
    identity=_V4_IDENTITY,
    **{REGRESSION_BASELINE: _REGRESSION_BASELINE},
)
ATTESTATION_SCHEMAS: Mapping[str, Check] = {
    ATTESTATION_SCHEMA_V1: _object(_V1_FIELDS),
    ATTESTATION_SCHEMA_V2: _object(_V2_FIELDS),
    ATTESTATION_SCHEMA_V3: _object(_V3_FIELDS),
    ATTESTATION_SCHEMA_V4: _object(_V4_FIELDS),
}
#: The published attestations that name the attestation by the digest of the
#: delivered document, so they can be bound to it.
BINDABLE_ATTESTATION_SCHEMAS = (ATTESTATION_SCHEMA_V3, ATTESTATION_SCHEMA_V4)


#: The published fingerprint: the public projection of a build's fingerprint
#: record. ``/2`` is the only one ever published; it carries no
#: ``code_bundle_hash``, which the delivered code never reproduced (each
#: module's delivered code is sealed in the export manifest instead).
PUBLISHED_FINGERPRINT_PREFIX = "published-fingerprint/"
PUBLISHED_FINGERPRINT_SCHEMA_V2 = "published-fingerprint/2"
#: Schemas that were defined but never published: refused by name, never read.
PUBLISHED_FINGERPRINT_NEVER_PUBLISHED = ("published-fingerprint/1",)
#: The top-level keys a published fingerprint may carry; only the first two
#: are always present.
PUBLISHED_FINGERPRINT_REQUIRED = ("schema", "source_record_digest")
PUBLISHED_FINGERPRINT_KEYS = PUBLISHED_FINGERPRINT_REQUIRED + (
    "build_id", "job_id", "spec_hash", "verdict_binding", "compile_status", "release_ref",
    "merkle_root", "determinism", "passed", "terminal_success", "seal",
    "customer_checks", "complexity_measurement",
)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_RELEASE_REF = re.compile(r"release:[0-9a-f]{64}")
_MAX_IDENTITY = 256
#: The compilation outcomes a published fingerprint may state.
COMPILE_STATUSES = (
    "succeeded", "completed_incomplete", "completed_unverified", "completed_runtime_by_client",
    "completed_awaiting_qa", "halted_with_gate_failures", "halted_task_exception", "refused_at_admission",
    "halted_service_build_failure", "halted_with_test_failures", "halted_delivery_refused",
    "cancelled", "unknown",
)
#: The published Merkle commitment: digests (empty when the build carries no
#: such layer), its leaf count and its proof schema version.
MERKLE_ROOT_DIGESTS = ("root_hash", "specs_root", "ir_root", "emit_root", "sbom_root")
MERKLE_ROOT_KEYS = MERKLE_ROOT_DIGESTS + ("leaf_count", "schema_version")
#: The sub-roots a build may carry empty (it has no such layer); the root never is.
MERKLE_SUB_ROOTS = ("specs_root", "ir_root", "emit_root", "sbom_root")
#: The Merkle proof schemas a published commitment may name.
MERKLE_SCHEMA_VERSIONS = ("1.1", "1.2", "1.3", "1.4")
#: The customer's checks before the NDA, and the sealed schemas it copies.
PRE_NDA_CUSTOMER_CHECKS_SCHEMA = "dmx_customer_checks_pre_nda/v1"
SEALED_CUSTOMER_CHECKS_SCHEMAS = (
    "dmx_customer_checks/v5", "dmx_customer_checks/v6", "dmx_customer_checks/v7", "dmx_customer_checks/v8",
    "dmx_customer_checks/v9",
)
CUSTOMER_CHECKS_NOT_PROJECTED_REASONS = (
    "halted_before_gates", "projection_refused", "predates_projection", "task_exception",
    "refused_at_admission", "cancelled",
)
RUN_BY_CLIENT_CAUSE = "runtime_phase_run_by_client"
#: Why a build delivered awaiting its QA run states no tests: they run in the
#: QA run, after the compile.
DEFERRED_TO_QA_RUN_CAUSE = "runtime_phase_deferred_to_qa_run"
#: The status of a build delivered awaiting its QA run: its tests have not run
#: yet, so it is not sealable until the QA run grades it.
AWAITING_QA_STATUS = "completed_awaiting_qa"
PRE_NDA_TEST_KEYS = (
    "ran", "total", "planned", "not_reached", "pass_rate", "passed", "failed",
    "not_applicable", "did_not_run", "counted_in_another_tier",
)
#: The published complexity measurement.
COMPLEXITY_SCHEMA = "complexity-measurement/2"
COMPLEXITY_STATES = ("complete", "incomplete", "instrument_error")
COMPLEXITY_CALIBRATIONS = ("not_calibrated",)
COMPLEXITY_KEYS = ("schema_id", "state", "calibration", "total_milli", "band", "entitlement_reasons")
_MAX_COMPLEXITY_MILLI = 1_000_000


def _hex64(value: object, where: str) -> None:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise AttestationRefused(f"{where}: is not a sha256 digest")


def _bool_or_null(value: object, where: str) -> None:
    if value is not None and type(value) is not bool:
        raise AttestationRefused(f"{where}: is not true, false or null")


def _identity(value: object, where: str) -> None:
    if value is not None and (not isinstance(value, str) or len(value) > _MAX_IDENTITY):
        raise AttestationRefused(f"{where}: is not a bounded string or null")


def _hex64_or_null(value: object, where: str) -> None:
    if value is not None:
        _hex64(value, where)


def _merkle_sub_root(value: object, where: str) -> None:
    """A Merkle sub-root digest, or empty: the build carries no such layer."""
    if value != "":
        _hex64(value, where)


def _merkle_root(value: object, where: str) -> None:
    if isinstance(value, str):
        _hex64(value, where)
        return
    if not isinstance(value, dict):
        raise AttestationRefused(f"{where}: is not a digest or an object")
    undeclared = sorted(set(value) - set(MERKLE_ROOT_KEYS))
    if undeclared:
        raise AttestationRefused(f"{where}: carries undeclared keys {undeclared}")
    for key, item in value.items():
        if key == "leaf_count":
            _count(item, f"{where}.{key}")
        elif key == "schema_version":
            _one_of(MERKLE_SCHEMA_VERSIONS)(item, f"{where}.{key}")
        elif key in MERKLE_SUB_ROOTS:
            _merkle_sub_root(item, f"{where}.{key}")
        else:
            _hex64(item, f"{where}.{key}")


def _determinism(value: object, where: str) -> None:
    if not isinstance(value, dict):
        raise AttestationRefused(f"{where}: is not an object")
    if "status" in value:
        _object(
            {"status": _one_of(DETERMINISM_STATUSES), "cause": _one_of(NOT_VERIFIED_CAUSES)},
            optional=frozenset({"cause"}),
        )(value, where)
        if (value["status"] == DETERMINISM_NOT_VERIFIED) != ("cause" in value):
            raise AttestationRefused(f"{where}: a cause goes with NOT_VERIFIED and only with it")
        return
    _object({"deterministic": _bool_or_null})(value, where)


def _count_or_null(value: object, where: str) -> None:
    if value is not None:
        _count(value, where)


def _or_null(check: Check) -> Check:
    def checked(value: object, where: str) -> None:
        if value is not None:
            check(value, where)
    return checked


def _null(value: object, where: str) -> None:
    """A field the schema states always null: no band is determined yet."""
    if value is not None:
        raise AttestationRefused(f"{where}: is not null")


def _text(value: object, where: str) -> None:
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise AttestationRefused(f"{where}: is not a bounded non-empty text")


def _rate_or_null(value: object, where: str) -> None:
    if value is not None and (type(value) not in (int, float) or not value >= 0):
        raise AttestationRefused(f"{where}: is not a non-negative rate or null")


def _strict_bool(value: object, where: str) -> None:
    if type(value) is not bool:
        raise AttestationRefused(f"{where}: is not true or false")


def _signed_count_or_null(value: object, where: str) -> None:
    """A count of tests not reached; a report written before the reach was
    bounded may state it negative."""
    if value is not None and (type(value) is not int or abs(value) > _MAX_COUNT):
        raise AttestationRefused(f"{where}: is not a bounded integer or null")


_PRE_NDA_TESTS = _object({
    "ran": _strict_bool, "total": _count, "planned": _count_or_null,
    "not_reached": _signed_count_or_null, "pass_rate": _rate_or_null, "passed": _count,
    "failed": _count, "not_applicable": _count_or_null, "did_not_run": _count,
    "counted_in_another_tier": _count,
})


def _any_object(value: object, where: str) -> None:
    if not isinstance(value, dict):
        raise AttestationRefused(f"{where}: is not an object")


def _any_list(value: object, where: str) -> None:
    if not isinstance(value, list) or len(value) > _MAX_ITEMS:
        raise AttestationRefused(f"{where}: is not a bounded list")


def _customer_checks(value: object, where: str) -> None:
    """The pre-NDA copy of the customer's checks. Its scopes and totals are
    the sealed ones, in the shape of the sealed schema it names; this checks
    they are a list and an object, not that shape."""
    if not isinstance(value, dict):
        raise AttestationRefused(f"{where}: is not an object")
    common = {
        "schema_id": _one_of((PRE_NDA_CUSTOMER_CHECKS_SCHEMA,)),
        "sealed_schema_id": _one_of(SEALED_CUSTOMER_CHECKS_SCHEMAS),
    }
    if value.get("status") == "not_projected":
        _object({**common, "status": _one_of(("not_projected",)),
                 "reason": _one_of(CUSTOMER_CHECKS_NOT_PROJECTED_REASONS)})(value, where)
        return
    _object({
        **common, "status": _one_of(("projected",)), "scopes": _any_list, "totals": _any_object,
        "tests": _or_null(_PRE_NDA_TESTS),
        "tests_absent_reason": _or_null(_one_of((RUN_BY_CLIENT_CAUSE, DEFERRED_TO_QA_RUN_CAUSE))),
    })(value, where)
    if (value["tests"] is None) == (value["tests_absent_reason"] is None):
        raise AttestationRefused(f"{where}: states its tests or why it has none, exactly one")


def _complexity(value: object, where: str) -> None:
    _object({
        "schema_id": _one_of((COMPLEXITY_SCHEMA,)), "state": _one_of(COMPLEXITY_STATES),
        "calibration": _one_of(COMPLEXITY_CALIBRATIONS),
        "total_milli": _count_or_null,
        "band": _null,
        "entitlement_reasons": _list(_text),
    })(value, where)
    total = value["total_milli"]
    if (value["state"] == "complete") != (total is not None):
        raise AttestationRefused(f"{where}.total_milli: a total goes with a complete measurement and only with it")
    if total is not None and total > _MAX_COMPLEXITY_MILLI:
        raise AttestationRefused(f"{where}.total_milli: is above its bound")
    if not value["entitlement_reasons"]:
        raise AttestationRefused(f"{where}.entitlement_reasons: states no reason")


#: How each value of a published fingerprint is checked.
PUBLISHED_FINGERPRINT_VALUES: Mapping[str, Check] = {
    "schema": _one_of((PUBLISHED_FINGERPRINT_SCHEMA_V2,)),
    "source_record_digest": _hex64,
    "build_id": _identity,
    "job_id": _identity,
    "spec_hash": _hex64_or_null,
    "verdict_binding": _identity,
    "compile_status": _one_of(COMPILE_STATUSES),
    "release_ref": _pattern(_RELEASE_REF),
    "merkle_root": _merkle_root,
    "determinism": _determinism,
    "passed": _bool_or_null,
    "terminal_success": _bool_or_null,
    "seal": _object({"passed": _bool_or_null}),
    "customer_checks": _customer_checks,
    "complexity_measurement": _complexity,
}


def is_published_fingerprint(payload: dict) -> bool:
    """Whether a signed payload names a published-fingerprint schema."""
    schema = payload.get("schema")
    return isinstance(schema, str) and schema.startswith(PUBLISHED_FINGERPRINT_PREFIX)


def check_published_fingerprint(payload: dict) -> list[str]:
    """Validate a published fingerprint against the one schema ever published.

    Raises :class:`AttestationRefused` for a schema that was never published
    (named as such), an unknown one, a ``code_bundle_hash`` (named), any other
    undeclared top-level key, a missing required key, or a value not of its
    declared form (``PUBLISHED_FINGERPRINT_VALUES``): booleans are booleans,
    digests are sha256 hex digests, closed sets are closed, and the nested
    objects carry exactly their declared keys.
    """
    schema = payload.get("schema")
    if schema in PUBLISHED_FINGERPRINT_NEVER_PUBLISHED:
        raise AttestationRefused(
            f"fingerprint schema {schema!r} was never published; "
            f"a published fingerprint is {PUBLISHED_FINGERPRINT_SCHEMA_V2}"
        )
    if schema != PUBLISHED_FINGERPRINT_SCHEMA_V2:
        raise AttestationRefused(f"unknown fingerprint schema {schema!r}")
    if "code_bundle_hash" in payload:
        raise AttestationRefused(
            f"fingerprint: {schema} carries no code_bundle_hash; the delivered code is "
            "sealed per module in the export manifest"
        )
    undeclared = sorted(set(payload) - set(PUBLISHED_FINGERPRINT_KEYS))
    if undeclared:
        raise AttestationRefused(f"fingerprint: carries undeclared keys {undeclared}")
    missing = sorted(set(PUBLISHED_FINGERPRINT_REQUIRED) - set(payload))
    if missing:
        raise AttestationRefused(f"fingerprint: lacks {missing}")
    for key, value in payload.items():
        PUBLISHED_FINGERPRINT_VALUES[key](value, f"fingerprint.{key}")
    if payload.get("compile_status") == AWAITING_QA_STATUS:
        if payload.get("seal", {}).get("passed") is True:
            raise AttestationRefused(
                "fingerprint.seal: a build awaiting its QA run is not sealable, and this one states a passed seal"
            )
        return [f"[OK] fingerprint: {schema}", "      fingerprint: awaiting its QA run: not sealable until it is graded"]
    return [f"[OK] fingerprint: {schema}"]


def is_published_attestation(payload: dict) -> bool:
    """Whether a signed payload is, or claims to be, a published attestation:
    it carries a ``schema`` key (no other evidence this verifier reads does),
    or states who ran the tests or a seal class. Each of these is checked
    against the schema it names, so a malformed or misspelled schema fails
    rather than going unchecked."""
    return any(key in payload for key in ("schema", "run_by", "seal_class"))


def check_published_attestation(payload: dict) -> list[str]:
    """Validate a published attestation against the closed schema it names.

    Returns the lines to report; raises :class:`AttestationRefused` when the
    schema is unknown or the document is not exactly that schema: an
    undeclared or missing key at any level, a value not of its declared form,
    a determinism cause on a status other than NOT_VERIFIED (or none on it),
    or, in ``/2``, a seal class that does not go with who ran the tests.
    """
    schema = payload.get("schema")
    check = ATTESTATION_SCHEMAS.get(schema) if isinstance(schema, str) else None
    if check is None:
        raise AttestationRefused(f"unknown attestation schema {schema!r}")
    check(payload, "attestation")
    for index, row in enumerate(payload["determinism"]):
        if (row["status"] == DETERMINISM_NOT_VERIFIED) != ("cause" in row):
            raise AttestationRefused(
                f"attestation.determinism[{index}]: a cause goes with NOT_VERIFIED and only with it"
            )
    if schema == ATTESTATION_SCHEMA_V1:
        return [f"[OK] attestation: {schema}; who ran the tests is not stated in this schema"]
    if SEAL_CLASS_OF_RUN_BY[payload["run_by"]] != payload["seal_class"]:
        raise AttestationRefused(
            f"attestation.seal_class: {payload['seal_class']!r} does not go with tests run by "
            f"{payload['run_by']!r}"
        )
    lines = [
        f"[OK] attestation: {schema}; tests run by {payload['run_by']}, seal {payload['seal_class']}"
    ]
    if schema in BINDABLE_ATTESTATION_SCHEMAS:
        identity = payload["identity"]
        link = identity["service_spec_hashes_sha256"].removeprefix("sha256:")
        if service_spec_hashes_sha256(identity[SERVICE_SPEC_HASHES]) != link:
            raise AttestationRefused(
                "attestation.identity: the module map is not the one its digest service_spec_hashes_sha256 names"
            )
        lines.append(
            f"[OK] attestation: platform spec {identity['platform_spec_hash']}, "
            f"{len(identity[SERVICE_SPEC_HASHES])} module spec hashes"
        )
    if schema == ATTESTATION_SCHEMA_V4:
        problem = emitted_modules_problem(identity, payload["modules"], "attestation.identity")
        if problem is not None:
            raise AttestationRefused(problem)
        lines.append(
            f"[OK] attestation: built for {identity[TARGET_LANGUAGE]}, "
            f"{len(identity[EMITTED_MODULES])} emitted modules"
        )
    return lines


# ---------------------------------------------------------------------------
# Published platform seals: the public record of a signed platform seal. It
# carries digests, versions, closed-set statuses, grades and counts, the
# digest of the exact signed seal statement and the seal signature over it;
# no platform or service name. A holder of the seal statement checks its
# SHA-256 against ``statement_sha256``.
# ---------------------------------------------------------------------------

#: The seal statement from which every sealed build states the lowest grade it
#: could be sealed at (``seal_floor``) and every test that failed, by name.
SEAL_STATEMENT_WITH_FLOOR = "seal-statement/5"
#: The seal statement from which every sealed build also states how many of
#: its tests were not judged (``not_judged_count``), naming them, and a
#: self-attested grade its own count (``listed_not_judged``); null when the
#: grade was given before that count existed: «not stated», never 0.
SEAL_STATEMENT_WITH_NOT_JUDGED = "seal-statement/6"
#: The seal statement from which every sealed build also states what its grade
#: rests on (``basis``: the compile, a QA run on DevMatrix or the client's run),
#: the build it seals (``compilation_id``), the QA run it rests on, and its
#: tests proven not applicable, with the digests of the evidence files that
#: show them.
SEAL_STATEMENT_WITH_BASIS = "seal-statement/7"
#: The seal statement from which every test a sealed build names is a typed
#: reference, never a name the build was tested under: a UTS test by its
#: module, its tier's tenant name, the tier's family and an opaque id; a test
#: of the delivered suite by its module and node id. The statement names the
#: key the ids were derived under (``test_id_key``): ids compare only within
#: one key, and the verifier never needs it. A QA run it rests on is bound
#: through the sealed projection of its report (``qa-run-report-sealed/1``).
SEAL_STATEMENT_WITH_TEST_IDS = "seal-statement/8"
SEAL_STATEMENT_WITH_QA_GRADE = "seal-statement/9"
STATEMENTS_WITH_TEST_IDS = (SEAL_STATEMENT_WITH_TEST_IDS, SEAL_STATEMENT_WITH_QA_GRADE)
#: The statements that state what every grade rests on.
SEAL_STATEMENTS_WITH_BASIS = (SEAL_STATEMENT_WITH_BASIS, *STATEMENTS_WITH_TEST_IDS)
#: The statements that state the grade floor and every failed test.
SEAL_STATEMENTS_WITH_FLOOR = (SEAL_STATEMENT_WITH_FLOOR, SEAL_STATEMENT_WITH_NOT_JUDGED, *SEAL_STATEMENTS_WITH_BASIS)
#: The statements that count and name their tests not judged.
SEAL_STATEMENTS_WITH_NOT_JUDGED = (SEAL_STATEMENT_WITH_NOT_JUDGED, *SEAL_STATEMENTS_WITH_BASIS)
#: The fields of a seal-statement/8, exactly: what an earlier one states and
#: the key its test ids were derived under.
SEAL_STATEMENT_8_FIELDS = frozenset({"key_id", "platform", "schema_id", "seal_hash", "sealed_at", "services",
                                     "test_id_key"})
#: A key id of the key test ids are derived under: a name, never key material.
_TEST_ID_KEY = re.compile(r"[a-z0-9][a-z0-9.-]{2,62}")
#: A UTS test's opaque id.
_TEST_ID = re.compile(r"t[0-9a-f]{32}")
#: The families a UTS tier belongs to, as the tenant reads them.
UTS_FAMILIES = frozenset({"contracts", "behavior", "security", "enterprise"})
#: The fields of a typed test reference, by kind, exactly.
TEST_REF_FIELDS = {
    "uts": frozenset({"kind", "module_id", "tier", "tier_category", "id"}),
    "suite": frozenset({"kind", "module_id", "node_id"}),
}
#: The fields of a tier not run of a seal-statement/8 service, exactly.
NOT_RUN_TIER_8_FIELDS = frozenset({"module_id", "tier", "tier_category", "count"})
#: The sealed projection of a QA run report a seal-statement/8 binds: the
#: stored report with each red named by its test reference instead of its name.
QA_RUN_REPORT_SEALED = "qa-run-report-sealed/1"
#: The fields of one red of a sealed QA run report, exactly.
SEALED_RED_FIELDS = frozenset({"module_id", "tier", "tier_category", "id", "category", "outcome"})
#: The three counts of a QA run: a check that is run and shown but never
#: scored is advisory, whether it failed or crashed; a test blocked or not
#: reached is in none.
OUTCOME_COUNTS = ("advisory", "crashed", "failed")
COUNTED_OUTCOMES = ("crashed", "failed")
#: What a seal-statement/7 grade rests on, and who measured the build then.
MEASURER_OF_BASIS = {"compile": "devmatrix", "qa_run": "devmatrix", "client_run": "self_attested"}
#: The QA run reports a seal-statement/7 names, and the one that predates
#: proofs: a seal over it states no count of tests proven not applicable.
QA_RUN_REPORT_SCHEMAS = ("qa-run-report/1", "qa-run-report/2")
QA_RUN_REPORT_WITHOUT_PROOFS = "qa-run-report/1"
#: The QA run report versions a sealed projection (seal-statement/8) may be
#: made from: a completed run's. From qa-run-report/4 each module names the
#: tests it did not judge; a report from qa-run-report/5 to qa-run-report/10 is
#: projected as its /4 reading, with what each version adds that a seal binds.
QA_RUN_SOURCE_SCHEMAS = (
    "qa-run-report/1", "qa-run-report/2", "qa-run-report/4", "qa-run-report/5", "qa-run-report/6",
    "qa-run-report/7", "qa-run-report/8", "qa-run-report/9", "qa-run-report/10",
)
#: The versions whose score is to two decimals: the statement binds its whole
#: percent, floored, on the run, and the score itself, in hundredths, on the
#: service.
QA_RUN_DECIMAL_SCHEMAS = ("qa-run-report/9", "qa-run-report/10", "qa-run-report/11")
#: At most four digits: a longer one is no version this verifier counts.
_QA_RUN_REPORT_VERSION = re.compile(r"qa-run-report/([1-9][0-9]{0,3})")
#: The fields of one test a sealed QA run report did not judge, exactly.
SEALED_NOT_JUDGED_FIELDS = frozenset({"id", "tier", "tier_category", "why", "cause"})
#: Why a test was not judged, and what kept a not-probed test from running:
#: DevMatrix's test run cannot exercise it yet (``not_supported``), could not
#: prepare a request for it (``not_prepared``), could not set up the data it
#: needs (``insufficient_data``) or stopped on its own error (``run_error``);
#: or the application does not expose what it checks (``surface_absent``).
NOT_JUDGED_WHY = ("not_probed", "surface_absent")
NOT_JUDGED_CAUSES = ("not_supported", "insufficient_data", "not_prepared", "surface_absent", "run_error")
#: What a seal says when it does not state its tests proven not applicable.
PROOFS_NOT_STATED = "This seal does not state its tests proven not applicable."
#: What a seal says when it does not state how many tests were not judged.
NOT_JUDGED_NOT_STATED = "This seal does not state how many tests were not judged."
#: The grades, best first; the lowest grade a build is sealed at from
#: seal-statement/5 on, and the grades at or above it.
GRADES = ("A+", "A", "B", "C", "D", "F")
SEAL_FLOOR = "A"
SEALABLE_GRADES = GRADES[: GRADES.index(SEAL_FLOOR) + 1]
PUBLISHED_PLATFORM_SEAL_PREFIX = "published-platform-seal/"
#: The record of a seal-statement/3 or /4 seal: the client's grade states the
#: share of tests it was sealed at.
PUBLISHED_PLATFORM_SEAL_V1 = "published-platform-seal/1"
#: The record of a seal-statement/5 seal: every service states the grade
#: floor it was sealed at (``seal_floor``), its grade at or above it, and how
#: many of its tests failed (``failed``); no share of tests.
PUBLISHED_PLATFORM_SEAL_V2 = "published-platform-seal/2"
#: The record of a seal-statement/6 seal: as /2, and every service states how
#: many of its tests were not judged (``not_judged``), or null when its grade
#: was given before that count existed. Only the count is published; the
#: signed statement names the tests.
PUBLISHED_PLATFORM_SEAL_V3 = "published-platform-seal/3"
#: The record of a seal-statement/7 seal: as /3, and every service states what
#: its grade rests on (``basis``) and how many of its tests were proven not
#: applicable (``proven_not_applicable``), or null when it does not state them.
PUBLISHED_PLATFORM_SEAL_V4 = "published-platform-seal/4"
#: The record of a seal-statement/9 seal one of whose services a QA run
#: graded B only because tests failed outside the security categories: as /4,
#: and every service states why it is sealed below the floor
#: (``below_floor_for``: ``failed_tests``, or null at the floor or above) and
#: how many tests of the delivered suite failed in the QA run it rests on
#: (``emitted_failed``, null when it rests on no QA run). A seal with no
#: service below the floor is published as /4, never as /5.
PUBLISHED_PLATFORM_SEAL_V5 = "published-platform-seal/5"
#: Why a service of a /5 record is sealed below the floor: its QA run's grade
#: is B only because tests failed outside the security categories.
BELOW_FLOOR_FOR = ("failed_tests",)
#: The grades a /5 record states: the floor and above, and B.
PUBLISHED_V5_GRADES = (*SEALABLE_GRADES, "B")
#: The seal statements each record version is published from.
PLATFORM_SEAL_STATEMENTS = {
    PUBLISHED_PLATFORM_SEAL_V1: ("seal-statement/3", "seal-statement/4"),
    PUBLISHED_PLATFORM_SEAL_V2: (SEAL_STATEMENT_WITH_FLOOR,),
    PUBLISHED_PLATFORM_SEAL_V3: (SEAL_STATEMENT_WITH_NOT_JUDGED,),
    PUBLISHED_PLATFORM_SEAL_V4: SEAL_STATEMENTS_WITH_BASIS,
    PUBLISHED_PLATFORM_SEAL_V5: (SEAL_STATEMENT_WITH_QA_GRADE,),
}
#: The record versions that state what every grade rests on.
PLATFORM_SEALS_WITH_BASIS = (PUBLISHED_PLATFORM_SEAL_V4, PUBLISHED_PLATFORM_SEAL_V5)
#: The record versions that state the grade floor and the failed count.
PLATFORM_SEALS_WITH_FLOOR = (PUBLISHED_PLATFORM_SEAL_V2, PUBLISHED_PLATFORM_SEAL_V3, *PLATFORM_SEALS_WITH_BASIS)
#: The record versions that count the tests not judged.
PLATFORM_SEALS_WITH_NOT_JUDGED = (PUBLISHED_PLATFORM_SEAL_V3, *PLATFORM_SEALS_WITH_BASIS)
#: Who measured a sealed platform, as the record states it, and who ran its tests.
VERIFICATION_OF_RUN_BY = {"devmatrix": "devmatrix", "self_attested": "client"}
_HEX64_ONLY = re.compile(r"[0-9a-f]{64}")
_SEAL_KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_SEALED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{1,4096}={0,2}")
_MAX_SEALED_SERVICES = 10_000


def _count_upto(upper: int) -> Check:
    def check(value: object, where: str) -> None:
        if type(value) is not int or not 0 <= value <= upper:
            raise AttestationRefused(f"{where}: is not a count in its range")
    return check


def _services_list(item: Check) -> Check:
    def check(value: object, where: str) -> None:
        if not isinstance(value, list) or not 0 < len(value) <= _MAX_SEALED_SERVICES:
            raise AttestationRefused(f"{where}: is not a bounded, non-empty list")
        for index, element in enumerate(value):
            item(element, f"{where}[{index}]")
    return check


_SEAL_VERIFICATION = _one_of(tuple(VERIFICATION_OF_RUN_BY))
_SERVICE_COMMON: Mapping[str, Check] = {
    "spec_hash": _digest,
    "spec_version": _count,
    "verification": _SEAL_VERIFICATION,
    "qa_score_hundredths": _or_null(_count_upto(10_000)),
    "build_fingerprint": _digest,
    "merkle_root": _digest,
    "evidence_content_hash": _digest,
    "evidence_key_id": _pattern(_SEAL_KEY_ID),
    "fingerprint_attestation": _or_null(_object({
        "document_sha256": _digest,
        "reproducible_sha256": _digest,
    })),
}
_SEALED_SERVICE_V1 = _object({
    **_SERVICE_COMMON,
    "grade": _or_null(_one_of(GRADES)),
    "self_attested_grade": _or_null(_object({
        "letter": _one_of(GRADES),
        "score_percent": _count_upto(100),
        "passed": _count,
        "applicable": _count,
        "failed": _count,
        "listed_not_emitted": _count,
        "listed_declared_skips": _count,
        "required_percent": _count_upto(100),
    })),
})
_SEALED_SERVICE_V2 = _object({
    **_SERVICE_COMMON,
    "grade": _or_null(_one_of(SEALABLE_GRADES)),
    "self_attested_grade": _or_null(_object({
        "letter": _one_of(SEALABLE_GRADES),
        "score_percent": _count_upto(100),
        "passed": _count,
        "applicable": _count,
        "listed_not_emitted": _count,
        "listed_declared_skips": _count,
    })),
    "seal_floor": _one_of((SEAL_FLOOR,)),
    "failed": _count,
})
_SEALED_SERVICE_V3 = _object({
    **_SERVICE_COMMON,
    "grade": _or_null(_one_of(SEALABLE_GRADES)),
    "self_attested_grade": _or_null(_object({
        "letter": _one_of(SEALABLE_GRADES),
        "score_percent": _count_upto(100),
        "passed": _count,
        "applicable": _count,
        "listed_not_emitted": _count,
        "listed_declared_skips": _count,
    })),
    "seal_floor": _one_of((SEAL_FLOOR,)),
    "failed": _count,
    "not_judged": _or_null(_count),
})
_SEALED_SERVICE_V4 = _object({
    **_SERVICE_COMMON,
    "grade": _or_null(_one_of(SEALABLE_GRADES)),
    "self_attested_grade": _or_null(_object({
        "letter": _one_of(SEALABLE_GRADES),
        "score_percent": _count_upto(100),
        "passed": _count,
        "applicable": _count,
        "listed_not_emitted": _count,
        "listed_declared_skips": _count,
    })),
    "seal_floor": _one_of((SEAL_FLOOR,)),
    "failed": _count,
    "not_judged": _or_null(_count),
    "basis": _one_of(tuple(MEASURER_OF_BASIS)),
    "proven_not_applicable": _or_null(_count),
})
_SEALED_SERVICE_V5 = _object({
    **_SERVICE_COMMON,
    "grade": _or_null(_one_of(PUBLISHED_V5_GRADES)),
    "self_attested_grade": _or_null(_object({
        "letter": _one_of(SEALABLE_GRADES),
        "score_percent": _count_upto(100),
        "passed": _count,
        "applicable": _count,
        "listed_not_emitted": _count,
        "listed_declared_skips": _count,
    })),
    "seal_floor": _one_of((SEAL_FLOOR,)),
    "failed": _count,
    "not_judged": _or_null(_count),
    "basis": _one_of(tuple(MEASURER_OF_BASIS)),
    "proven_not_applicable": _or_null(_count),
    "below_floor_for": _or_null(_one_of(BELOW_FLOOR_FOR)),
    "emitted_failed": _or_null(_count),
})


def _platform_seal_record(schema: str, service: Check) -> Check:
    """The closed schema of one published platform-seal record version."""
    return _object({
        "schema": _one_of((schema,)),
        "seal_hash": _pattern(_HEX64_ONLY),
        "sealed_at": _pattern(_SEALED_AT),
        "statement_schema_id": _one_of(PLATFORM_SEAL_STATEMENTS[schema]),
        "statement_sha256": _pattern(_HEX64_ONLY),
        "seal_signature": _object({
            "algorithm": _one_of(("Ed25519",)),
            "key_id": _pattern(_SEAL_KEY_ID),
            "signature_b64": _pattern(_BASE64),
        }),
        "seal_public_key": _object({
            "key_id": _pattern(_SEAL_KEY_ID),
            "public_key_b64": _pattern(_BASE64),
        }),
        "platform": _object({
            "spec_hash": _digest,
            "spec_version": _count,
            "verification": _SEAL_VERIFICATION,
            "qa_score_hundredths": _or_null(_count_upto(10_000)),
        }),
        "services": _services_list(service),
        "run_by": _one_of(RUN_BY_VALUES),
        "seal_class": _one_of(SEAL_CLASSES),
    })


PLATFORM_SEAL_SCHEMAS: Mapping[str, Check] = {
    PUBLISHED_PLATFORM_SEAL_V1: _platform_seal_record(PUBLISHED_PLATFORM_SEAL_V1, _SEALED_SERVICE_V1),
    PUBLISHED_PLATFORM_SEAL_V2: _platform_seal_record(PUBLISHED_PLATFORM_SEAL_V2, _SEALED_SERVICE_V2),
    PUBLISHED_PLATFORM_SEAL_V3: _platform_seal_record(PUBLISHED_PLATFORM_SEAL_V3, _SEALED_SERVICE_V3),
    PUBLISHED_PLATFORM_SEAL_V4: _platform_seal_record(PUBLISHED_PLATFORM_SEAL_V4, _SEALED_SERVICE_V4),
    PUBLISHED_PLATFORM_SEAL_V5: _platform_seal_record(PUBLISHED_PLATFORM_SEAL_V5, _SEALED_SERVICE_V5),
}


def is_published_platform_seal(payload: dict) -> bool:
    """Whether a signed payload names a published platform-seal schema."""
    schema = payload.get("schema")
    return isinstance(schema, str) and schema.startswith(PUBLISHED_PLATFORM_SEAL_PREFIX)


def _measurer_refusal(record: dict) -> str | None:
    """Why the record does not state one measurer and only that measurer's
    account, or ``None``: DevMatrix's score (and, on a service, its grade)
    when DevMatrix ran the tests; the client's grade and no DevMatrix score
    or grade when the client ran them."""
    platform = record["platform"]
    measurer = platform["verification"]
    if VERIFICATION_OF_RUN_BY[measurer] != record["run_by"]:
        return "platform seal.run_by: is not who the platform states measured it"
    by_devmatrix = measurer == "devmatrix"
    if (platform["qa_score_hundredths"] is not None) != by_devmatrix:
        return "platform seal.platform.qa_score_hundredths: is not the account of who measured the platform"
    for index, service in enumerate(record["services"]):
        where = f"platform seal.services[{index}]"
        if service["verification"] != measurer:
            return f"{where}.verification: names another measurer than its platform"
        devmatrix_account = (service["qa_score_hundredths"], service["grade"])
        client_grade = service["self_attested_grade"]
        if by_devmatrix and (None in devmatrix_account or client_grade is not None):
            return f"{where}: is tested by DevMatrix and does not state exactly its score and grade"
        if not by_devmatrix and (devmatrix_account != (None, None) or client_grade is None):
            return f"{where}: is tested by its client and does not state exactly the client's grade"
        if record["schema"] in PLATFORM_SEALS_WITH_FLOOR and client_grade is not None:
            passed, applicable = client_grade["passed"], client_grade["applicable"]
            if not 0 < applicable or passed > applicable:
                return f"{where}.self_attested_grade: its test counts do not hold"
            if service["failed"] != applicable - passed:
                return f"{where}.failed: is not every test that did not pass"
        if record["schema"] in PLATFORM_SEALS_WITH_NOT_JUDGED:
            letter = service["grade"] if client_grade is None else client_grade["letter"]
            if letter == "A+" and service["not_judged"] != 0:
                return f"{where}: is graded A+ beside tests not judged, or beside a count it does not state"
        if record["schema"] in PLATFORM_SEALS_WITH_BASIS:
            if MEASURER_OF_BASIS[service["basis"]] != measurer:
                return f"{where}.basis: rests on {service['basis']}, which {measurer} does not measure"
            if service["basis"] == "compile" and service["proven_not_applicable"] is not None:
                return f"{where}.proven_not_applicable: rests on the compile and states a count of proofs"
            if service["basis"] != "compile" and letter == "A+" and service["proven_not_applicable"] is None:
                return f"{where}: is graded A+ beside tests proven not applicable it does not state"
        if record["schema"] == PUBLISHED_PLATFORM_SEAL_V5:
            refusal = _below_floor_refusal(service, letter, where)
            if refusal is not None:
                return refusal
    if record["schema"] in PLATFORM_SEALS_WITH_BASIS and not by_devmatrix and len(record["services"]) != 1:
        return "platform seal.services: a self-attested seal is one build"
    if record["schema"] == PUBLISHED_PLATFORM_SEAL_V5 and not any(
            service["below_floor_for"] is not None for service in record["services"]):
        return (f"platform seal.services: no service is sealed below the floor; such a seal is published as "
                f"{PUBLISHED_PLATFORM_SEAL_V4}")
    return None


def _below_floor_refusal(service: dict, letter: object, where: str) -> str | None:
    """Why one service of a /5 record does not state its grade below the
    floor as it was sealed, or ``None``: B, and only B, is sealed below the
    floor, for failed tests (``below_floor_for``), on a QA run on DevMatrix,
    naming at least one failed test; ``emitted_failed`` is stated beside a QA
    run and only there."""
    below = service["below_floor_for"]
    on_qa_run = service["basis"] == "qa_run"
    if (service["emitted_failed"] is not None) != on_qa_run:
        return f"{where}.emitted_failed: is stated exactly when the service rests on a QA run"
    if (letter == "B") != (below is not None):
        return f"{where}.below_floor_for: is stated exactly when the service is graded B"
    if below is None:
        return None
    if not on_qa_run:
        return f"{where}.below_floor_for: a grade below the floor is sealed only on a QA run on DevMatrix"
    if service["failed"] + service["emitted_failed"] < 1:
        return f"{where}: is graded B for failed tests and names none"
    return None


def check_published_platform_seal(payload: dict, keys: list[dict], accept: str = PRODUCTION) -> list[str]:
    """Validate a published platform seal against the closed schema it names.

    Returns the lines to report; raises :class:`AttestationRefused` when the
    schema is unknown, the record is not exactly that schema (an undeclared or
    missing key at any level, a value not of its declared form, a record
    version published from another seal statement), the seal class does not
    go with who ran the tests, the record states another measurer's account
    beside its own, or the seal key it names is not a seal-signing key
    keys.json publishes for that ``key_id``, whose window holds ``sealed_at``.
    From ``/2`` every service is graded at the seal floor or above and, when
    the client ran its tests, ``failed`` is every test that did not pass.
    From ``/5`` a service a QA run on DevMatrix graded B only for failed tests
    outside the security categories is sealed at that B, and says so
    (``_below_floor_refusal``).
    """
    schema = payload.get("schema")
    check = PLATFORM_SEAL_SCHEMAS.get(schema) if isinstance(schema, str) else None
    if check is None:
        raise AttestationRefused(f"unknown platform seal schema {schema!r}")
    check(payload, "platform seal")
    if SEAL_CLASS_OF_RUN_BY[payload["run_by"]] != payload["seal_class"]:
        raise AttestationRefused(
            f"platform seal.seal_class: {payload['seal_class']!r} does not go with tests run by "
            f"{payload['run_by']!r}"
        )
    key_id = payload["seal_signature"]["key_id"]
    if payload["seal_public_key"]["key_id"] != key_id:
        raise AttestationRefused("platform seal.seal_public_key: is not the key that signed the seal")
    refusal = _measurer_refusal(payload)
    if refusal is not None:
        raise AttestationRefused(refusal)
    try:
        entry = published_key(
            keys, key_id, payload["seal_public_key"]["public_key_b64"], "seal-signing", "seals",
            payload["sealed_at"], "sealed",
        )
    except ValueError as exc:
        raise AttestationRefused(f"platform seal: {exc}") from exc
    refusal = class_refusal(entry, key_id, accept, "seal")
    if refusal is not None:
        raise AttestationRefused(f"platform seal: {refusal}")
    services = payload["services"]
    lines = [
        f"[OK] platform seal: {schema} of a {payload['statement_schema_id']}; tests run by "
        f"{payload['run_by']}, seal {payload['seal_class']}; {len(services)} sealed service(s)",
        f"[OK] platform seal: seal key {key_id!r} ({entry.get('class')}), sealed {payload['sealed_at']}; "
        f"the seal statement's SHA-256 is {payload['statement_sha256']}",
    ]
    if schema in PLATFORM_SEALS_WITH_FLOOR:
        for index, service in enumerate(services):
            grade = service["self_attested_grade"]
            letter = service["grade"] if grade is None else grade["letter"]
            lines.append(
                f"[OK] platform seal: services[{index}] graded {letter}, "
                f"{_sealed_at(letter, service['seal_floor'])}, {service['failed']} failed test(s)"
            )
            if schema in PLATFORM_SEALS_WITH_NOT_JUDGED:
                lines.append(f"      platform seal: services[{index}]: {_published_not_judged_line(service['not_judged'])}")
            if schema in PLATFORM_SEALS_WITH_BASIS:
                proven = service["proven_not_applicable"]
                said = PROOFS_NOT_STATED if proven is None else (
                    f"{proven} {'test' if proven == 1 else 'tests'} proven not applicable (the signed statement names them)"
                )
                lines.append(f"      platform seal: services[{index}]: rests on {service['basis']}; {said}")
            if schema == PUBLISHED_PLATFORM_SEAL_V5 and service["emitted_failed"] is not None:
                emitted = service["emitted_failed"]
                lines.append(
                    f"      platform seal: services[{index}]: {emitted} failed {'test' if emitted == 1 else 'tests'} "
                    "of the delivered suite (the signed statement names them)"
                )
    return lines


def _published_not_judged_line(count: int | None) -> str:
    """What a published /3 record says of a service's tests not judged: the
    count, with the signed statement as where they are named; or, for null,
    that the seal does not state it, never 0."""
    if count is None:
        return NOT_JUDGED_NOT_STATED
    noun = "test" if count == 1 else "tests"
    return f"{count} {noun} not judged (the signed statement names them)"


def check_attestation(label: str, evidence: dict, keys: list[dict], accept: str = PRODUCTION) -> bool:
    """Print the schema verdict of ``evidence`` when its signed payload is a
    published fingerprint, a published platform seal or a published
    attestation; other documents have nothing to check here."""
    payload = signed_payload(evidence)
    suffix = f"  ({label})" if label else ""
    if is_published_platform_seal(payload):
        try:
            lines = check_published_platform_seal(payload, keys, accept)
        except AttestationRefused as refusal:
            _say(f"[FAIL] {refusal}{suffix}")
            return False
        for line in lines:
            _say(f"{line}{suffix}")
        return True
    fingerprint = is_published_fingerprint(payload)
    if not fingerprint and not is_published_attestation(payload):
        return True
    try:
        lines = (check_published_fingerprint if fingerprint else check_published_attestation)(payload)
    except AttestationRefused as refusal:
        _say(f"[FAIL] {refusal}{suffix}")
        return False
    for line in lines:
        _say(f"{line}{suffix}")
    return True


#: The field each kind of published document names itself by: a build
#: fingerprint its build, a published attestation its job, the earliest
#: fingerprints their run. A document that names none is refused, never
#: shown as ``N/A``.
#: A published platform seal is named by its seal hash.
IDENTITY_FIELDS = (("build_id", "Build ID"), ("job_id", "Job ID"), ("run_id", "Run ID"), ("seal_hash", "Seal"))
#: When the signed document says it was made, in the field its kind uses.
TIME_FIELDS = (("build_timestamp", "Timestamp"), ("created_at", "Created at"), ("sealed_at", "Sealed at"))


class IdentityMissing(ValueError):
    """The document names no build, job or run, so no output can say which
    one was verified."""


def identity_lines(evidence: dict) -> list[str]:
    """The lines that say which document is being verified: the identity and
    the time its signed payload declares, and when it was published (which
    the signature does not cover). Refuses a document that names none."""
    payload = signed_payload(evidence)
    names = [
        f"{label}: {payload[field]}"
        for field, label in IDENTITY_FIELDS
        if isinstance(payload.get(field), str) and payload[field]
    ]
    if not names:
        raise IdentityMissing(
            "the document names no "
            + ", ".join(field for field, _label in IDENTITY_FIELDS)
            + "; there is nothing to say which build was verified"
        )
    lines = names + [
        f"{label}: {payload[field]}"
        for field, label in TIME_FIELDS
        if isinstance(payload.get(field), str) and payload[field]
    ]
    published = evidence.get("published_at")
    if isinstance(published, str) and published:
        lines.append(f"Published at: {published} (not covered by the signature)")
    return lines


def print_identity(evidence: dict) -> None:
    """Print :func:`identity_lines`, or refuse with exit 1."""
    try:
        lines = identity_lines(evidence)
    except IdentityMissing as missing:
        _say(f"ERROR: {missing}")
        sys.exit(1)
    for line in lines:
        _say(line)


def signed_payload(evidence: dict) -> dict:
    """The fingerprint a file carries: the signed ``fingerprint`` object of an
    evidence pack, or the whole of a flat ``build_fingerprint.json``."""
    payload = evidence.get("fingerprint")
    return payload if isinstance(payload, dict) else evidence


#: The fingerprint attestation a build's download carries.
DELIVERED_ATTESTATION_SCHEMA = "fingerprint-attestation/2"
#: ``/3`` is ``/2`` with the runtime key in the reproducible identity and the
#: regression baseline its gates ruled against in its attested block.
DELIVERED_ATTESTATION_SCHEMA_V3 = "fingerprint-attestation/3"
DELIVERED_ATTESTATION_SCHEMAS = (DELIVERED_ATTESTATION_SCHEMA, DELIVERED_ATTESTATION_SCHEMA_V3)
#: The published attestation each delivered attestation is published as.
PUBLISHED_SCHEMA_OF_DELIVERED = {
    DELIVERED_ATTESTATION_SCHEMA: ATTESTATION_SCHEMA_V3,
    DELIVERED_ATTESTATION_SCHEMA_V3: ATTESTATION_SCHEMA_V4,
}


# ---------------------------------------------------------------------------
# Comparing two documents. Each schema this verifier compares has a declared
# table: every field it may carry is compared, or excluded with the reason it
# differs between two honest runs. Lists are walked: by the identity of their
# items where order is not content, by position where it is. A field the
# table does not name, or a schema with no table, fails: nothing is compared
# in part.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Compared:
    """A value compared as a whole: a scalar, or a structure this verifier
    does not walk, compared by its canonical JSON."""


@dataclass(frozen=True)
class Excluded:
    """A field that differs between two honest runs, never compared."""

    reason: str


@dataclass(frozen=True)
class Fields:
    """An object whose keys are the closed set the table names; ``nullable``
    when the document may state null in its place."""

    fields: "Mapping[str, FieldRule]"
    nullable: bool = False


@dataclass(frozen=True)
class Named:
    """An object whose keys are content (a module, a digest name): every key
    either document carries is compared."""

    value: "FieldRule"


@dataclass(frozen=True)
class KeyedList:
    """A list whose order is not content: items are matched by ``key``."""

    key: str
    item: "FieldRule"


@dataclass(frozen=True)
class OrderedList:
    """A list whose order is content: items are matched by position."""

    item: "FieldRule"


@dataclass(frozen=True)
class JobScopedPaths:
    """A list of paths compared as a multiset (a path listed twice counts
    twice). The one path a run names by its job, ``specification/<job_id>/
    <module>``, is read with a placeholder in place of that document's own
    job, which must be a job identifier; nothing else is rewritten, and a
    path that already holds the placeholder fails."""


FieldRule = Compared | Excluded | Fields | Named | KeyedList | OrderedList | JobScopedPaths

COMPARED = Compared()
_RUN_JOB = Excluded("the job that published this run: every run is its own job")
_RUN_TIME = Excluded("when this run happened")
_RUN_ID = Excluded("this run's own identifier")
_WHOLE_DELIVERED_FILE = Excluded(
    "the digest of the whole delivered file, which carries this run's job, its signature and paths "
    "named by the job: it differs between every two runs"
)
_SIGNATURE_OF_THE_RUN = Excluded(
    "the signature over this run's document, which names its job: it differs between every two runs"
)
_SIGNED_CONTENT_OF_THE_RUN = Excluded(
    "the digest of this run's signed content, which names its job: it differs between every two runs"
)
JOB_PLACEHOLDER = "<job>"


def _all_compared(names: "tuple[str, ...] | Mapping[str, object]") -> "dict[str, FieldRule]":
    return {name: COMPARED for name in names}


_MODULES_RULE = KeyedList("module", Fields(_all_compared(("module", "emission_sha256"))))
_DETERMINISM_RULE = KeyedList("module", Fields(_all_compared(("module", "status", "cause"))))
_ATTESTATION_V1_RULES: "dict[str, FieldRule]" = {
    **_all_compared(_V1_FIELDS),
    "job_id": _RUN_JOB,
    "attestation_sha256": _WHOLE_DELIVERED_FILE,
    "identity": Named(COMPARED),
    "merkle": Fields({
        "nested_root": COMPARED,
        "sub_roots": Named(COMPARED),
        "emit_root": COMPARED,
        "emit_leaf_sha256": OrderedList(COMPARED),
    }),
    "modules": _MODULES_RULE,
    "determinism": _DETERMINISM_RULE,
    "coverage": Fields(_all_compared(("delivered_files", "covered"))),
}
_ATTESTATION_V2_RULES: "dict[str, FieldRule]" = {
    **_ATTESTATION_V1_RULES, **_all_compared(("run_by", "seal_class")),
}
_ATTESTATION_V3_RULES: "dict[str, FieldRule]" = {
    **_ATTESTATION_V2_RULES,
    "identity": Fields({**_all_compared(IDENTITY_LINKS_V3), SERVICE_SPEC_HASHES: Named(COMPARED)}),
    "merkle": Fields({
        "nested_root": COMPARED,
        "sub_roots": Fields(_all_compared(SUB_ROOT_NAMES)),
        "emit_root": COMPARED,
        "emit_leaf_sha256": OrderedList(COMPARED),
    }),
}
_PUBLISHED_FINGERPRINT_V2_RULES: "dict[str, FieldRule]" = {
    **_all_compared(PUBLISHED_FINGERPRINT_KEYS),
    "job_id": _RUN_JOB,
    "merkle_root": Fields(_all_compared(MERKLE_ROOT_KEYS)),
    "determinism": Fields(_all_compared(("status", "cause", "deterministic"))),
    "seal": Fields(_all_compared(("passed",))),
    "customer_checks": Fields({
        **_all_compared((
            "schema_id", "sealed_schema_id", "status", "reason", "scopes", "totals", "tests_absent_reason",
        )),
        "tests": Fields(_all_compared(PRE_NDA_TEST_KEYS), nullable=True),
    }),
    "complexity_measurement": Fields({
        **_all_compared(COMPLEXITY_KEYS),
        "entitlement_reasons": OrderedList(COMPARED),
    }),
}
#: The fingerprint attestation a build's download carries. Two runs of one
#: build differ by construction in its job, the signature over it, and the
#: job named in the paths it does not cover.
_DELIVERED_ATTESTATION_RULES: "dict[str, FieldRule]" = {
    **_all_compared(("schema", "reproducible_sha256", "certificate_fingerprint")),
    "job_id": _RUN_JOB,
    "legacy_links": Fields(_all_compared(("gate_results_hash",))),
    "coverage": Fields({**_all_compared(("covered", "delivered_files")), "not_covered": JobScopedPaths()}),
    "signature": Fields({
        **_all_compared(("algorithm", "key_id", "verify_key")),
        "signed_fields": OrderedList(COMPARED),
        "signed_at": _RUN_TIME,
        "content_hash": _SIGNED_CONTENT_OF_THE_RUN,
        "signature": _SIGNATURE_OF_THE_RUN,
    }),
    "reproducible": Fields({
        "identity": Fields({**_all_compared(IDENTITY_LINKS_V3), SERVICE_SPEC_HASHES: Named(COMPARED)}),
        "merkle": Fields({
            **_all_compared(("algorithm", "leaf_formula", "emit_root", "nested_root")),
            "sub_roots": Fields(_all_compared(SUB_ROOT_NAMES)),
            "emit_leaves": OrderedList(Fields(_all_compared(("leaf_sha256", "path")))),
        }),
        "modules": _MODULES_RULE,
    }),
    "attested": Fields({
        **_all_compared(("not_tested_count", "terminal_gate_verdict_hash")),
        "customer_checks": Fields({
            **_all_compared(("schema_id", "sealed_schema_id", "status", "scopes", "totals", "tests_absent_reason")),
            "tests": Fields(_all_compared(PRE_NDA_TEST_KEYS), nullable=True),
        }),
        "modules": KeyedList("module", Fields(_all_compared(("module", "status")))),
        "platform_verdict": Fields(_all_compared((
            "all_gates_passed", "outcome", "terminal_success", "uts_disposition", "uts_not_run_reason",
        ))),
    }),
}
#: The baseline is the input the gate verdict depends on, not a result: it
#: decides whether the verdicts are compared and is not compared itself.
BASELINE_EXCLUDED = Excluded(
    "the input the regression gate ruled against: terminal_gate_verdict_hash is compared only when "
    "both documents state the same baseline digest"
)
#: The digest of the run's own build inputs record, which names its job.
BUILD_INPUTS_EXCLUDED = Excluded(
    "the digest of this run's build inputs record, which names this run's job: it differs between "
    "every two runs; the shipped verifier re-hashes the record and checks it states this document's "
    "runtime key and baseline"
)
#: The identity of a delivered ``/3`` and of a published ``/4``: the emitted
#: modules are in order, the language and the runtime key compared whole.
_IDENTITY_V4_RULE = Fields({
    **_all_compared(IDENTITY_LINKS_V3), RUNTIME_KEY: COMPARED, SERVICE_SPEC_HASHES: Named(COMPARED),
    TARGET_LANGUAGE: COMPARED, EMITTED_MODULES: OrderedList(COMPARED),
})
#: Why two verdicts ruled against different baselines are not compared.
DIFFERENT_BASELINES = "not comparable: the builds ruled against different baselines"
_DELIVERED_ATTESTATION_V3_RULES: "dict[str, FieldRule]" = {
    **_DELIVERED_ATTESTATION_RULES,
    "reproducible": Fields({
        **_DELIVERED_ATTESTATION_RULES["reproducible"].fields,
        "identity": _IDENTITY_V4_RULE,
    }),
    "attested": Fields({
        **_DELIVERED_ATTESTATION_RULES["attested"].fields,
        REGRESSION_BASELINE: BASELINE_EXCLUDED,
        BUILD_INPUTS_DIGEST: BUILD_INPUTS_EXCLUDED,
    }),
}
_ATTESTATION_V4_RULES: "dict[str, FieldRule]" = {
    **_ATTESTATION_V3_RULES,
    "identity": _IDENTITY_V4_RULE,
    REGRESSION_BASELINE: BASELINE_EXCLUDED,
}
#: The build fingerprints published before documents named their schema.
#: The two runs of one specification under ``fingerprints/`` differ in the
#: fields excluded here, and in no other.
UNVERSIONED_FINGERPRINT = "build fingerprint (no schema named)"
_UNVERSIONED_FINGERPRINT_RULES: "dict[str, FieldRule]" = {
    **_all_compared((
        "build_id", "build_identity_fingerprint", "code_bundle_hash", "compiler_version", "deterministic",
        "deterministic_build_id", "deterministic_seed", "fingerprint", "gate_results_hash",
        "ir_semantic_hash", "ir_structural_hash", "llm_calls", "merkle_root", "model_config_hash",
        "module_id", "pipeline_version", "platform_build_id", "provenance_attestable",
        "provenance_complete", "provenance_hash_method", "schema_version", "security_arc_hash",
        "service_name", "source_map_hash", "spec_hash", "spec_name", "total_llm_calls",
    )),
    "build_timestamp": _RUN_TIME,
    "created_at": _RUN_TIME,
    "run_id": _RUN_ID,
    "compile_attempt_id": _RUN_ID,
    "compiler_run_id": _RUN_ID,
    "build_identity": Fields({
        **_all_compared((
            "build_id", "build_seq", "fingerprint", "learning_enabled", "parent_build_seq",
            "platform_id", "platform_id_source", "resolution_method",
        )),
        "resolved_at": _RUN_TIME,
    }),
    "convergence": Fields(_all_compared((
        "builds_analyzed", "convergence_score", "convergence_trend", "defect_rate", "gates_skipped_count",
        "insufficient_builds", "issue_density", "regression_detected", "total_gates_executed",
        "trend_confidence",
    ))),
    "determinism": Fields(_all_compared(("deterministic",))),
    "dmx_build_identity": Fields({
        **_all_compared(("artifact_family", "platform_build_id", "schema")),
        "compile_attempt_id": _RUN_ID,
        "compiler_run_id": _RUN_ID,
        "scope": Fields(_all_compared(("module_id", "type"))),
    }),
    "git": Fields(_all_compared(("commit_date", "commit_sha", "dirty"))),
    "ir_hashes": Fields(_all_compared(("semantic_hash", "spec_hash", "structural_hash"))),
    "logging_policy": Fields(_all_compared((
        "format_provider", "log_crud_success", "propagate_actor_id", "propagate_correlation_id",
        "redact_sensitive_fields", "sanitize_db_errors", "sensitive_patterns_count", "structured",
    ))),
    "pass_run_ledger": Fields(_all_compared((
        "blocked", "digest_hash", "executed", "failed", "skipped", "skipped_dedup", "total",
    ))),
}
@dataclass(frozen=True)
class ComparisonTable:
    """How two documents of one schema are compared.

    ``rules`` classes every field. ``reproducible`` names the top-level
    fields of the reproducible block: they alone decide whether two builds
    are deterministic. ``attested`` names the fields the run attests, which
    may depend on the build's history. ``inputs`` are the identity inputs two
    builds must share to be a determinism pair at all. ``baseline`` is the
    path of the digest of the regression baseline, when the schema states
    one, and ``verdict`` the path of the gate verdict it rules: the verdict is
    compared only when both digests are equal.
    """

    rules: Fields
    reproducible: "frozenset[str]" = frozenset()
    attested: "frozenset[str]" = frozenset()
    inputs: "tuple[tuple[str, ...], ...]" = ()
    baseline: "tuple[str, ...]" = ()
    verdict: "tuple[str, ...]" = ()


_PUBLISHED_REPRODUCIBLE = frozenset({"identity", "merkle", "modules", "reproducible_sha256"})
_PUBLISHED_ATTESTED = frozenset({"determinism", "terminal_gate_verdict_hash", "not_tested_count"})
_PUBLISHED_ATTESTED_V2 = _PUBLISHED_ATTESTED | {"run_by", "seal_class"}
_SPEC_INPUTS_V1: "tuple[tuple[str, ...], ...]" = (
    ("identity", "compiler_toolchain_hash"), ("identity", "spec_hash"), ("identity", "platform_spec_hash"),
)
_SPEC_INPUTS_V3: "tuple[tuple[str, ...], ...]" = (
    ("identity", "compiler_toolchain_hash"), ("identity", "platform_spec_hash"), ("identity", SERVICE_SPEC_HASHES),
)
_DELIVERED_REPRODUCIBLE = frozenset({"reproducible", "reproducible_sha256"})
_DELIVERED_ATTESTED = frozenset({"attested"})
_DELIVERED_INPUTS: "tuple[tuple[str, ...], ...]" = tuple(("reproducible", *path) for path in _SPEC_INPUTS_V3)
#: The comparison table of each kind of document this verifier compares.
COMPARISON_TABLES: "Mapping[str, ComparisonTable]" = {
    ATTESTATION_SCHEMA_V1: ComparisonTable(
        Fields(_ATTESTATION_V1_RULES), _PUBLISHED_REPRODUCIBLE, _PUBLISHED_ATTESTED, _SPEC_INPUTS_V1,
    ),
    ATTESTATION_SCHEMA_V2: ComparisonTable(
        Fields(_ATTESTATION_V2_RULES), _PUBLISHED_REPRODUCIBLE, _PUBLISHED_ATTESTED_V2, _SPEC_INPUTS_V1,
    ),
    ATTESTATION_SCHEMA_V3: ComparisonTable(
        Fields(_ATTESTATION_V3_RULES), _PUBLISHED_REPRODUCIBLE, _PUBLISHED_ATTESTED_V2, _SPEC_INPUTS_V3,
    ),
    ATTESTATION_SCHEMA_V4: ComparisonTable(
        Fields(_ATTESTATION_V4_RULES), _PUBLISHED_REPRODUCIBLE, _PUBLISHED_ATTESTED_V2 | {REGRESSION_BASELINE},
        (("identity", RUNTIME_KEY), *_SPEC_INPUTS_V3), (REGRESSION_BASELINE, "digest"),
        ("terminal_gate_verdict_hash",),
    ),
    PUBLISHED_FINGERPRINT_SCHEMA_V2: ComparisonTable(
        Fields(_PUBLISHED_FINGERPRINT_V2_RULES), inputs=(("spec_hash",),),
    ),
    DELIVERED_ATTESTATION_SCHEMA: ComparisonTable(
        Fields(_DELIVERED_ATTESTATION_RULES), _DELIVERED_REPRODUCIBLE, _DELIVERED_ATTESTED, _DELIVERED_INPUTS,
    ),
    DELIVERED_ATTESTATION_SCHEMA_V3: ComparisonTable(
        Fields(_DELIVERED_ATTESTATION_V3_RULES), _DELIVERED_REPRODUCIBLE, _DELIVERED_ATTESTED,
        (("reproducible", "identity", RUNTIME_KEY), *_DELIVERED_INPUTS),
        ("attested", REGRESSION_BASELINE, "digest"), ("attested", "terminal_gate_verdict_hash"),
    ),
    UNVERSIONED_FINGERPRINT: ComparisonTable(
        Fields(_UNVERSIONED_FINGERPRINT_RULES), inputs=(("spec_hash",), ("compiler_version",)),
    ),
}
UPDATE_THE_VERIFIER = "update the verifier"


class ComparisonRefused(ValueError):
    """The two documents cannot be compared field by field: a schema has no
    table here, or the two are of different schemas."""


def comparison_schema(payload: dict) -> str:
    """The kind of document whose table compares ``payload``: the schema it
    names, or the unversioned build fingerprint when it names none. A schema
    with no table is refused, never compared in part."""
    if "schema" not in payload:
        return UNVERSIONED_FINGERPRINT
    schema = payload["schema"]
    if isinstance(schema, str) and schema != UNVERSIONED_FINGERPRINT and schema in COMPARISON_TABLES:
        return schema
    raise ComparisonRefused(f"schema {schema!r} has no comparison table in this verifier: {UPDATE_THE_VERIFIER}")


@dataclass
class Comparison:
    """What comparing two documents found: how many values were compared and
    were identical, every difference by path, and every excluded field either
    document carries, with its reason."""

    schema: str
    jobs: "tuple[str, str]" = ("", "")
    reproducible_keys: "frozenset[str]" = frozenset()
    attested_keys: "frozenset[str]" = frozenset()
    #: Whether the schema states a regression baseline, and whether the two
    #: documents state the same one (equal digests).
    states_baseline: bool = False
    same_baseline: bool = False
    compared: int = 0
    identical: int = 0
    reproducible_compared: int = 0
    differences: "list[str]" = field(default_factory=list)
    #: The top-level field of each difference, in the same order.
    difference_keys: "list[str]" = field(default_factory=list)
    excluded: "dict[str, str]" = field(default_factory=dict)

    def differ(self, path: str, text: str) -> None:
        self.differences.append(text)
        self.difference_keys.append(_top_key(path))

    def tally(self, path: str, same: bool) -> None:
        self.compared += 1
        self.identical += same
        if _top_key(path) in self.reproducible_keys:
            self.reproducible_compared += 1

    @property
    def passed(self) -> bool:
        return self.compared > 0 and not self.differences

    @property
    def reproducible_identical(self) -> bool:
        """Whether the reproducible block, which alone decides determinism,
        compared identical (and was compared at all)."""
        return self.reproducible_compared > 0 and not any(
            key in self.reproducible_keys for key in self.difference_keys
        )

    @property
    def only_attested_differ(self) -> bool:
        return bool(self.differences) and all(key in self.attested_keys for key in self.difference_keys)


def _top_key(path: str) -> str:
    return re.split(r"[.\[]", path, maxsplit=1)[0]


class _Absent:
    """The value of a field a document does not carry."""


_ABSENT = _Absent()


def _shown(value: object) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= 40 else text[:37] + "..."


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _keyed(items: list, key: str, path: str, which: str, out: Comparison) -> "dict[str, object] | None":
    """The items of a keyed list by their key, or ``None`` (a difference is
    recorded) when an item is not an object with a unique string key."""
    by_key: "dict[str, object]" = {}
    for index, item in enumerate(items):
        name = item.get(key) if isinstance(item, dict) else None
        if not isinstance(name, str) or name in by_key:
            out.differ(path, f"{path}[{index}] in the {which} document: is not an item with a unique {key}")
            return None
        by_key[name] = item
    return by_key


#: The directory a run names by its job: ``specification/<job_id>/<module>``.
JOB_SCOPED_DIRECTORY = "specification"


def _job_scoped(items: object, job: str, path: str, which: str, out: Comparison) -> "dict[str, int] | None":
    """How many times each path is listed, the run's own job read as the
    placeholder; ``None`` (a difference is recorded) when the list is not of
    strings or a path already holds the placeholder."""
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        out.differ(path, f"{path}: is not a list of paths in the {which} document")
        return None
    is_job = _JOB_ID.fullmatch(job) is not None
    counts: "dict[str, int]" = {}
    for item in items:
        if JOB_PLACEHOLDER in item:
            out.differ(path, f"{path}: {item!r} in the {which} document holds {JOB_PLACEHOLDER!r}")
            return None
        segments = item.split("/")
        if is_job and len(segments) == 3 and segments[0] == JOB_SCOPED_DIRECTORY and segments[1] == job:
            segments[1] = JOB_PLACEHOLDER
        key = "/".join(segments)
        counts[key] = counts.get(key, 0) + 1
    return counts


def _walk(rule: FieldRule, first: object, second: object, path: str, out: Comparison) -> None:
    if isinstance(rule, Excluded):
        out.excluded[path] = rule.reason
        return
    if first is _ABSENT or second is _ABSENT:
        where = "first" if second is _ABSENT else "second"
        out.differ(path, f"{path}: recorded only in the {where} document")
        return
    if isinstance(rule, JobScopedPaths):
        scoped_first = _job_scoped(first, out.jobs[0], path, "first", out)
        scoped_second = _job_scoped(second, out.jobs[1], path, "second", out)
        if scoped_first is None or scoped_second is None:
            return
        for item in sorted(set(scoped_first) | set(scoped_second)):
            times_first, times_second = scoped_first.get(item, 0), scoped_second.get(item, 0)
            out.tally(path, times_first == times_second)
            if times_first == times_second:
                continue
            if not times_second or not times_first:
                where = "first" if times_first else "second"
                out.differ(path, f"{path}: {item!r} recorded only in the {where} document")
            else:
                out.differ(path, f"{path}: {item!r} listed {times_first} vs {times_second} times")
        return
    container = dict if isinstance(rule, (Fields, Named)) else list if isinstance(rule, (KeyedList, OrderedList)) else None
    walk_first = container is not None and isinstance(first, container)
    walk_second = container is not None and isinstance(second, container)
    if walk_first != walk_second:
        out.differ(path, f"{path}: DIFFERENT ({_shown(first)} vs {_shown(second)})")
        return
    if not walk_first:
        same = _canonical(first) == _canonical(second)
        out.tally(path, same)
        if not same:
            out.differ(path, f"{path}: DIFFERENT ({_shown(first)} vs {_shown(second)})")
        return
    if isinstance(rule, Fields):
        for key in sorted(set(first) | set(second)):
            sub = f"{path}.{key}" if path else key
            if key not in rule.fields:
                out.differ(sub, f"{sub}: not in this verifier's table for {out.schema}: {UPDATE_THE_VERIFIER}")
                continue
            _walk(rule.fields[key], first.get(key, _ABSENT), second.get(key, _ABSENT), sub, out)
    elif isinstance(rule, Named):
        for key in sorted(set(first) | set(second)):
            _walk(rule.value, first.get(key, _ABSENT), second.get(key, _ABSENT), f"{path}.{key}", out)
    elif isinstance(rule, KeyedList):
        keyed_first = _keyed(first, rule.key, path, "first", out)
        keyed_second = _keyed(second, rule.key, path, "second", out)
        if keyed_first is None or keyed_second is None:
            return
        for key in sorted(set(keyed_first) | set(keyed_second)):
            _walk(rule.item, keyed_first.get(key, _ABSENT), keyed_second.get(key, _ABSENT), f"{path}[{key}]", out)
    elif isinstance(rule, OrderedList):
        if len(first) != len(second):
            out.differ(path, f"{path}: {len(first)} items vs {len(second)}")
        for index in range(max(len(first), len(second))):
            _walk(
                rule.item,
                first[index] if index < len(first) else _ABSENT,
                second[index] if index < len(second) else _ABSENT,
                f"{path}[{index}]",
                out,
            )


def _at(document: object, path: "tuple[str, ...]") -> object:
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return _ABSENT
        document = document[key]
    return document


def _same_input(first: object, second: object) -> bool:
    if first is _ABSENT or second is _ABSENT:
        return first is second
    return _canonical(first) == _canonical(second)


def _with_rule(rules: Fields, path: "tuple[str, ...]", rule: "FieldRule") -> Fields:
    """``rules`` with the field at ``path`` ruled by ``rule``."""
    head, rest = path[0], path[1:]
    inner = rules.fields[head]
    if not rest:
        return replace(rules, fields={**rules.fields, head: rule})
    if not isinstance(inner, Fields):
        raise ComparisonRefused(f"the comparison table does not rule {'.'.join(path)}: {UPDATE_THE_VERIFIER}")
    return replace(rules, fields={**rules.fields, head: _with_rule(inner, rest, rule)})


def compare_fingerprints(fp1: dict, fp2: dict) -> Comparison:
    """Compare two signed documents by the table of their schema.

    Two documents of different schemas, a schema with no table, or two
    builds whose identity inputs differ (they are not a determinism pair,
    and every differing input is named) are refused. Otherwise every field
    the table compares is compared at any depth, lists included; a field
    recorded by one document only fails; a field the table does not name
    fails; comparing nothing fails. The gate verdict is compared only when
    the two documents state the same regression baseline (equal digests):
    otherwise it is not comparable, and is named so. Different baselines do
    not stop two builds being a determinism pair.
    """
    first, second = comparison_schema(fp1), comparison_schema(fp2)
    if first != second:
        raise ComparisonRefused(
            f"the two documents are of different schemas ({first}, {second}): they record different things"
        )
    table = COMPARISON_TABLES[first]
    differing = [".".join(path) for path in table.inputs if not _same_input(_at(fp1, path), _at(fp2, path))]
    if differing:
        raise ComparisonRefused("not a determinism pair: " + "; ".join(f"{path} differs" for path in differing))
    rules = table.rules
    digests = (_at(fp1, table.baseline), _at(fp2, table.baseline)) if table.baseline else (None, None)
    same_baseline = isinstance(digests[0], str) and digests[0] == digests[1]
    if table.baseline and not same_baseline:
        rules = _with_rule(rules, table.verdict, Excluded(DIFFERENT_BASELINES))
    jobs = tuple(job if isinstance(job, str) else "" for job in (fp1.get("job_id"), fp2.get("job_id")))
    out = Comparison(
        schema=first, jobs=(jobs[0], jobs[1]), reproducible_keys=table.reproducible,
        attested_keys=table.attested, states_baseline=bool(table.baseline), same_baseline=same_baseline,
    )
    _walk(rules, fp1, fp2, "", out)
    return out



# ---------------------------------------------------------------------------
# One build bound end to end: the fingerprint attestation delivered in the
# build's download, the platform seal that signs its digest, and the published
# attestation. All three name the attestation by the SHA-256 of the delivered
# file's bytes.
# ---------------------------------------------------------------------------

#: The delivered attestation format before a seal could bind one: it states
#: no platform verdict, so who ran the build's tests cannot be read from it.
DELIVERED_ATTESTATION_SCHEMA_V1 = "fingerprint-attestation/1"
#: The seal statements whose services state their fingerprint attestation.
SEAL_STATEMENT_SCHEMAS = (
    "seal-statement/2", "seal-statement/3", "seal-statement/4", "seal-statement/5", "seal-statement/6",
    *SEAL_STATEMENTS_WITH_BASIS,
)
SEAL_FILES = ("seal-statement.json", "seal-statement.sig.b64", "seal-public-key.pem")


#: Why a binding check failed, one class per failure (contract §5 item 11):
#: what ``--verdict-json`` reports, so two verifiers are compared by verdict
#: and class, never by wording.
REASON_CLASSES = frozenset({
    "signature", "key", "unknown_version", "statement_version", "basis_measurer", "mixture", "runner",
    "qa_run_binding", "proofs", "grade_floor", "not_judged", "evidence_tampered", "evidence_refused",
    "attestation_digest", "attestation_identity", "published_deferred", "evidence_absent",
})


@dataclass(frozen=True)
class Failure:
    """One failed check: what is printed after ``[FAIL]``, and its class."""

    text: str
    reason_class: str

    def __post_init__(self) -> None:
        if self.reason_class not in REASON_CLASSES:
            raise ValueError(f"{self.reason_class!r} is not a reason class")

    def under(self, prefix: str) -> "Failure":
        """The same failure, its text after ``prefix``."""
        return Failure(prefix + self.text, self.reason_class)


class BindingRefused(ValueError):
    """The delivered attestation, the seal and the published attestation do
    not name one build; ``reason_class`` says why (:data:`REASON_CLASSES`)."""

    def __init__(self, text: str, reason_class: str) -> None:
        super().__init__(text)
        self.failure = Failure(text, reason_class)


def _bare(digest: object) -> object:
    return digest.removeprefix("sha256:") if isinstance(digest, str) else digest


def _sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def reproducible_sha256(block: object) -> str:
    """The digest of an attestation's reproducible block: its JSON with sorted
    keys and no whitespace, UTF-8."""
    canonical = json.dumps(block, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return _sha256_prefixed(canonical.encode("utf-8"))


def read_seal(bundle: Path, keys: list[dict], accept: str = PRODUCTION) -> tuple[dict, list[str]]:
    """The seal statement of a seal verification bundle once its signature
    verifies, and the lines to report (:func:`read_signed_seal`)."""
    statement, lines, _ = read_signed_seal(bundle, keys, accept)
    return statement, lines


#: The texts every statement this verifier reads states, whatever its version.
_STATEMENT_TEXTS = ("seal_hash", "sealed_at")
_PLATFORM_TEXTS = ("spec_hash",)
_SERVICE_TEXTS = ("name", "spec_hash", "merkle_root", "build_fingerprint")
_SERVICE_EVIDENCE_TEXTS = ("key_id", "verify_key", "content_hash", "signature")


def _not_text(where: str, document: object, fields: tuple[str, ...]) -> str | None:
    """The first of ``fields`` that ``document`` does not state as text."""
    if not isinstance(document, dict):
        return f"the seal statement does not state {where}"
    for field in fields:
        if not isinstance(document.get(field), str) or not document[field]:
            return f"{where} in the seal statement does not state its {field} as text"
    return None


_SEALED_ATTESTATION_FIELDS = frozenset({"document_sha256", "reproducible_sha256"})
_SHA256_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def _sealed_attestation_holds(sealed: object) -> bool:
    """Whether a service states its attestation's two digests, or none."""
    return sealed is None or (
        isinstance(sealed, dict) and set(sealed) == _SEALED_ATTESTATION_FIELDS
        and all(isinstance(digest, str) and _SHA256_DIGEST.fullmatch(digest) for digest in sealed.values())
    )


_HEX_KEY = re.compile(r"[0-9a-fA-F]{64}")


def _raw_key(text: str) -> bytes:
    """The 32 bytes of a key written in exactly its hex or its base64, or
    ``ValueError``."""
    raw = bytes.fromhex(text) if _HEX_KEY.fullmatch(text) else base64.b64decode(text, validate=True)
    if len(raw) != 32:
        raise ValueError("not a 32-byte key")
    return raw


def evidence_signature_findings(statement: dict) -> tuple[list[str], list[Failure]]:
    """The lines and failures of each sealed build's evidence signature: the
    compiler's Ed25519 signature over its evidence content hash, with the key
    the signed statement names."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    lines: list[str] = []
    failures: list[Failure] = []
    for sealed in statement["services"]:
        evidence = sealed["evidence"]
        try:
            Ed25519PublicKey.from_public_bytes(_raw_key(evidence["verify_key"])).verify(
                base64.b64decode(evidence["signature"], validate=True), evidence["content_hash"].encode("utf-8"))
        except (InvalidSignature, ValueError):
            failures.append(Failure(f"{sealed['name']}: its evidence signature does not verify", "signature"))
        else:
            lines.append(f"[OK] {sealed['name']}: evidence signature (key {evidence['key_id']})")
    return lines, failures


def _statement_shape_problem(statement: dict) -> str | None:
    """Why the signed statement is not the shape a seal statement of any
    version has, or ``None``. A signature says who wrote it, not what it
    holds."""
    problem = (_not_text("the seal", statement, _STATEMENT_TEXTS)
               or _not_text("the platform", statement.get("platform"), _PLATFORM_TEXTS))
    if problem is not None:
        return problem
    if not isinstance(statement["platform"].get("verification"), (str, type(None))):
        return "the platform in the seal statement does not state its verification as text"
    services = statement.get("services")
    if not (isinstance(services, list) and services and all(isinstance(sealed, dict) for sealed in services)):
        return "the seal statement does not list its services"
    for sealed in services:
        problem = (_not_text("a service", sealed, _SERVICE_TEXTS)
                   or _not_text("a service's evidence", sealed.get("evidence"), _SERVICE_EVIDENCE_TEXTS))
        if problem is not None:
            return problem
        if "fingerprint_attestation" not in sealed:
            return "a service in the seal statement does not state its fingerprint attestation"
        if not _sealed_attestation_holds(sealed["fingerprint_attestation"]):
            return "a service's fingerprint attestation in the seal statement is not its two sha256 digests, nor null"
        for field in ("verification", "basis"):
            if sealed.get(field) is not None and not isinstance(sealed[field], str):
                return f"the seal statement lists a service that does not state its {field} as text"
        if statement["schema_id"] in SEAL_STATEMENTS_WITH_BASIS and not (
            "proven_not_applicable_count" in sealed and "proof_rows_sha256" in sealed
        ):
            return "the seal statement lists a service that does not state its proofs"
    names = [sealed["name"] for sealed in services]
    builds = [sealed["compilation_id"] for sealed in services if isinstance(sealed.get("compilation_id"), str)]
    if len(set(names)) != len(names) or len(set(builds)) != len(builds):
        return "the seal statement lists one service, or one build, twice"
    return None


def read_signed_seal(bundle: Path, keys: list[dict], accept: str = PRODUCTION) -> tuple[dict, list[str], bytes]:
    """The seal statement of a seal verification bundle, once its signature
    verifies with a published seal-signing key of keys.json, and the lines
    to report. The key inside the bundle proves nothing by itself: it has to
    be the one keys.json publishes for the statement's ``key_id``."""
    missing = [name for name in SEAL_FILES if not (bundle / name).is_file()]
    if missing:
        raise BindingRefused(f"the seal bundle {bundle} lacks {missing}", "signature")
    statement_bytes, signature_text, pem = (read_bounded(bundle / name, SEAL_FILE_MAX_BYTES) for name in SEAL_FILES)
    statement, parsed = _json_of(statement_bytes)
    if not parsed or not isinstance(statement, dict):
        raise BindingRefused("the seal statement is not a JSON object", "signature")
    try:
        signature = _b64(signature_text.strip().decode("ascii"), "seal signature")
    except ValueError as exc:
        raise BindingRefused(f"seal: {exc}", "signature") from exc
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise BindingRefused("the 'cryptography' package is required (pip install cryptography)", "signature") from exc
    try:
        pem_key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise BindingRefused(f"seal: seal-public-key.pem is not a public key: {exc}", "key") from exc
    if not isinstance(pem_key, Ed25519PublicKey):
        raise BindingRefused("seal-public-key.pem is not an Ed25519 key", "key")
    raw = pem_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_id = statement.get("key_id")
    try:
        entry = published_key(
            keys, key_id, base64.b64encode(raw).decode("ascii"), "seal-signing", "seals",
            statement.get("sealed_at"), "sealed",
        )
    except ValueError as exc:
        raise BindingRefused(f"seal: {exc}", "key") from exc
    try:
        pem_key.verify(signature, statement_bytes)
    except InvalidSignature as exc:
        raise BindingRefused(f"seal: the statement's signature is INVALID for key {key_id!r}", "signature") from exc
    refusal = class_refusal(entry, key_id, accept, "seal")
    if refusal is not None:
        raise BindingRefused(f"seal: {refusal}", "key")
    version = statement.get("schema_id")
    if not isinstance(version, str) or version not in SEAL_STATEMENT_SCHEMAS:
        raise BindingRefused("the seal statement is not one that states its builds' attestations", "unknown_version")
    problem = _statement_shape_problem(statement)
    if problem is not None:
        raise BindingRefused(problem, "statement_version")
    lines = [
        f"[OK] seal: {statement['schema_id']}, key {key_id!r} ({entry.get('class')}), "
        f"sealed {statement.get('sealed_at')}"
    ]
    if accept != PRODUCTION:
        lines.append(f"[NOTE] seal: {key_id!r} is a {accept!r} key, NOT a production key")
    return statement, lines, statement_bytes


def _delivered(path: Path, data: bytes) -> dict:
    """The attestation ``data``, the bytes of ``path``, holds."""
    document, parsed = _json_of(data)
    if parsed and isinstance(document, dict) and document.get("schema") == DELIVERED_ATTESTATION_SCHEMA_V1:
        raise BindingRefused(
            f"{path} is not a {DELIVERED_ATTESTATION_SCHEMA} document: this build's attestation predates the "
            "format a seal can bind; compile again and seal again to verify offline",
            "attestation_identity",
        )
    if not parsed or not isinstance(document, dict) or document.get("schema") not in DELIVERED_ATTESTATION_SCHEMAS:
        raise BindingRefused(
            f"{path} is not a {' or '.join(DELIVERED_ATTESTATION_SCHEMAS)} document", "attestation_identity",
        )
    reproducible = document.get("reproducible")
    identity = reproducible.get("identity") if isinstance(reproducible, dict) else None
    if not isinstance(identity, dict) or not isinstance(identity.get(SERVICE_SPEC_HASHES), dict):
        raise BindingRefused(f"{path} states no spec identity", "attestation_identity")
    if reproducible_sha256(reproducible) != document.get("reproducible_sha256"):
        raise BindingRefused(f"{path}: reproducible_sha256 is not the digest of its reproducible block", "attestation_digest")
    return document


# ---------------------------------------------------------------------------
# A delivered attestation's own signature. The build signs the document it
# delivers: the SHA-256 of its JSON (keys sorted, the default separators,
# ASCII) with every ``signature`` object, every field that names when or in
# which run it was made, and every section that records the build's history
# removed at any depth; the Ed25519 signature is over that digest written in
# hex. The signing key must be a published ``evidence-signing`` key.
# ---------------------------------------------------------------------------

#: The fields removed, at any depth, before a delivered attestation is signed:
#: when and in which run it was made.
SIGNING_VOLATILE_KEYS = frozenset({
    "build_id", "build_timestamp", "completed_at", "created_at", "finished_at", "generated_at",
    "published_at", "run_at", "run_id", "seal_timestamp", "sealed_at", "signed_at", "spec_fingerprint",
    "started_at", "time_range_end", "time_range_start", "timestamp", "updated_at",
})
#: The sections removed, at any depth, before it is signed: the build's history.
SIGNING_HISTORY_SECTIONS = frozenset({
    "convergence_metrics", "convergence_curve", "convergence_narrative", "convergence_proof",
    "learning_impact", "learning_snapshot", "build_identity",
})
DELIVERED_SIGNATURE_ALGORITHM = "ed25519"


def signing_view(value: object) -> object:
    """What a delivered attestation's signature covers (see above)."""
    if isinstance(value, dict):
        return {
            key: signing_view(item) for key, item in value.items()
            if key != "signature" and key not in SIGNING_VOLATILE_KEYS and key not in SIGNING_HISTORY_SECTIONS
        }
    if isinstance(value, list):
        return [signing_view(item) for item in value]
    return value


def signed_content_hash(document: dict) -> str:
    """The hex SHA-256 a delivered attestation's signature is over."""
    return hashlib.sha256(json.dumps(signing_view(document), sort_keys=True).encode("utf-8")).hexdigest()


def shape_problems(rule: "FieldRule", value: object, path: str) -> list[str]:
    """Where ``value`` is not of the form the comparison table gives it: an
    object with exactly the fields named (null only where it may be null),
    a list where a list goes, and paths where paths go."""
    where = path or "the document"
    if isinstance(rule, Fields):
        if value is None and rule.nullable:
            return []
        if not isinstance(value, dict):
            return [f"{where}: is not an object"]
        problems = []
        missing = sorted(set(rule.fields) - set(value))
        undeclared = sorted(set(value) - set(rule.fields))
        if missing:
            problems.append(f"{where}: lacks {missing}")
        if undeclared:
            problems.append(f"{where}: carries undeclared keys {undeclared}")
        for key in sorted(set(rule.fields) & set(value)):
            problems += shape_problems(rule.fields[key], value[key], f"{path}.{key}".lstrip("."))
        return problems
    if isinstance(rule, Named):
        if not isinstance(value, dict):
            return [f"{where}: is not an object"]
        return [problem for key in sorted(value) for problem in shape_problems(rule.value, value[key], f"{path}.{key}")]
    if isinstance(rule, (KeyedList, OrderedList)):
        if not isinstance(value, list):
            return [f"{where}: is not a list"]
        return [problem for index, item in enumerate(value) for problem in shape_problems(rule.item, item, f"{path}[{index}]")]
    if isinstance(rule, JobScopedPaths):
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            return [f"{where}: is not a list of paths"]
    return []


def is_delivered_attestation(payload: object) -> bool:
    return isinstance(payload, dict) and payload.get("schema") in DELIVERED_ATTESTATION_SCHEMAS


def delivered_v3_value_problems(document: dict) -> list[str]:
    """The values of a delivered ``/3`` the comparison table does not check,
    because they are excluded or compared whole: the identity's values, the
    emitted modules against the emission rows, the baseline and the digest of
    the build inputs record. Run on a document whose keys are its schema's."""
    problems = []
    identity = document["reproducible"]["identity"]
    checks = (
        (_V4_IDENTITY, identity, "reproducible.identity"),
        (_REGRESSION_BASELINE, document["attested"][REGRESSION_BASELINE], f"attested.{REGRESSION_BASELINE}"),
        (_pattern(_SHA256_PREFIXED), document["attested"][BUILD_INPUTS_DIGEST], f"attested.{BUILD_INPUTS_DIGEST}"),
    )
    for check, value, where in checks:
        try:
            check(value, where)
        except AttestationRefused as exc:
            problems.append(str(exc))
    if not problems:
        problem = emitted_modules_problem(identity, document["reproducible"]["modules"], "reproducible.identity")
        if problem is not None:
            problems.append(problem)
    return problems


def check_delivered_attestation(document: dict, keys: list[dict], accept: str = PRODUCTION) -> tuple[bool, str]:
    """Whether a delivered attestation is exactly its schema, unchanged since
    it was made and signed by a published DevMatrix key, and the line that
    says so; an unsigned one is said to be unsigned, never verified."""
    schema = document["schema"]
    unsigned = "signature" not in document
    problems = shape_problems(COMPARISON_TABLES[schema].rules, document, "")
    if unsigned:
        problems = [problem for problem in problems if problem != "the document: lacks ['signature']"]
    if schema == DELIVERED_ATTESTATION_SCHEMA_V3 and not problems:
        problems += delivered_v3_value_problems(document)
    if problems:
        shown = "; ".join(problems[:5]) + (f"; and {len(problems) - 5} more" if len(problems) > 5 else "")
        return False, f"{schema} is not exactly its schema: {shown}"
    if reproducible_sha256(document["reproducible"]) != document["reproducible_sha256"]:
        return False, f"{schema}: reproducible_sha256 is not the digest of its reproducible block: changed after it was made"
    if unsigned:
        return False, f"{schema} is UNSIGNED: nothing says DevMatrix made it"
    signature = document["signature"]
    if signature.get("algorithm") != DELIVERED_SIGNATURE_ALGORITHM:
        return False, f"{schema}: signed with {signature.get('algorithm')!r}, not {DELIVERED_SIGNATURE_ALGORITHM}"
    content_hash = signed_content_hash(document)
    if signature.get("content_hash") != content_hash:
        return False, f"{schema} CHANGED AFTER SIGNING: its content is not the content its signature names"
    key_id = signature.get("key_id")
    try:
        raw_key = bytes.fromhex(signature["verify_key"]) if isinstance(signature.get("verify_key"), str) else b""
    except ValueError:
        raw_key = b""
    if len(raw_key) != 32:
        return False, f"{schema}: its verify_key is not an Ed25519 public key in hex"
    try:
        entry = published_key(
            keys, key_id, base64.b64encode(raw_key).decode("ascii"), "evidence-signing", "evidence",
            signature.get("signed_at"), "signed",
        )
    except ValueError as exc:
        return False, f"{schema}: NOT signed by a published key: {exc}"
    refusal = class_refusal(entry, key_id, accept, "attestation")
    if refusal is not None:
        return False, f"{schema}: {refusal}"
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return False, f"{schema}: the 'cryptography' package is required to check its signature"
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(
            _b64(signature.get("signature"), "signature"), content_hash.encode("utf-8"),
        )
    except (InvalidSignature, ValueError):
        return False, f"{schema}: the signature is INVALID for key {key_id!r}"
    return True, f"{schema}, Ed25519, key {key_id!r} ({entry.get('class')}), signed {signature.get('signed_at')}"


#: Who measured a sealed build, as the seal statement states it from
#: seal-statement/3 on (``verification``), and who ran its tests then.
RUN_BY_OF_MEASURER = {"devmatrix": "devmatrix", "self_attested": "client"}
#: The seal statement that states no measurer.
SEAL_STATEMENT_WITHOUT_MEASURER = "seal-statement/2"
#: The test dispositions of a delivered platform verdict that DevMatrix ran;
#: tests not run because the client runs them carry ``RUN_BY_CLIENT_CAUSE``.
RAN_BY_DEVMATRIX = frozenset({"PASSED", "FAILED", "PARTIAL", "INCOMPLETE"})
TESTS_NOT_RUN = "NOT_RUN"
RUN_BY_CLIENT_CAUSE = "runtime_phase_run_by_client"
#: The runner of a build delivered with its tests deferred to a QA run
#: (``DEFERRED_TO_QA_RUN_CAUSE``).
DEFERRED_RUN_BY = "deferred"
#: Who may have run a sealed build's tests, as its delivered attestation
#: states it, for each basis a seal-statement/7 grade rests on. A build whose
#: tests were deferred to a QA run rests on that run, or on the client's own
#: run when no QA run completed.
DELIVERED_RUN_BY_OF_BASIS = {
    "compile": frozenset({"devmatrix"}),
    "qa_run": frozenset({DEFERRED_RUN_BY}),
    "client_run": frozenset({"client", DEFERRED_RUN_BY}),
}


def _tests_of(run_by: str) -> str:
    """How the tests of a build are said to have run, by its runner."""
    if run_by == DEFERRED_RUN_BY:
        return "deferred to a QA run"
    return f"run by {run_by}"


def _field(value: object, key: str) -> object:
    return value.get(key) if isinstance(value, dict) else None


def delivered_run_by(document: dict) -> str:
    """Who ran the build's tests, read from the delivered attestation's
    platform verdict: DevMatrix when it ran them, the client when they were
    not run because the client runs them, and ``deferred`` when they were not
    run because they were deferred to a QA run. Anything else is
    refused: tests run by nobody are never said to be tested."""
    verdict = _field(_field(document, "attested"), "platform_verdict")
    disposition = _field(verdict, "uts_disposition")
    if disposition == TESTS_NOT_RUN and _field(verdict, "uts_not_run_reason") == RUN_BY_CLIENT_CAUSE:
        return "client"
    if disposition == TESTS_NOT_RUN and _field(verdict, "uts_not_run_reason") == DEFERRED_TO_QA_RUN_CAUSE:
        return DEFERRED_RUN_BY
    if isinstance(disposition, str) and disposition in RAN_BY_DEVMATRIX:
        return "devmatrix"
    raise BindingRefused("the delivered attestation's platform verdict does not state who ran the tests", "runner")


def project_published(document: dict, data: bytes) -> dict:
    """The published attestation DevMatrix publishes for ``document``, a
    delivered fingerprint attestation read from the bytes ``data``: the same
    fields from the same places, with the seal class that goes with who ran
    the tests, and the digest of the delivered bytes themselves. A field the
    file does not carry is projected as ``None``, so it can never equal a
    stated one."""
    reproducible = _field(document, "reproducible")
    attested = _field(document, "attested")
    merkle = _field(reproducible, "merkle")
    coverage = _field(document, "coverage")
    leaves = _field(merkle, "emit_leaves")
    modules = _field(reproducible, "modules")
    determinism = _field(attested, "modules")
    run_by = delivered_run_by(document)
    if run_by not in SEAL_CLASS_OF_RUN_BY:
        raise BindingRefused(
            f"the delivered attestation says its tests were {_tests_of(run_by)}, which no published "
            "attestation version states; bind it to its seal without --published",
            "published_deferred",
        )
    schema = PUBLISHED_SCHEMA_OF_DELIVERED[document["schema"]]
    stated_baseline = (
        {REGRESSION_BASELINE: _field(attested, REGRESSION_BASELINE)} if schema == ATTESTATION_SCHEMA_V4 else {}
    )
    return {
        **stated_baseline,
        "schema": schema,
        "job_id": _field(document, "job_id"),
        "attestation_sha256": _sha256_prefixed(data),
        "reproducible_sha256": _field(document, "reproducible_sha256"),
        "identity": _field(reproducible, "identity"),
        "merkle": {
            "nested_root": _field(merkle, "nested_root"),
            "sub_roots": _field(merkle, "sub_roots"),
            "emit_root": _field(merkle, "emit_root"),
            "emit_leaf_sha256": [_field(row, "leaf_sha256") for row in leaves] if isinstance(leaves, list) else None,
        },
        "modules": [
            {"module": _field(row, "module"), "emission_sha256": _field(row, "emission_sha256")}
            for row in modules
        ] if isinstance(modules, list) else None,
        "determinism": determinism if isinstance(determinism, list) else None,
        "terminal_gate_verdict_hash": _field(attested, "terminal_gate_verdict_hash"),
        "not_tested_count": _field(attested, "not_tested_count"),
        "coverage": {
            "delivered_files": _field(coverage, "delivered_files"),
            "covered": _field(coverage, "covered"),
        },
        "certificate_fingerprint": _field(document, "certificate_fingerprint"),
        "run_by": run_by,
        "seal_class": SEAL_CLASS_OF_RUN_BY[run_by],
    }


def bind_attestation(
    service: str, path: Path, statement: dict, published: dict | None, lines: list[str],
) -> list[Failure]:
    """Bind one service's delivered attestation to the seal and, when given,
    to the published attestation. Every check runs; the lines of those that
    hold are appended to ``lines`` and the ones that do not are returned:

    1. the file's SHA-256 is the ``document_sha256`` the seal signed for the
       service, and ``reproducible_sha256`` is the seal's;
    2. the file names the specs the seal names (its platform spec hash and its
       hash for the service);
    3. who ran the tests, read from the file, is who the seal says measured
       the build (a seal-statement/2 states no measurer, and is refused);
    4. the published attestation is exactly what the file publishes as: every
       field, its digest, identity, runner and seal class included.
    """
    by_name = {s.get("name"): s for s in statement.get("services", []) if isinstance(s, dict)}
    sealed = by_name.get(service)
    if sealed is None:
        return [Failure(f"{service}: no such service in this seal", "attestation_identity")]
    sealed_attestation = sealed.get("fingerprint_attestation")
    if not isinstance(sealed_attestation, dict):
        return [Failure(f"{service}: the seal states no fingerprint attestation for it", "attestation_digest")]
    data = read_bounded(path, DOCUMENT_MAX_BYTES)
    digest = _sha256_prefixed(data)
    lines.append(f"      {service}: delivered attestation {digest}")
    if sealed_attestation.get("document_sha256") != digest:
        return [Failure(
            f"{service}: the delivered attestation is not the sealed one ({sealed_attestation.get('document_sha256')})",
            "attestation_digest",
        )]
    lines.append(f"[OK] {service}: the delivered attestation is the sealed one")
    try:
        document = _delivered(path, data)
    except BindingRefused as refused:
        return [refused.failure.under(f"{service}: ")]
    failures: list[Failure] = []
    if sealed_attestation.get("reproducible_sha256") != document["reproducible_sha256"]:
        failures.append(Failure(
            f"{service}: reproducible_sha256 differs: delivered {document['reproducible_sha256']}, "
            f"sealed {sealed_attestation.get('reproducible_sha256')}",
            "attestation_digest",
        ))
    else:
        lines.append(f"[OK] {service}: reproducible {document['reproducible_sha256']}")
    identity = document["reproducible"]["identity"]
    platform = statement.get("platform")
    spec_pairs = (
        ("platform spec", _bare(identity.get("platform_spec_hash")),
         platform.get("spec_hash") if isinstance(platform, dict) else None),
        ("service spec", identity[SERVICE_SPEC_HASHES].get(service), sealed.get("spec_hash")),
    )
    spec_failures = [
        Failure(f"{service}: the attestation's {what} hash {attested} is not the sealed {sealed_hash}",
                "attestation_identity")
        for what, attested, sealed_hash in spec_pairs
        if attested is None or attested != sealed_hash
    ]
    failures += spec_failures
    if not spec_failures:
        lines.append(f"[OK] {service}: the attestation names the specs the seal names")
    failures += _measurer_failures(service, statement, sealed, document, lines)
    if published is not None:
        failures += _published_failures(service, data, document, published, lines)
    return failures


def _measurer_failures(
    service: str, statement: dict, sealed: dict, document: dict, lines: list[str],
) -> list[Failure]:
    if statement.get("schema_id") == SEAL_STATEMENT_WITHOUT_MEASURER:
        return [Failure(
            f"{service}: the seal is a {SEAL_STATEMENT_WITHOUT_MEASURER}, which does not state who measured "
            "the build, so who ran its tests cannot be checked against it; re-seal the platform (a new seal "
            "is seal-statement/3 or later) and verify the new seal",
            "statement_version",
        )]
    measurer = sealed.get("verification")
    if measurer not in RUN_BY_OF_MEASURER:
        return [Failure(f"{service}: the seal does not state who measured the build", "statement_version")]
    try:
        run_by = delivered_run_by(document)
    except BindingRefused as refused:
        return [refused.failure.under(f"{service}: ")]
    if statement.get("schema_id") in SEAL_STATEMENTS_WITH_BASIS:
        basis = sealed.get("basis")
        allowed = DELIVERED_RUN_BY_OF_BASIS.get(basis, frozenset()) if isinstance(basis, str) else frozenset()
        if run_by not in allowed:
            return [Failure(
                f"{service}: the seal says its grade rests on {basis}, "
                f"but its attestation says the tests were {_tests_of(run_by)}",
                "runner",
            )]
        lines.append(f"[OK] {service}: tests {_tests_of(run_by)}, as the seal states (rests on {basis})")
        return []
    if RUN_BY_OF_MEASURER[measurer] != run_by:
        return [Failure(
            f"{service}: the seal says the build was measured by {measurer}, "
            f"but its attestation says the tests were {_tests_of(run_by)}",
            "runner",
        )]
    lines.append(f"[OK] {service}: tests run by {run_by}, as the seal states (measured by {measurer})")
    return []


def _whole(value: object) -> bool:
    return type(value) is int and 0 <= value <= _MAX_COUNT


def _sealed_at(letter: object, floor: str) -> str:
    """What a verified service was sealed at, in words: the floor, or B
    below it for failed tests outside the security categories alone."""
    if letter in SEALABLE_GRADES:
        return f"sealed at grade {floor} or better"
    return f"sealed at grade {letter} for failed tests outside the security categories, below the grade {floor}"


def _seals_on_failed_tests(grade: object) -> bool:
    """Whether a seal-statement/9 QA run's terminal grade is B only because
    tests failed outside the security categories: its coverage and security
    coverage at A or better, its failures ceiling B (a failed security test
    makes it D). Such a run is sealed at B, its failed tests named."""
    return (isinstance(grade, dict) and grade.get("letter") == "B" and grade.get("decided_by") == "failures"
            and grade.get("failure_ceiling") == "B" and grade.get("coverage_letter") in ("A+", "A")
            and grade.get("security_letter") in (None, "A+", "A"))


def _floor_problem(sealed: dict, version: str) -> Failure | None:
    """Why one service of a seal-statement/5 does not state the grade floor
    it was sealed at and every test that failed, or ``None``: the floor is
    ``SEAL_FLOOR``, the grade (DevMatrix's, or the client's when the client
    ran the tests) is at it or above, and the failed tests are names, each
    once and in order; a build the client tested names exactly the tests
    that did not pass. From seal-statement/9 a service a QA run graded B only
    for failed tests outside the security categories is sealed at that B
    (``_seals_on_failed_tests``)."""
    if sealed.get("seal_floor") != SEAL_FLOOR:
        return Failure(f"does not state that it was sealed at grade {SEAL_FLOOR} or better", "statement_version")
    failed = sealed.get("failed_tests")
    if version in STATEMENTS_WITH_TEST_IDS:
        kinds = ("suite",) if sealed.get("verification") == "self_attested" else ("uts",)
        problem = _test_refs_problem(failed, kinds)
        if problem is not None:
            return Failure(f"its failed tests {problem}", "statement_version")
    elif not isinstance(failed, list) or not all(isinstance(name, str) and name for name in failed):
        return Failure("its failed tests are not names", "statement_version")
    elif failed != sorted(set(failed)):
        return Failure("its failed tests are not each named once, in order", "statement_version")
    if sealed["verification"] == "devmatrix":
        letter = sealed["grade"]
    else:
        grade = sealed["self_attested_grade"]
        letter = grade["letter"]
        passed, applicable = grade["passed"], grade["applicable"]
        if not (_whole(passed) and _whole(applicable) and 0 < applicable and passed <= applicable):
            return Failure("is self-attested and its test counts do not hold", "statement_version")
        if len(failed) != applicable - passed:
            return Failure("is self-attested and its failed tests are not every test that did not pass", "statement_version")
    run = sealed.get("qa_run")
    on_failed_tests = (version == SEAL_STATEMENT_WITH_QA_GRADE and sealed.get("basis") == "qa_run"
                       and isinstance(run, dict) and run.get("letter") == letter
                       and _seals_on_failed_tests(run.get("terminal_grade")))
    if letter not in SEALABLE_GRADES and not on_failed_tests:
        return Failure(f"is graded {letter!r}, below the grade {SEAL_FLOOR} it was sealed at", "grade_floor")
    return None


#: The seal statement whose client grade states the share of tests it was
#: sealed at (``required_percent``) and names every failed test.
SEAL_STATEMENT_WITH_SHARE = "seal-statement/4"


#: The fields of a client grade, exactly, by the version that states them.
CLIENT_GRADE_FIELDS = frozenset({
    "applicable", "letter", "listed_declared_skips", "listed_not_emitted", "passed", "run_ids", "score_percent",
})
SHARE_GRADE_FIELDS = CLIENT_GRADE_FIELDS | {"failed_tests", "required_percent"}
JUDGED_GRADE_FIELDS = CLIENT_GRADE_FIELDS | {"listed_not_judged"}
#: The statements that state who measured the platform and each build.
SEAL_STATEMENTS_WITH_MEASURER = ("seal-statement/3", SEAL_STATEMENT_WITH_SHARE, *SEAL_STATEMENTS_WITH_FLOOR)


def _client_grade_fields(version: str) -> frozenset[str]:
    if version == SEAL_STATEMENT_WITH_SHARE:
        return SHARE_GRADE_FIELDS
    return JUDGED_GRADE_FIELDS if version in SEAL_STATEMENTS_WITH_NOT_JUDGED else CLIENT_GRADE_FIELDS


def _hundredths(value: object) -> bool:
    """Whether ``value`` is a score in hundredths of a percent."""
    return _whole(value) and value <= 10000


def _measurer_problem(subject: dict, is_service: bool, version: str) -> Failure | None:
    """Why a subject (a service, or the platform) does not state who measured
    it coherently, or ``None``: DevMatrix states its score (and, for a
    service, its grade and no client grade); the client states no DevMatrix
    score or grade, and a service its client grade, exactly its fields and
    its runs (of a seal-statement/4 at its share, :func:`_share_problem`)."""
    verification = subject.get("verification")
    if verification == "devmatrix":
        if not _hundredths(subject.get("qa_score_hundredths")):
            return Failure("is measured by DevMatrix and states no score", "basis_measurer")
        if is_service and not isinstance(subject.get("grade"), str):
            return Failure("is measured by DevMatrix and states no grade", "basis_measurer")
        if is_service and subject.get("self_attested_grade") is not None:
            return Failure("is measured by DevMatrix and states a client grade", "basis_measurer")
        return None
    if verification != "self_attested":
        return Failure("does not state who measured it", "statement_version")
    if subject.get("qa_score_hundredths") is not None:
        return Failure("is self-attested and states a DevMatrix score", "basis_measurer")
    if not is_service:
        return None
    if subject.get("grade") is not None:
        return Failure("is self-attested and states a DevMatrix grade", "basis_measurer")
    grade, fields = subject.get("self_attested_grade"), _client_grade_fields(version)
    if not isinstance(grade, dict) or set(grade) != fields:
        return Failure("is self-attested and its client grade is not exactly " + ", ".join(sorted(fields)),
                       "statement_version")
    if not (isinstance(grade["run_ids"], dict) and grade["run_ids"]):
        return Failure("is self-attested and names no client run", "statement_version")
    return _share_problem(subject) if version == SEAL_STATEMENT_WITH_SHARE else None


def _share_problem(sealed: dict) -> Failure | None:
    """Why a self-attested service of a seal-statement/4 does not state the
    share it was sealed at and every failed test, or ``None``: the share is a
    whole percent from 1 to 100 and met by the counts, and the failed tests
    are the ones that did not pass, each named once, in order."""
    grade = sealed["self_attested_grade"]
    required, passed, applicable = grade["required_percent"], grade["passed"], grade["applicable"]
    if not (_whole(required) and 1 <= required <= 100):
        return Failure("is self-attested and its required share is not a whole percent from 1 to 100",
                       "statement_version")
    if not (_whole(passed) and _whole(applicable) and passed <= applicable and applicable > 0):
        return Failure("is self-attested and its test counts do not hold", "statement_version")
    if passed * 100 < required * applicable:
        return Failure(f"is self-attested and {passed}/{applicable} tests passed, below the {required}% it states",
                       "grade_floor")
    failed = grade["failed_tests"]
    if not (isinstance(failed, list) and all(isinstance(name, str) and name for name in failed)):
        return Failure("is self-attested and its failed tests are not names", "statement_version")
    if failed != sorted(set(failed)) or len(failed) != applicable - passed:
        return Failure("is self-attested and its failed tests are not every test that did not pass, once each",
                       "statement_version")
    return None


def _share_lines(sealed: dict) -> list[str]:
    """What a seal-statement/4 service the client ran is told to state."""
    if sealed["verification"] != "self_attested":
        return []
    grade = sealed["self_attested_grade"]
    return [
        f"[OK] {sealed['name']}: self-attested {grade['passed']}/{grade['applicable']} tests passed, at or above the "
        f"{grade['required_percent']}% it was sealed at, {len(grade['failed_tests'])} failed test(s) named"
    ]


def seal_floor_findings(statement: dict) -> tuple[list[str], list[Failure]]:
    """The lines and the failures of what a statement states of its platform
    and services: from /3 who measured each, coherently; of a /4 the share it
    was sealed at; from /5 the grade floor and every test that failed, from
    /6 the tests not judged, from /7 what each grade rests on. A
    seal-statement/2 states none of it, and nothing is read into it."""
    version = statement["schema_id"]
    if version not in SEAL_STATEMENTS_WITH_MEASURER:
        return [], []
    lines: list[str] = []
    failures: list[Failure] = []
    if version in STATEMENTS_WITH_TEST_IDS:
        problem = _test_id_key_problem(statement)
        if problem is not None:
            return [], [problem.under("the signed statement is refused by its content: it ")]
        lines.append(f"[OK] seal: test ids derived under key {statement['test_id_key']}; "
                     "they compare only with ids under the same key")
    problem = _measurer_problem(statement["platform"], False, version)
    if problem is not None:
        failures.append(problem.under("platform: "))
    mixture = _mixture_problem(statement)
    if mixture is not None:
        failures.append(mixture.under("the signed statement is refused by its content: it "))
    for sealed in statement["services"]:
        label = sealed["name"]
        problem = _measurer_problem(sealed, True, version) or (
            _floor_problem(sealed, version) if version in SEAL_STATEMENTS_WITH_FLOOR else None
        ) or (
            _not_judged_problem(sealed, version) if version in SEAL_STATEMENTS_WITH_NOT_JUDGED else None
        ) or (
            _basis_problem(sealed, version) if version in SEAL_STATEMENTS_WITH_BASIS else None
        )
        if problem is not None:
            failures.append(problem.under(f"{label}: ") if version not in SEAL_STATEMENTS_WITH_BASIS
                            else problem.under(f"{label}: the signed statement is refused by its content: it "))
            continue
        if version not in SEAL_STATEMENTS_WITH_FLOOR:
            lines += _share_lines(sealed) if version == SEAL_STATEMENT_WITH_SHARE else []
            continue
        failed = sealed["failed_tests"]
        if sealed["verification"] == "devmatrix":
            letter = sealed["grade"]
            account = f"graded {sealed['grade']} (score {sealed.get('qa_score_hundredths')} hundredths), measured by DevMatrix"
        else:
            grade = sealed["self_attested_grade"]
            letter = grade["letter"]
            account = (
                f"graded {grade['letter']} ({grade.get('score_percent')}%), self-attested: "
                f"{grade['passed']}/{grade['applicable']} tests passed on the client's machine"
            )
        lines.append(
            f"[OK] {label}: {account}; {_sealed_at(letter, SEAL_FLOOR)}, {len(failed)} failed test(s)"
        )
        lines += [f"      {label}: failed {_test_text(test)}" for test in failed]
        if version in SEAL_STATEMENTS_WITH_NOT_JUDGED:
            lines += _not_judged_lines(label, sealed, version)
        if version in SEAL_STATEMENTS_WITH_BASIS:
            lines += _basis_lines(label, sealed)
    return lines, failures


def _not_run_tiers_problem(tiers: object) -> Failure | None:
    """Why the tiers not run a seal-statement/6 service declares are not each
    one group of its own tier with a whole count above zero, once, in order;
    or ``None``."""
    if not isinstance(tiers, list):
        return Failure("its tiers not run are not a list", "statement_version")
    for tier in tiers:
        if not (isinstance(tier, dict) and set(tier) == {"group", "tier", "count"}):
            return Failure("a tier not run it declares is not a group, a tier and a count", "statement_version")
        group, name, count = tier["group"], tier["tier"], tier["count"]
        if not (
            isinstance(group, str) and isinstance(name, str) and name
            and group.endswith("::" + name + "::*") and group.count("::") == 2
            and not group.startswith("::")
        ):
            return Failure("a tier not run it declares is not a group of its own tier", "statement_version")
        if not (_whole(count) and count > 0):
            return Failure("a tier not run it declares has no whole count above zero", "statement_version")
    groups = [tier["group"] for tier in tiers]
    if groups != sorted(set(groups)):
        return Failure("its tiers not run are not each declared once, in order", "statement_version")
    return None


def _test_ref_bytes(ref: dict) -> bytes:
    """A test reference's canonical JSON bytes: what orders references and
    tells two apart."""
    return json.dumps(ref, sort_keys=True, separators=(",", ":")).encode("ascii")


def _test_ref_problem(ref: object, kinds: tuple[str, ...]) -> str | None:
    """Why ``ref`` is not a test reference of one of ``kinds``, or ``None``.
    The text never repeats the reference: what it holds is not printed."""
    if not isinstance(ref, dict):
        return "is not a test reference"
    kind = ref.get("kind")
    if kind not in kinds:
        return "is not a reference of the kind its basis names"
    if set(ref) != TEST_REF_FIELDS[kind]:
        return "is not exactly the fields of its kind"
    texts = [ref[field] for field in TEST_REF_FIELDS[kind] if field != "kind"]
    if not all(isinstance(text, str) and text and text.isprintable() for text in texts):
        return "holds a field that is not printable text"
    if kind == "uts":
        if ref["tier_category"] not in UTS_FAMILIES:
            return "names a family that is not a UTS tier family"
        if not _TEST_ID.fullmatch(ref["id"]):
            return "has no opaque test id"
    return None


def _test_refs_problem(refs: object, kinds: tuple[str, ...]) -> str | None:
    """Why ``refs`` are not test references of ``kinds``, each once, in the
    order of their canonical bytes, no UTS id twice; or ``None``. Completes
    "its <tests> ..."."""
    if not isinstance(refs, list):
        return "are not a list of test references"
    for ref in refs:
        problem = _test_ref_problem(ref, kinds)
        if problem is not None:
            return "list one that " + problem
    keys = [_test_ref_bytes(ref) for ref in refs]
    if keys != sorted(set(keys)):
        return "are not each referenced once, in order"
    ids = [ref["id"] for ref in refs if ref["kind"] == "uts"]
    if len(ids) != len(set(ids)):
        return "name one UTS test id twice"
    return None


def _test_text(test: object) -> str:
    """How a failed or not judged test is printed: a name as it is signed; a
    UTS reference as module · tier (family) · id; a suite one as module ·
    node id."""
    if not isinstance(test, dict):
        return str(test)
    if test["kind"] == "uts":
        return f"{test['module_id']} · {test['tier']} ({test['tier_category']}) · {test['id']}"
    return f"{test['module_id']} · {test['node_id']}"


def _suite_names(refs: list) -> set[str]:
    """``<module>::<node id>`` of every test a list names: a name of an
    earlier statement as it is, a suite reference of a seal-statement/8 by its
    module and node id. A UTS reference names no delivered test."""
    names: set[str] = set()
    for ref in refs:
        if isinstance(ref, str):
            names.add(ref)
        elif ref["kind"] == "suite":
            names.add(f"{ref['module_id']}::{ref['node_id']}")
    return names


def _test_id_key_problem(statement: dict) -> Failure | None:
    """Why a seal-statement/8 does not state exactly its fields and a key id
    of the key its test ids were derived under, or ``None``. Anything else
    in its place, key material included, is refused unread."""
    fields = set(SEAL_STATEMENT_8_FIELDS)
    if statement.get("schema_id") == SEAL_STATEMENT_WITH_QA_GRADE:
        fields.add("qa_grade_schema")
        if statement.get("qa_grade_schema") != "qa-run-report/11":
            return Failure("the seal must identify its QA grade as qa-run-report/11", "statement_version")
    if set(statement) != fields:
        return Failure("does not state exactly the fields of a seal-statement/8", "statement_version")
    key = statement["test_id_key"]
    if not (isinstance(key, str) and _TEST_ID_KEY.fullmatch(key)):
        return Failure("does not name the key its test ids were derived under by a key id", "statement_version")
    return None


def _not_run_tiers_8_problem(tiers: object) -> Failure | None:
    """Why the tiers not run a seal-statement/8 service declares are not each
    a module, a tier's tenant name, its family and a whole count above zero,
    once per module and tier, in order; or ``None``."""
    if not isinstance(tiers, list):
        return Failure("its tiers not run are not a list", "statement_version")
    for tier in tiers:
        if not (isinstance(tier, dict) and set(tier) == NOT_RUN_TIER_8_FIELDS):
            return Failure("a tier not run it declares is not a module, a tier, a family and a count",
                           "statement_version")
        if not all(isinstance(tier[f], str) and tier[f] and tier[f].isprintable() for f in ("module_id", "tier")):
            return Failure("a tier not run it declares does not name its module and tier", "statement_version")
        if tier["tier_category"] not in UTS_FAMILIES:
            return Failure("a tier not run it declares names a family that is not a UTS tier family",
                           "statement_version")
        if not (_whole(tier["count"]) and tier["count"] > 0):
            return Failure("a tier not run it declares has no whole count above zero", "statement_version")
    keys = [(tier["module_id"], tier["tier"]) for tier in tiers]
    if keys != sorted(set(keys)):
        return Failure("its tiers not run are not each declared once, in order", "statement_version")
    return None


def _not_judged_problem(sealed: dict, version: str) -> Failure | None:
    """Why one service of a seal-statement/6 does not state its tests not
    judged, or ``None``: each named once, in order, none of them also named
    failed, the total is the names plus every tier not run, and no grade of A+
    beside one. A self-attested grade counts its own (``listed_not_judged``)
    and names as many; null is a count the grade does not state (given before
    the count existed): it names none, totals none, and bears no A+."""
    names = sealed.get("not_judged_tests")
    if version in STATEMENTS_WITH_TEST_IDS:
        kinds = ("suite",) if sealed["verification"] == "self_attested" else ("uts", "suite")
        problem = _test_refs_problem(names, kinds)
        if problem is not None:
            return Failure(f"its tests not judged {problem}", "not_judged")
        if {_test_ref_bytes(ref) for ref in names} & {_test_ref_bytes(ref) for ref in sealed["failed_tests"]}:
            return Failure("a test it names not judged is also named failed", "not_judged")
        failed_ids = {ref["id"] for ref in sealed["failed_tests"] if ref["kind"] == "uts"}
        if failed_ids & {ref["id"] for ref in names if ref["kind"] == "uts"}:
            return Failure("a UTS test id it names not judged is also named failed", "not_judged")
    else:
        if not (isinstance(names, list) and all(isinstance(name, str) and name for name in names)):
            return Failure("its tests not judged are not names", "not_judged")
        if names != sorted(set(names)):
            return Failure("its tests not judged are not each named once, in order", "not_judged")
        if set(names) & set(sealed["failed_tests"]):
            return Failure("a test it names not judged is also named failed", "not_judged")
    tiers = sealed.get("not_run_tiers")
    problem = (_not_run_tiers_8_problem(tiers) if version in STATEMENTS_WITH_TEST_IDS
               else _not_run_tiers_problem(tiers))
    if problem is not None:
        return problem
    if sealed["verification"] != "devmatrix":
        if tiers:
            return Failure("is self-attested and declares tiers not run", "not_judged")
        grade = sealed["self_attested_grade"]
        count = grade["listed_not_judged"]
        if count is None:
            if names:
                return Failure("is self-attested, states no count of tests not judged and names some", "not_judged")
            if sealed.get("not_judged_count") is not None:
                return Failure("is self-attested, states no count of tests not judged and totals one", "not_judged")
            if grade["letter"] == "A+":
                return Failure("is graded A+ beside a count of tests not judged it does not state", "not_judged")
            return None
        if not _whole(count):
            return Failure("is self-attested and its count of tests not judged is not a whole number", "not_judged")
        if count != len(names):
            return Failure(f"is self-attested and counts {count} tests not judged but names {len(names)}", "not_judged")
    total = sealed.get("not_judged_count")
    if not _whole(total):
        return Failure("its count of tests not judged is not a whole number", "not_judged")
    declared = len(names) + sum(tier["count"] for tier in tiers)
    if total != declared:
        return Failure(f"counts {total} tests not judged but declares {declared}", "not_judged")
    letter = sealed["grade"] if sealed["verification"] == "devmatrix" else sealed["self_attested_grade"]["letter"]
    if total and letter == "A+":
        return Failure("is graded A+ beside tests not judged", "not_judged")
    return None


def _not_judged_lines(label: str, sealed: dict, version: str) -> list[str]:
    """The lines a seal-statement/6 service prints of its tests not judged:
    «not stated» for a grade given before the count existed, never 0; else
    the total, each test by name and each tier not run by its count. From
    seal-statement/8 each test is printed by its reference and each tier by
    its module and tenant name."""
    if sealed["verification"] != "devmatrix" and sealed["self_attested_grade"]["listed_not_judged"] is None:
        return [f"      {label}: {NOT_JUDGED_NOT_STATED}"]
    total = sealed["not_judged_count"]
    noun = "test" if total == 1 else "tests"
    lines = [f"      {label}: {total} {noun} not judged (out of the score, never A+)"]
    if version in STATEMENTS_WITH_TEST_IDS:
        lines += [f"      {label}: not measured {_test_text(test)}" for test in sealed["not_judged_tests"]]
        lines += [f"      {label}: {tier['module_id']} · {tier['tier']}: {tier['count']} checks not run"
                  for tier in sealed["not_run_tiers"]]
        return lines
    lines += [f"      {label}: not judged {test}" for test in sealed["not_judged_tests"]]
    lines += [f"      {label}: {tier['tier']}: {tier['count']} not run" for tier in sealed["not_run_tiers"]]
    return lines


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
#: A test named in its module: ``<module_id>::<node id>``.
_MODULE_TEST = re.compile(r"[^:\s][^\s]*::[^\s].*")
_QA_RUN_FIELDS = frozenset({
    "qa_run_id", "attempt", "report_schema_id", "report_sha256", "finished_at",
    "letter", "score_percent", "passed", "applicable", "emitted_failed_tests", "modules",
})
#: The QA run of a seal-statement/8 service, exactly: as /7, and the version
#: of the stored report its sealed projection was made from.
_QA_RUN_8_FIELDS = _QA_RUN_FIELDS | {"source_schema_id"}


def _unknown_source(source: object) -> str:
    """Why a sealed projection's source version is refused: a report version
    newer than this verifier reads is named as such, so a seal made on a
    newer format reads «update the verifier», never as a forged seal."""
    newest = max(int(schema.rsplit("/", 1)[1]) for schema in QA_RUN_SOURCE_SCHEMAS)
    matched = _QA_RUN_REPORT_VERSION.fullmatch(source) if isinstance(source, str) else None
    if matched is not None and int(matched.group(1)) > newest:
        return f"names a QA run report of a newer format ({source}) than this verifier reads: update the verifier"
    return "names a QA run report projected from an unknown version"


def _is_instant(text: str) -> bool:
    try:
        _instant(text, "time")
    except ValueError:
        return False
    return True


def _report_predates_proofs(sealed: dict) -> bool:
    """Whether the QA run report a service rests on predates proofs: its
    version (seal-statement/7), or the version its sealed projection was made
    from (seal-statement/8)."""
    run = sealed["qa_run"]
    return run.get("source_schema_id", run["report_schema_id"]) == QA_RUN_REPORT_WITHOUT_PROOFS


def _names_in_order(value: object) -> bool:
    return (
        isinstance(value, list)
        and all(isinstance(name, str) and name for name in value)
        and value == sorted(set(value))
    )


def _qa_run_problem(sealed: dict, version: str) -> Failure | None:
    """Why the QA run a seal-statement/7 service rests on is not stated
    exactly, or ``None``: its run, attempt, report version and digest, when it
    finished, and the grade the statement carries (letter, score, counts), with
    the UTS reds named in ``failed_tests`` and the emitted suite's apart."""
    run = sealed.get("qa_run")
    fields = _QA_RUN_8_FIELDS if version in STATEMENTS_WITH_TEST_IDS else _QA_RUN_FIELDS
    if version == SEAL_STATEMENT_WITH_QA_GRADE:
        fields = fields | {"terminal_grade"}
    if not (isinstance(run, dict) and set(run) == fields):
        return Failure("rests on a QA run it does not state exactly", "qa_run_binding")
    if not (isinstance(run["qa_run_id"], str) and _UUID.fullmatch(run["qa_run_id"])):
        return Failure("names no QA run by its id", "qa_run_binding")
    if not (_whole(run["attempt"]) and run["attempt"] >= 1):
        return Failure("names no attempt of its QA run", "qa_run_binding")
    if not (_whole(run["modules"]) and run["modules"] >= 1):
        return Failure("states no count of the modules its QA run measured", "qa_run_binding")
    if version in STATEMENTS_WITH_TEST_IDS:
        if run["report_schema_id"] != QA_RUN_REPORT_SEALED:
            return Failure(f"names a QA run report that is not a {QA_RUN_REPORT_SEALED}", "qa_run_binding")
        if version == SEAL_STATEMENT_WITH_QA_GRADE:
            grade = run["terminal_grade"]
            if (run["source_schema_id"] != "qa-run-report/11"
                    or not isinstance(grade, dict) or grade.get("letter") != run["letter"]
                    or not isinstance(grade.get("security"), dict)
                    or grade["security"].get("state") not in ("measured", "not_applicable")
                    or not (
                        (run["letter"] in ("A+", "A") and grade.get("decided_by") in (
                            "coverage", "security_coverage", "unjudged_gates", "unjudged_tests"))
                        or _seals_on_failed_tests(grade))
                    or not isinstance(grade.get("explanation"), str) or not grade["explanation"].strip()
                    or grade.get("score_hundredths") != sealed.get("qa_score_hundredths")):
                return Failure(
                    "a new seal requires a terminal QA grade of A or better, or B for failed tests alone",
                    "qa_run_binding")
            if run["letter"] == "B" and not (sealed.get("failed_tests") or run["emitted_failed_tests"]):
                return Failure("is graded B for failed tests and names none", "qa_run_binding")
        elif run["source_schema_id"] not in QA_RUN_SOURCE_SCHEMAS:
            return Failure(_unknown_source(run["source_schema_id"]), "qa_run_binding")
    elif run["report_schema_id"] not in QA_RUN_REPORT_SCHEMAS:
        return Failure(f"names a QA run report of an unknown version {run['report_schema_id']!r}", "qa_run_binding")
    if not (isinstance(run["report_sha256"], str) and _HEX64_ONLY.fullmatch(run["report_sha256"])):
        return Failure("states no digest of its QA run report", "qa_run_binding")
    if not (isinstance(run["finished_at"], str) and _SEALED_AT.fullmatch(run["finished_at"])
            and _is_instant(run["finished_at"])):
        return Failure("states no time its QA run finished", "qa_run_binding")
    if run["letter"] != sealed.get("grade"):
        return Failure("states a grade that is not its QA run's", "qa_run_binding")
    score, passed, applicable = run["score_percent"], run["passed"], run["applicable"]
    if not (_whole(score) and score <= 100 and _whole(passed) and _whole(applicable)
            and 0 < applicable and passed <= applicable):
        return Failure("states QA run counts that do not hold", "qa_run_binding")
    hundredths = sealed.get("qa_score_hundredths")
    if run.get("source_schema_id") in QA_RUN_DECIMAL_SCHEMAS:
        stated = hundredths // 100 == score
    else:
        stated = hundredths == score * 100
    if not stated:
        return Failure("states a score that is not its QA run's", "qa_run_binding")
    if len(sealed["failed_tests"]) != applicable - passed:
        return Failure("does not name every test its QA run failed", "qa_run_binding")
    if not _names_in_order(run["emitted_failed_tests"]):
        return Failure("its emitted suite's failed tests are not each named once, in order", "qa_run_binding")
    return None


def _proofs_problem(sealed: dict) -> Failure | None:
    """Why the tests proven not applicable a seal-statement/7 service states
    do not hold, or ``None``. A count is stated, or null only where the
    measurement predates proofs (a ``qa-run-report/1``, or a client run, whose
    judgement version the statement does not carry); a compile states none.
    A stated count names as many tests, each ``<module>::<node id>`` once and
    in order, none also failed or not judged, each of a module whose
    collected tests are digested, with the digest of the proof rows."""
    basis = sealed["basis"]
    count = sealed.get("proven_not_applicable_count")
    tests = sealed.get("proven_not_applicable_tests")
    rows_digest = sealed.get("proof_rows_sha256")
    collected = sealed.get("collected_node_ids_sha256")
    if not (_names_in_order(tests) and all("\n" not in name and _MODULE_TEST.fullmatch(name) for name in tests)):
        return Failure("its tests proven not applicable are not each named <module>::<test> once, in order", "proofs")
    if collected is not None and not (isinstance(collected, dict) and all(
        isinstance(module, str) and module and (digest is None or (isinstance(digest, str) and _HEX64_ONLY.fullmatch(digest)))
        for module, digest in collected.items()
    )):
        return Failure("its digests of the tests each module collected are not module digests", "proofs")
    if count is None:
        if basis == "qa_run" and not _report_predates_proofs(sealed):
            return Failure("rests on a QA run report that states proofs and states no count of them", "proofs")
        if tests or rows_digest is not None:
            return Failure("states no count of tests proven not applicable and names or digests some", "proofs")
        if basis in ("compile", "qa_run") and collected is not None:
            return Failure("states no count of tests proven not applicable and digests the tests its run collected", "proofs")
        return None
    if basis == "compile":
        return Failure("rests on the compile and states a count of tests proven not applicable", "proofs")
    if basis == "qa_run" and _report_predates_proofs(sealed):
        return Failure("rests on a QA run report that predates proofs and states a count of them", "proofs")
    if not _whole(count):
        return Failure("its count of tests proven not applicable is not a whole number", "proofs")
    if count != len(tests):
        return Failure(f"counts {count} tests proven not applicable but names {len(tests)}", "proofs")
    if set(tests) & (_suite_names(sealed["failed_tests"]) | _suite_names(sealed["not_judged_tests"])):
        return Failure("a test it names proven not applicable is also named failed or not judged", "proofs")
    if not (isinstance(rows_digest, str) and _HEX64_ONLY.fullmatch(rows_digest)):
        return Failure("states no digest of its proof rows", "proofs")
    if not (isinstance(collected, dict) and all(
        isinstance(module, str) and module and (digest is None or (isinstance(digest, str) and _HEX64_ONLY.fullmatch(digest)))
        for module, digest in collected.items()
    )):
        return Failure("its digests of the tests each module collected are not module digests", "proofs")
    unproven = sorted({name.split("::", 1)[0] for name in tests if collected.get(name.split("::", 1)[0]) is None})
    if unproven:
        return Failure(f"proves tests not applicable in modules whose collected tests it does not digest: {unproven}", "proofs")
    return None


def _basis_problem(sealed: dict, version: str) -> Failure | None:
    """Why one service of a seal-statement/7 does not state what its grade
    rests on, or ``None``: the build it seals, a basis whose measurer is the
    one it states, the QA run exactly when it rests on one, and its tests
    proven not applicable (:func:`_proofs_problem`). An A+ beside proofs it
    does not state is refused like an A+ beside tests not judged."""
    compilation_id = sealed.get("compilation_id")
    if not (isinstance(compilation_id, str) and _UUID.fullmatch(compilation_id)):
        return Failure("names no build by its compilation id", "statement_version")
    basis = sealed.get("basis")
    if basis not in MEASURER_OF_BASIS:
        return Failure(f"states an unknown basis {basis!r}", "statement_version")
    if MEASURER_OF_BASIS[basis] != sealed["verification"]:
        return Failure(f"rests on {basis} but states it was measured by {sealed['verification']}", "basis_measurer")
    if basis == "qa_run":
        problem = _qa_run_problem(sealed, version)
        if problem is not None:
            return problem
    elif "qa_run" not in sealed:
        return Failure("does not state whether it rests on a QA run", "qa_run_binding")
    elif sealed["qa_run"] is not None:
        return Failure(f"rests on {basis} and names a QA run", "qa_run_binding")
    problem = _proofs_problem(sealed)
    if problem is not None:
        return problem
    # A compile shows no proof, so it states none (null): not a count left out.
    letter = sealed["grade"] if sealed["verification"] == "devmatrix" else sealed["self_attested_grade"]["letter"]
    if basis != "compile" and letter == "A+" and sealed["proven_not_applicable_count"] is None:
        return Failure("is graded A+ beside tests proven not applicable it does not state", "not_judged")
    return None


def _mixture_problem(statement: dict) -> Failure | None:
    """Why a statement is not one measurer's seal, or ``None``: the platform
    and every service state one; from seal-statement/7 a seal of the client's
    own run is one build. A measurer that is none is said where it is
    stated."""
    services = statement["services"]
    stated = [subject.get("verification") for subject in (statement["platform"], *services)]
    if not set(stated) <= set(RUN_BY_OF_MEASURER):
        return None
    if len(set(stated[1:])) != 1:
        return Failure(f"mixes builds measured by {sorted(set(stated[1:]))} in one seal", "mixture")
    if stated[0] != stated[1]:
        return Failure("states another measurer for the platform than for its builds", "mixture")
    measurers = stated[1:]
    if statement["schema_id"] not in SEAL_STATEMENTS_WITH_BASIS:
        return None
    if measurers[0] == "self_attested" and len(services) != 1:
        return Failure(f"is self-attested over {len(services)} builds; a self-attested seal is one build", "mixture")
    return None


def _basis_lines(label: str, sealed: dict) -> list[str]:
    """The lines a seal-statement/7 service prints of what its grade rests on
    and of its tests proven not applicable."""
    basis = sealed["basis"]
    if basis == "qa_run":
        run = sealed["qa_run"]
        lines = [
            f"      {label}: rests on QA run {run['qa_run_id']} (attempt {run['attempt']}, "
            f"{run['report_schema_id']}, finished {run['finished_at']}): {run['passed']}/{run['applicable']} passed",
        ]
        lines += [f"      {label}: emitted suite failed {test}" for test in run["emitted_failed_tests"]]
    elif basis == "client_run":
        lines = [f"      {label}: rests on the client's run of build {sealed['compilation_id']}"]
    else:
        lines = [f"      {label}: rests on the compile of build {sealed['compilation_id']}"]
    count = sealed["proven_not_applicable_count"]
    if count is None:
        lines.append(f"      {label}: {PROOFS_NOT_STATED}")
    else:
        noun = "test" if count == 1 else "tests"
        lines.append(f"      {label}: {count} {noun} proven not applicable")
        lines += [f"      {label}: proven not applicable {test}" for test in sealed["proven_not_applicable_tests"]]
    return lines


def _published_failures(
    service: str, data: bytes, document: dict, published: dict, lines: list[str],
) -> list[Failure]:
    try:
        expected = project_published(document, data)
    except BindingRefused as refused:
        return [refused.failure.under(f"{service}: ")]
    differing = sorted(key for key in set(expected) | set(published) if expected.get(key) != published.get(key))
    if differing:
        return [Failure(
            f"{service}: the published attestation is not what the delivered file publishes as; "
            f"it differs in {differing}",
            "attestation_identity",
        )]
    lines.append(
        f"[OK] {service}: the published attestation is exactly what the delivered file publishes as "
        f"(its digest, identity, tests run by {published['run_by']}, seal {published['seal_class']})"
    )
    return []


def _published_for_binding(
    path: Path, keys: list[dict], accept: str = PRODUCTION,
) -> tuple[dict | None, list[str], list[Failure]]:
    """The published attestation to bind, the lines to report and the
    failures; ``None`` when it cannot be bound, so the rest still runs."""
    try:
        evidence = read_json(path)
    except (OSError, ValueError, RecursionError) as exc:
        return None, [], [Failure(f"published attestation: cannot read {path}: {exc}", "attestation_identity")]
    passed, lines = verify_signature(evidence, keys, accept)
    if not passed:
        return None, [], [Failure("published attestation: " + "; ".join(lines), "signature")]
    payload = signed_payload(evidence)
    try:
        lines += check_published_attestation(payload)
    except AttestationRefused as refusal:
        return None, lines, [Failure(str(refusal), "attestation_identity")]
    if payload.get("schema") not in BINDABLE_ATTESTATION_SCHEMAS:
        return None, lines, [Failure(
            f"published attestation: {payload.get('schema')} names the attestation by the digest of a compact "
            "re-serialization, not of the delivered file, so it cannot be bound to the delivered file; "
            "republish the build's attestation (it is published as "
            + ", ".join(f"{published} from a {delivered}" for delivered, published in PUBLISHED_SCHEMA_OF_DELIVERED.items())
            + ") and verify again",
            "attestation_digest",
        )]
    return payload, lines, []


# ---------------------------------------------------------------------------
# The evidence bundle of a seal (unzipped): what a seal-statement/7 rests on.
# The directory is untrusted: only the names below are read, none followed
# through a link, each bounded in size, the whole bounded in count and size.
# ---------------------------------------------------------------------------

EVIDENCE_SCHEMA = "seal-evidence-bundle/1"
EVIDENCE_MANIFEST = "MANIFEST.json"
#: The files an evidence bundle holds at its top.
EVIDENCE_TOP_FILES = frozenset({
    EVIDENCE_MANIFEST, "seal-payload.json", "seal-statement.json", "seal-statement.sig.b64",
    "seal-public-key.pem", "verify.py", "VERIFY.md",
})
#: What a reader put beside them, as the bundle's instructions once said to:
#: not part of the bundle, so never read, nor counted in what it holds.
EVIDENCE_READERS_FILES = frozenset({"devmatrix-keys.json", "seal-statement.sig"})
_UUID_TEXT = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_COMPONENT_TEXT = r"(?!\.+/)[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
_CLIENT_RUN_FILE = re.compile(
    rf"client-runs/{_UUID_TEXT}/(client-verification\.json|{_COMPONENT_TEXT}/{_COMPONENT_TEXT}/(judged-suite\.json|junit\.xml))"
)
_QA_RUN_REPORT_FILE = re.compile(rf"qa-runs/({_UUID_TEXT})/report\.json")
_PROOFS_FILE = re.compile(rf"proofs/({_UUID_TEXT})\.json")
#: Contract bounds: a QA run report or a proof rows file is at most 8 MiB
#: (the proof rows name each row's module, so they can outgrow their report);
#: every other file the bundle carried before is under 1 MiB together; so a
#: bundle is at most 1 MiB plus 16 MiB per sealed service.
EVIDENCE_REPORT_MAX_BYTES = 8 * 1024 * 1024
EVIDENCE_OTHER_MAX_BYTES = 1024 * 1024
EVIDENCE_MAX_FILES = 10_000


def evidence_total_cap(services: int) -> int:
    """The bound of a whole evidence bundle of ``services`` sealed services:
    the files it carried before, plus a report and its proof rows each."""
    return EVIDENCE_OTHER_MAX_BYTES + 2 * EVIDENCE_REPORT_MAX_BYTES * max(services, 1)


class EvidenceRefused(ValueError):
    """The evidence bundle cannot be read as one: a link, a file that is not
    a regular file, an unknown name, or a file or a whole over its bound."""


def _evidence_name_cap(name: str) -> int | None:
    """The size bound of an evidence bundle file named ``name``, or ``None``
    when the bundle holds no file of that name."""
    if _QA_RUN_REPORT_FILE.fullmatch(name) or _PROOFS_FILE.fullmatch(name):
        return EVIDENCE_REPORT_MAX_BYTES
    if name in EVIDENCE_TOP_FILES or _CLIENT_RUN_FILE.fullmatch(name):
        return EVIDENCE_OTHER_MAX_BYTES
    return None


def _shown(value: object) -> str:
    """A value read from the evidence folder as it is printed: escaped, so no
    control character or newline it carries reaches the report."""
    return ascii(value)


_EVIDENCE_FOLDER = re.compile(
    rf"(qa-runs|proofs|client-runs)(/{_UUID_TEXT})?|qa-runs/{_UUID_TEXT}|client-runs/{_UUID_TEXT}/{_COMPONENT_TEXT}(/{_COMPONENT_TEXT})?"
)


def _evidence_folder_known(name: str) -> bool:
    if name.startswith("proofs/"):
        return False
    return bool(_EVIDENCE_FOLDER.fullmatch(name))


_REPARSE_POINT = 0x400
_NAME_SURROGATE = 0x20000000


def _is_link(info: os.stat_result) -> bool:
    """Whether what was looked at (``lstat``) is a link: a symbolic one, or a
    Windows reparse point that stands for another name (a junction is no
    symbolic link; a compressed or deduplicated file is no link)."""
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
        and getattr(info, "st_reparse_tag", _NAME_SURROGATE) & _NAME_SURROGATE)


def _same_file(looked_at: os.stat_result, opened: os.stat_result) -> bool:
    """Whether what was opened is what was looked at; not when neither says."""
    return bool(looked_at.st_ino) and (opened.st_ino, opened.st_size) == (looked_at.st_ino, looked_at.st_size)


def read_evidence(root: Path, services: int) -> dict[str, bytes]:
    """Every file of the unzipped evidence bundle ``root``, by its name in
    the bundle. Refused (:class:`EvidenceRefused`) at the first link (file or
    folder), file that is not a regular file (checked again once opened), name
    or folder the bundle never holds, folder that cannot be read, file over
    its bound, more than ``EVIDENCE_MAX_FILES`` entries, or more bytes than the
    bound for ``services`` sealed services. Where a file cannot be opened
    without following a link, what was opened is the very file looked at."""
    if _is_link(os.lstat(root)) or not root.is_dir():
        raise EvidenceRefused(f"{_shown(str(root))} is not a folder (a link is not followed)")
    total_cap = evidence_total_cap(services)
    held: dict[str, bytes] = {}
    entries = 0
    total = 0

    def unreadable(error: OSError) -> None:
        raise EvidenceRefused(f"a folder of the evidence bundle cannot be read: {_shown(error.filename)}")

    for folder, subfolders, files in os.walk(root, onerror=unreadable, followlinks=False):
        for sub in sorted(subfolders):
            name = os.path.relpath(os.path.join(folder, sub), root).replace(os.sep, "/")
            if _is_link(os.lstat(os.path.join(folder, sub))):
                raise EvidenceRefused(f"{_shown(name)} is a link; links are not followed")
            if not _evidence_folder_known(name):
                raise EvidenceRefused(f"{_shown(name)} is not a folder an evidence bundle holds")
        entries += len(subfolders) + len(files)
        if entries > EVIDENCE_MAX_FILES:
            raise EvidenceRefused(f"the evidence bundle holds more than {EVIDENCE_MAX_FILES} files")
        for file in sorted(files):
            path = os.path.join(folder, file)
            name = os.path.relpath(path, root).replace(os.sep, "/")
            info = os.lstat(path)
            if _is_link(info) or not stat.S_ISREG(info.st_mode):
                raise EvidenceRefused(f"{_shown(name)} is not a regular file (a link is not followed)")
            if name in EVIDENCE_READERS_FILES:
                continue
            cap = _evidence_name_cap(name)
            if cap is None:
                raise EvidenceRefused(f"{_shown(name)} is not a file an evidence bundle holds")
            if info.st_size > cap:
                raise EvidenceRefused(f"{_shown(name)} is over its bound of {cap} bytes")
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                                 | getattr(os, "O_BINARY", 0))
            with os.fdopen(descriptor, "rb") as handle:
                opened = os.fstat(handle.fileno())
                if not stat.S_ISREG(opened.st_mode) or not (hasattr(os, "O_NOFOLLOW") or _same_file(info, opened)):
                    raise EvidenceRefused(f"{_shown(name)} is not a regular file (a link is not followed)")
                data = handle.read(cap + 1)
            if len(data) > cap:
                raise EvidenceRefused(f"{_shown(name)} is over its bound of {cap} bytes")
            total += len(data)
            if total > total_cap:
                raise EvidenceRefused(f"the evidence bundle is over its bound of {total_cap} bytes")
            held[name] = data
    return held


def _json_of(data: bytes) -> tuple[object, bool]:
    """The JSON document ``data`` holds and whether it parsed. Every parse
    failure, nesting too deep included, is a document that is not JSON."""
    try:
        return parsed_json(data), True
    except ValueError:
        return None, False


#: The files of an evidence bundle its manifest need not name: the manifest
#: itself, and the verifier the bundle ships with its instructions, which no
#: verdict reads.
EVIDENCE_UNLISTED_FILES = frozenset({EVIDENCE_MANIFEST, "verify.py", "VERIFY.md"})


def _manifest_failures(held: dict[str, bytes], statement: dict, statement_bytes: bytes) -> tuple[list[Failure], dict]:
    """The failures of the bundle's manifest against the files it holds,
    and the files it says are not held, by name: the manifest is of this seal,
    names every held file once with its digest and size, and names as absent
    only files it does not hold; the statement it holds is the one verified."""
    if EVIDENCE_MANIFEST not in held:
        return [Failure(f"evidence: the bundle has no {EVIDENCE_MANIFEST}", "evidence_refused")], {}
    manifest, parsed = _json_of(held[EVIDENCE_MANIFEST])
    if not parsed:
        return [Failure(f"evidence: {EVIDENCE_MANIFEST} is not JSON", "evidence_refused")], {}
    if not (isinstance(manifest, dict) and set(manifest) == {"schema", "seal_hash", "files", "absent"}
            and manifest["schema"] == EVIDENCE_SCHEMA):
        return [Failure(f"evidence: {EVIDENCE_MANIFEST} is not a {EVIDENCE_SCHEMA} manifest", "evidence_refused")], {}
    files, absent = manifest["files"], manifest["absent"]
    if not all(isinstance(entries, list) and all(
        isinstance(e, dict) and isinstance(e.get("path"), str) and e["path"] for e in entries
    ) for entries in (files, absent)):
        return [Failure("evidence: the manifest's entries are not each a file named by its path",
                        "evidence_refused")], {}
    if not (isinstance(files, list) and all(
        isinstance(e, dict) and set(e) == {"path", "sha256", "size_bytes"} and isinstance(e["path"], str)
        and isinstance(e["sha256"], str) and type(e["size_bytes"]) is int
        for e in files
    )):
        return [Failure("evidence: the manifest's files are not each a path, a digest and a size", "evidence_refused")], {}
    if not (isinstance(absent, list) and all(
        isinstance(e, dict) and set(e) == {"path", "state", "reason"} and isinstance(e["path"], str)
        and isinstance(e["state"], str) and (e["reason"] is None or isinstance(e["reason"], str))
        for e in absent
    )):
        return [Failure("evidence: the manifest's absent files are not each a path, a state and a reason", "evidence_refused")], {}
    failures: list[Failure] = []
    if manifest["seal_hash"] != statement.get("seal_hash"):
        failures.append(Failure("evidence: the bundle is of another seal than the statement verified", "evidence_tampered"))
    listed = {entry["path"]: entry for entry in files}
    unlisted = sorted(set(held) - EVIDENCE_UNLISTED_FILES - set(listed))
    if unlisted:
        failures.append(Failure(f"evidence: the bundle holds files its manifest does not name: {_shown(unlisted)}",
                                "evidence_refused"))
    if len(listed) != len(files) or not set(listed) <= set(held) - {EVIDENCE_MANIFEST}:
        failures.append(Failure("evidence: the manifest does not name exactly the files the bundle holds", "evidence_tampered"))
    for name, entry in sorted(listed.items()):
        data = held.get(name)
        if data is not None and (entry["sha256"] != hashlib.sha256(data).hexdigest() or entry["size_bytes"] != len(data)):
            failures.append(Failure(f"evidence: {_shown(name)} is not the file the manifest names", "evidence_tampered"))
    gone = {entry["path"]: entry for entry in absent}
    if len(gone) != len(absent) or set(gone) & set(held):
        failures.append(Failure("evidence: the manifest names a file absent twice, or absent and held", "evidence_tampered"))
    if "seal-statement.json" in held and held["seal-statement.json"] != statement_bytes:
        failures.append(Failure("evidence: the bundle's seal-statement.json is not the statement verified", "evidence_tampered"))
    return failures, gone


def _canonical_seal_bytes(document: object) -> bytes:
    """The seal's own serialization: sorted keys, compact separators,
    ASCII-escaped, UTF-8 (not RFC 8785)."""
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


_PROOF_ROW_FIELDS = frozenset({"module_id", "test_id", "witnesses", "witnessed"})


def _proofs_failures(label: str, sealed: dict, data: bytes) -> list[Failure]:
    """The failures of a service's proof rows file against what the seal
    signed: its digest, its exact serialization, rows sorted by (module,
    test), each once, with sorted distinct witnesses; the witnessed rows are
    exactly the tests the seal states proven not applicable, each of a module
    whose collected tests the seal digests, and every other row's test is
    named not judged. Past the digest, a file that is not the rows the seal
    states fails as proofs."""
    if hashlib.sha256(data).hexdigest() != sealed["proof_rows_sha256"]:
        return [Failure(f"{label}: the proof rows file is not the one the seal signed (proof_rows_sha256)", "evidence_tampered")]
    rows, parsed = _json_of(data)
    if not parsed:
        return [Failure(f"{label}: the proof rows file is not JSON", "proofs")]
    if _canonical_seal_bytes(rows) != data:
        return [Failure(f"{label}: the proof rows file is not written in the seal's serialization", "proofs")]
    if not (isinstance(rows, list) and all(
        isinstance(row, dict) and set(row) == _PROOF_ROW_FIELDS
        and isinstance(row["module_id"], str) and row["module_id"]
        and isinstance(row["test_id"], str) and row["test_id"]
        and _names_in_order(row["witnesses"]) and isinstance(row["witnessed"], bool)
        for row in rows
    )):
        return [Failure(f"{label}: the proof rows are not each a module, a test, sorted distinct witnesses and whether witnessed", "proofs")]
    keys = [(row["module_id"], row["test_id"]) for row in rows]
    if keys != sorted(set(keys)):
        return [Failure(f"{label}: the proof rows are not each once, sorted by module and test", "proofs")]
    witnessed = [f"{row['module_id']}::{row['test_id']}" for row in rows if row["witnessed"]]
    shown_not = [f"{row['module_id']}::{row['test_id']}" for row in rows if not row["witnessed"]]
    failures: list[Failure] = []
    if witnessed != sealed["proven_not_applicable_tests"]:
        failures.append(Failure(f"{label}: the witnessed proof rows are not the tests the seal states proven not applicable", "proofs"))
    missing = sorted(set(shown_not) - _suite_names(sealed["not_judged_tests"]))
    if missing:
        failures.append(Failure(f"{label}: proofs not shown that the seal does not name not judged: {missing}", "proofs"))
    return failures


def _score_hundredths(score: object) -> int | None:
    """A score in hundredths of a percent, or ``None`` when it is not a number
    from 0 to 100 of at most two decimals."""
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 100:
        return None
    hundredths = int(round(score * 100))
    return hundredths if hundredths / 100 == score else None


def _report_failures(label: str, sealed: dict, data: bytes) -> list[Failure]:
    """The failures of a service's QA run report against what the seal
    signed: its digest, its version, the run, attempt and build it names, a
    completed run, the grade, score and counts, and the modules it measured."""
    run = sealed["qa_run"]
    if hashlib.sha256(data).hexdigest() != run["report_sha256"]:
        return [Failure(f"{label}: the QA run report is not the one the seal signed (report_sha256)", "evidence_tampered")]
    report, parsed = _json_of(data)
    if not parsed:
        return [Failure(f"{label}: the QA run report is not JSON", "evidence_tampered")]
    if not isinstance(report, dict):
        return [Failure(f"{label}: the QA run report is not a report", "evidence_tampered")]
    pairs = (
        ("version", report.get("schema_id"), run["report_schema_id"]),
        ("QA run", report.get("qa_run_id"), run["qa_run_id"]),
        ("attempt", report.get("attempt"), run["attempt"]),
        ("build", report.get("compilation_id"), sealed["compilation_id"]),
        ("outcome", report.get("outcome"), "completed"),
        ("grade", report.get("grade_letter"), run["letter"]),
        ("score in hundredths", _score_hundredths(report.get("score_percent")), sealed.get("qa_score_hundredths")),
        ("tests passed", report.get("passed"), run["passed"]),
        ("tests applicable", report.get("applicable"), run["applicable"]),
        *((("source version", report.get("source_schema_id"), run["source_schema_id"]),)
          if "source_schema_id" in run else ()),
    )
    failures = [
        Failure(f"{label}: the QA run report states {what} {stated!r}, the seal {signed!r}", "evidence_tampered")
        for what, stated, signed in pairs if stated != signed
    ]
    if run.get("source_schema_id") == "qa-run-report/11":
        terminal = report.get("terminal_grade")
        signed_grade = dict(terminal) if isinstance(terminal, dict) else {}
        for key in ("score", "coverage", "security_coverage"):
            value = signed_grade.pop(key + "_percent", None)
            signed_grade[key + "_hundredths"] = _score_hundredths(value)
        if (not isinstance(terminal, dict) or signed_grade != run.get("terminal_grade")
                or terminal.get("letter") != run["letter"] or terminal.get("score_percent") != report.get("score_percent")):
            failures.append(Failure(f"{label}: the terminal QA grade disagrees with the seal", "evidence_tampered"))
    if failures:
        return failures
    measured = report.get("modules")
    if not isinstance(measured, list) or len(measured) != run["modules"]:
        count = len(measured) if isinstance(measured, list) else None
        failures.append(Failure(
            f"{label}: the QA run report measured {count!r} modules, the seal {run['modules']!r}", "evidence_tampered",
        ))
    finished = _field(report.get("provenance"), "finished_at")
    try:
        same_instant = _instant(finished, "report finished_at") == _instant(run["finished_at"], "seal finished_at")
    except ValueError:
        same_instant = False
    if not same_instant:
        failures.append(Failure(f"{label}: the QA run report finished at {finished!r}, the seal says {run['finished_at']!r}", "evidence_tampered"))
    reds = report.get("reds")
    suite = report.get("emitted_suite")
    if run["report_schema_id"] == QA_RUN_REPORT_SEALED:
        for problem in (_sealed_reds_problem(report, sealed["failed_tests"]),
                        _sealed_not_judged_problem(report, sealed["not_judged_tests"])):
            if problem is not None:
                return failures + [Failure(f"{label}: {problem}", "evidence_tampered")]
    elif not isinstance(reds, list) or not all(isinstance(red, dict) and isinstance(red.get("name"), str) for red in reds):
        return failures + [Failure(f"{label}: the QA run report names no reds", "evidence_tampered")]
    elif sorted(red["name"] for red in reds) != sealed["failed_tests"]:
        failures.append(Failure(f"{label}: the seal's failed tests are not the QA run report's reds", "evidence_tampered"))
    if suite is None:
        emitted_reds, not_tested, modules = [], [], None
    elif isinstance(suite, dict):
        emitted_reds, not_tested, modules = suite.get("reds"), suite.get("not_tested"), suite.get("modules")
    else:
        return failures + [Failure(f"{label}: the QA run report's emitted suite is not one", "evidence_tampered")]
    def module_names(rows: object) -> list[str] | None:
        if not isinstance(rows, list) or not all(
            isinstance(row, dict) and isinstance(row.get("module_id"), str) and isinstance(row.get("name"), str)
            for row in rows
        ):
            return None
        return sorted(f"{row['module_id']}::{row['name']}" for row in rows)
    emitted_names, not_tested_names = module_names(emitted_reds), module_names(not_tested)
    if emitted_names is None or not_tested_names is None:
        return failures + [Failure(f"{label}: the QA run report's emitted suite does not name its reds and tests not run", "evidence_tampered")]
    if emitted_names != run["emitted_failed_tests"]:
        failures.append(Failure(f"{label}: the seal's emitted suite failures are not the QA run report's", "evidence_tampered"))
    unnamed = sorted(set(not_tested_names) - _suite_names(sealed["not_judged_tests"]))
    if unnamed:
        failures.append(Failure(f"{label}: tests the QA run did not test that the seal does not name not judged: {unnamed}", "evidence_tampered"))
    if _report_predates_proofs(sealed):
        return failures
    failures += _report_proof_failures(label, sealed, modules)
    return failures


def _sealed_outcomes_problem(report: dict) -> str | None:
    """Why the three counts a sealed QA run report states are not those of its
    lists (each already read as test references), or ``None``."""
    if any(row["outcome"] not in COUNTED_OUTCOMES for row in report["outside_plan_reds"]):
        return "the sealed QA run report lists a check outside the plan that did not fail or crash"
    stated = report["outcomes"]
    if not (isinstance(stated, dict) and set(stated) == set(OUTCOME_COUNTS)
            and all(_whole(count) for count in stated.values())):
        return "the sealed QA run report's counts are not exactly " + ", ".join(OUTCOME_COUNTS)
    scored = [row["outcome"] for row in report["reds"] + report["outside_plan_reds"]]
    listed = {outcome: scored.count(outcome) for outcome in COUNTED_OUTCOMES}
    listed["advisory"] = sum(1 for row in report["advisory_reds"] if row["outcome"] in COUNTED_OUTCOMES)
    if stated != listed:
        return "the sealed QA run report's counts are not the ones of the tests it lists"
    return None


def _sealed_reds_problem(report: dict, failed: list) -> str | None:
    """Why the reds of a sealed QA run report are not the UTS tests the seal
    names failed, or ``None``: each red (and each advisory red) is exactly a
    module, a tier's tenant name, its family, an opaque id, a category and an
    outcome, in the order of their canonical bytes, no id twice; the ids of
    the reds are the ids the seal names failed, each with the same module,
    tier and family. A test is in one list only. A report that states the
    checks outside its plan names them the same way, each failed or crashed,
    and states with them the run's three counts, which are the lists'.
    Nothing the report holds is repeated in the text."""
    lists = {"reds": report.get("reds"), "advisory reds": report.get("advisory_reds")}
    if ("outside_plan_reds" in report) != ("outcomes" in report):
        return "the sealed QA run report states its checks outside the plan or its three counts without the other"
    if "outcomes" in report:
        lists["checks outside the plan"] = report["outside_plan_reds"]
    for what, rows in lists.items():
        if not (isinstance(rows, list) and all(
            isinstance(row, dict) and set(row) == SEALED_RED_FIELDS
            and all(isinstance(row[f], str) and row[f] and row[f].isprintable() for f in SEALED_RED_FIELDS)
            and row["tier_category"] in UTS_FAMILIES and _TEST_ID.fullmatch(row["id"])
            for row in rows
        )):
            return f"the sealed QA run report's {what} are not each a test reference with its category and outcome"
        keys = [_test_ref_bytes(row) for row in rows]
        if keys != sorted(set(keys)) or len({row["id"] for row in rows}) != len(rows):
            return f"the sealed QA run report's {what} are not each once, in order"
    ids = [row["id"] for rows in lists.values() for row in rows]
    if len(set(ids)) != len(ids):
        return "the sealed QA run report names one test in two of its lists"
    if "outcomes" in report:
        problem = _sealed_outcomes_problem(report)
        if problem is not None:
            return problem
    reds = {row["id"]: (row["module_id"], row["tier"], row["tier_category"]) for row in lists["reds"]}
    named = {ref["id"]: (ref["module_id"], ref["tier"], ref["tier_category"]) for ref in failed if ref["kind"] == "uts"}
    if set(reds) != set(named):
        return "the seal's failed tests are not the sealed QA run report's reds, by id"
    if reds != named:
        return "a failed test the seal names has another module, tier or family than its red in the sealed QA run report"
    return None


def _not_judged_rows_hold(rows: object) -> bool:
    """Whether ``rows`` are each a test a sealed QA run report did not
    judge: a tier's tenant name, its family, an opaque id and why (not
    probed, with what kept it from running, or its surface absent, with no
    cause)."""
    return isinstance(rows, list) and all(
        isinstance(row, dict) and set(row) == SEALED_NOT_JUDGED_FIELDS
        and all(isinstance(row[f], str) and row[f] and row[f].isprintable() for f in ("id", "tier", "tier_category"))
        and row["tier_category"] in UTS_FAMILIES and _TEST_ID.fullmatch(row["id"]) is not None
        and row["why"] in NOT_JUDGED_WHY
        and (row["why"] == "not_probed") == (isinstance(row["cause"], str) and bool(row["cause"]))
        and (row["cause"] is None or row["cause"] in NOT_JUDGED_CAUSES)
        for row in rows
    )


def _sealed_not_judged_problem(report: dict, not_judged: list) -> str | None:
    """Why the tests a sealed QA run report did not judge are not the UTS
    tests the seal names not judged, or ``None``: in each module's ruling,
    the rows hold (:func:`_not_judged_rows_hold`), in the order of their
    canonical bytes, no id twice; their ids are the UTS ids the seal names
    not judged, each with the module it sits in and the same tier and
    family. A report made before qa-run-report/4 rules no module, and the
    seal names no UTS test not judged. Nothing the report holds is repeated
    in the text."""
    rows_by_id: dict[str, tuple[str, str, str]] = {}
    modules = report.get("modules")
    for module in modules if isinstance(modules, list) else []:
        judgement = module.get("judgement") if isinstance(module, dict) else None
        if judgement is None:
            continue
        rows = judgement.get("not_judged") if isinstance(judgement, dict) else None
        if not (isinstance(module.get("module_id"), str) and _not_judged_rows_hold(rows)):
            return "the sealed QA run report's tests not judged are not each a test reference with why"
        keys = [_test_ref_bytes(row) for row in rows]
        if keys != sorted(set(keys)):
            return "the sealed QA run report's tests not judged are not each once, in order"
        for row in rows:
            if row["id"] in rows_by_id:
                return "the sealed QA run report names a test not judged twice"
            rows_by_id[row["id"]] = (module["module_id"], row["tier"], row["tier_category"])
    named = {ref["id"]: (ref["module_id"], ref["tier"], ref["tier_category"])
             for ref in not_judged if ref["kind"] == "uts"}
    if set(rows_by_id) != set(named):
        return "the UTS tests not judged are not the sealed QA run report's, by id"
    if rows_by_id != named:
        return "a test not judged has another module, tier or family than in the sealed QA run report"
    return None


#: The fields of one module of a qa-run-report/2's emitted suite, exactly.
REPORT_MODULE_FIELDS = frozenset({"module_id", "collected_test_ids", "collected_test_ids_sha256",
                                  "proven_not_applicable"})


def collected_test_ids_sha256(test_ids: list[str]) -> str:
    """The hex sha256 of the tests a module collected: the JSON array of the
    ids sorted by code point, no whitespace, UTF-8."""
    text = json.dumps(sorted(test_ids), ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _report_proof_failures(label: str, sealed: dict, modules: object) -> list[Failure]:
    """The failures of a qa-run-report/2's modules against the seal: the
    seal's collected digests are the report's, every module states its proof
    rows, and the proof rows file the seal digests is those rows, each with
    its module, rebuilt byte for byte."""
    if not (isinstance(modules, list) and all(
        isinstance(module, dict) and isinstance(module.get("module_id"), str)
        and set(module) == REPORT_MODULE_FIELDS
        for module in modules
    )):
        return [Failure(f"{label}: the QA run report does not state its modules' collected tests and proofs", "evidence_tampered")]
    for module in modules:
        ids = module["collected_test_ids"]
        if ids is not None and not _names_in_order(ids):
            return [Failure(f"{label}: the QA run report's collected tests for {module['module_id']} are not "
                            "strictly ordered test ids", "evidence_tampered")]
        if module["collected_test_ids_sha256"] != (None if ids is None else collected_test_ids_sha256(ids)):
            return [Failure(f"{label}: the QA run report's collected test digest for {module['module_id']} is not "
                            "the digest of the tests it collected", "evidence_tampered")]
    collected = {module["module_id"]: module["collected_test_ids_sha256"] for module in modules}
    if len(collected) != len(modules) or collected != sealed["collected_node_ids_sha256"]:
        return [Failure(f"{label}: the seal's collected test digests are not the QA run report's", "evidence_tampered")]
    unstated = sorted(module["module_id"] for module in modules if module["proven_not_applicable"] is None)
    if unstated:
        return [Failure(f"{label}: the QA run report states no proofs for {unstated}, and the seal states a count", "evidence_tampered")]
    rows = []
    for module in modules:
        if not isinstance(module["proven_not_applicable"], list) or not all(
            isinstance(row, dict) for row in module["proven_not_applicable"]
        ):
            return [Failure(f"{label}: the QA run report's proofs for {module['module_id']} are not rows", "evidence_tampered")]
        rows += [dict(row, module_id=module["module_id"]) for row in module["proven_not_applicable"]]
    rows.sort(key=lambda row: (str(row.get("module_id")), str(row.get("test_id"))))
    if hashlib.sha256(_canonical_seal_bytes(rows)).hexdigest() != sealed["proof_rows_sha256"]:
        return [Failure(f"{label}: the proof rows the seal digests are not the QA run report's", "evidence_tampered")]
    return []


def evidence_findings(
    root: Path, statement: dict, statement_bytes: bytes,
) -> tuple[list[str], list[Failure]]:
    """The lines and failures of checking the evidence bundle ``root``
    against a verified seal statement; every check is named in a line."""
    services = statement.get("services") if isinstance(statement.get("services"), list) else []
    try:
        held = read_evidence(root, len(services))
    except (EvidenceRefused, OSError) as refused:
        return [], [Failure(f"evidence: {refused}", "evidence_refused")]
    failures, gone = _manifest_failures(held, statement, statement_bytes)
    if any(failure.reason_class == "evidence_refused" for failure in failures):
        return [], failures
    lines = [f"[OK] evidence: {len(held)} file(s) read from {_shown(str(root))}, none through a link, each within its bound"]
    if not failures:
        lines.append("[OK] evidence: the manifest names exactly the files held, each by its digest and size")
    expected: set[str] = set()
    if statement.get("schema_id") in SEAL_STATEMENTS_WITH_BASIS:
        for index, sealed in enumerate(services):
            label = sealed.get("name", f"services[{index}]")
            checks = []
            if sealed["basis"] == "qa_run":
                checks.append((f"qa-runs/{sealed['compilation_id']}/report.json", _report_failures, "QA run report"))
            if sealed["proven_not_applicable_count"] is not None:
                checks.append((f"proofs/{sealed['compilation_id']}.json", _proofs_failures, "proof rows"))
            for name, check, what in checks:
                expected.add(name)
                if name not in held:
                    entry = gone.get(name)
                    if entry is None:
                        failures.append(Failure(
                            f"{label}: the bundle neither holds its {what} {name} nor lists it absent",
                            "evidence_tampered",
                        ))
                    else:
                        # The manifest is not signed, and what the seal rests on is kept while the seal
                        # exists: a file whose digest the statement signs listed absent is never a reason
                        # to leave it unchecked.
                        failures.append(Failure(
                            f"{label}: the bundle lists its {what} {name} absent "
                            f"({_shown(entry['state'])}: {_shown(entry['reason'])}), and the seal rests on it",
                            "evidence_absent",
                        ))
                    continue
                found = check(label, sealed, held[name])
                failures += found
                if not found:
                    lines.append(f"[OK] {label}: {what} {name} is the one the seal signed, and agrees with it")
    stray = sorted(name for name in held if (_QA_RUN_REPORT_FILE.fullmatch(name) or _PROOFS_FILE.fullmatch(name))
                   and name not in expected)
    if stray:
        failures.append(Failure(f"evidence: files the seal does not rest on: {_shown(stray)}", "evidence_tampered"))
    return lines, failures


def unchecked_evidence_lines(statement: dict) -> list[str]:
    """What a seal-statement/7 rests on that was not checked because no
    evidence bundle was given: said plainly, never left to a bare OK."""
    if statement.get("schema_id") not in SEAL_STATEMENTS_WITH_BASIS:
        return []
    return [
        f"[NOT CHECKED] {sealed.get('name', f'services[{index}]')}: QA run report and proof rows not checked: "
        "no evidence given (--evidence)"
        for index, sealed in enumerate(statement["services"])
        if isinstance(sealed, dict) and (sealed.get("basis") == "qa_run" or sealed.get("proven_not_applicable_count") is not None)
    ]


def verify_binding(
    bundle: Path, attestations: list[tuple[str, Path]], published_path: Path | None, keys: list[dict],
    accept: str = PRODUCTION, evidence: Path | None = None, failed: list[Failure] | None = None,
) -> bool:
    """Print the verdict of binding each delivered attestation to the seal
    (and the published attestation, when given); whether all of it held.
    Every check that can run does: the [OK] lines say what was verified and
    the [FAIL] lines what was not. The failures, with their classes, are
    added to ``failed`` when given."""
    lines: list[str] = []
    try:
        statement, seal_lines, statement_bytes = read_signed_seal(bundle, keys, accept)
    except BindingRefused as refusal:
        refused = [refusal.failure]
    except (OSError, ValueError, RecursionError) as refusal:
        refused = [Failure(str(refusal), "signature")]
    else:
        refused = []
    if refused:
        if failed is not None:
            failed += refused
        _say(f"[FAIL] {refused[0].text}")
        return False
    lines += seal_lines
    floor_lines, failures = seal_floor_findings(statement)
    signed_lines, signed_failures = evidence_signature_findings(statement)
    lines += signed_lines + floor_lines
    if evidence is None:
        lines += unchecked_evidence_lines(statement)
    elif not failures:
        evidence_lines, evidence_failures = evidence_findings(evidence, statement, statement_bytes)
        lines += evidence_lines
        failures += evidence_failures
    else:
        lines.append("[NOT CHECKED] evidence: not read, the signed statement is refused")
    failures += signed_failures
    published = None
    if published_path is not None:
        published, published_lines, published_failures = _published_for_binding(published_path, keys, accept)
        lines += published_lines
        failures += published_failures
    if published is not None and len(attestations) != 1:
        failures.append(Failure(
            "a published attestation is one build's: name exactly one --attestation with it", "attestation_identity",
        ))
        published = None
    for service, path in attestations:
        try:
            failures += bind_attestation(service, path, statement, published, lines)
        except (OSError, ValueError, RecursionError) as exc:
            failures.append(Failure(f"{service}: cannot read {path}: {exc}", "attestation_identity"))
    for line in lines:
        _say(line)
    for failure in failures:
        _say(f"[FAIL] {failure.text}")
    if failed is not None:
        failed += failures
    return not failures


#: What ``--verdict-json`` writes for a failure that carries no class: a
#: name outside :data:`REASON_CLASSES`, so a harness comparing classes fails.
UNCLASSIFIED = "unclassified"


def verdict_document(passed: bool, failed: list[Failure], key_class: str) -> dict:
    """The verdict of a binding as ``--verdict-json`` writes it: VERIFIED
    exactly when no check failed, the sorted distinct reason classes of the
    failures, and the class of the keys it was reached with. A failure that is
    not a :class:`Failure` is written as ``unclassified``, never dropped."""
    classes = sorted({failure.reason_class if isinstance(failure, Failure) else UNCLASSIFIED for failure in failed})
    return {
        "verdict": "VERIFIED" if passed and not failed else "FAILED",
        "reason_classes": classes,
        "key_class": key_class,
    }


#: What ``--verdict-json`` holds from the start of a run until its verdict
#: is reached: a run that stops before it (keys refused, usage refused, an
#: error) never leaves an earlier verdict at the path.
ABORTED_VERDICT = {"verdict": "FAILED", "reason_classes": [UNCLASSIFIED], "key_class": None}
#: What it holds of a run whose keys file is missing or refused.
KEYS_REFUSED_VERDICT = {"verdict": "FAILED", "reason_classes": ["key"], "key_class": None}


def write_verdict_json(path: Path, document: dict) -> None:
    """Write ``document`` to ``path`` whole: to a file beside it, then moved
    over it, so a reader never sees half of one."""
    partial = path.with_name(path.name + ".partial")
    partial.write_text(json.dumps(document, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(partial, path)


def _attestation_argument(value: str) -> tuple[str, Path]:
    service, separator, path = value.partition("=")
    if not separator or not service or not path:
        raise argparse.ArgumentTypeError("name the service: <service>=<fingerprint_attestation.json>")
    return service, Path(path)


def load_trusted_keys(path: Path, verdict_json: Path | None = None) -> TrustedKeys:
    """The keys of the keys file at ``path`` and where they were read from;
    exits 1 naming why when the file is missing or refused, the verdict
    written to ``verdict_json`` when given."""
    source = path.resolve()
    if verdict_json is not None:
        write_verdict_json(verdict_json, KEYS_REFUSED_VERDICT)
    if not source.is_file():
        _say(f"ERROR: Keys file not found: {source}")
        sys.exit(1)
    try:
        return trusted_keys_of(read_json(source), str(source))
    except (OSError, ValueError) as exc:
        _say(f"[FAIL] keys file refused: {exc}")
        _say("VERIFICATION FAILED")
        sys.exit(1)


def keys_line(trusted: TrustedKeys) -> str:
    return f"Keys: {trusted.source} ({trusted.key_class} keys)"


def compared_envelope(
    label: str, evidence: dict, keys: list[dict], accept: str, allow_unsigned: bool, notes: list[str],
) -> bool:
    """Print the envelope of a delivered attestation that is being compared,
    apart from the comparison, and record it in ``notes``. An unsigned one is
    compared only with ``allow_unsigned``: without it, it fails by name.
    Whether it passes otherwise is the comparison's to say."""
    suffix = f"  ({label})" if label else ""
    verified, message = check_delivered_attestation(evidence, keys, accept)
    if "signature" not in evidence and not allow_unsigned:
        _say(f"[FAIL] delivered attestation: {message}; --allow-unsigned compares an unsigned attestation{suffix}")
        return False
    notes.append(message if verified else f"NOT verified: {message}")
    _say(f"{'[OK]' if verified else '[NOTE]'} delivered attestation: {notes[-1]}{suffix}")
    return True


def determinism_lines(comparison: Comparison) -> list[str]:
    """The determinism verdict of a comparison, from the reproducible block
    alone, and what a difference in the attested fields means."""
    if not comparison.reproducible_keys:
        return []
    if comparison.reproducible_compared == 0:
        return ["[FAIL] determinism: no value of the reproducible block was compared"]
    lines = [
        f"[OK] determinism: the reproducible block is identical ({comparison.reproducible_compared} values)"
        if comparison.reproducible_identical
        else "[FAIL] determinism: the reproducible block differs: these builds did not reproduce"
    ]
    if comparison.states_baseline and not comparison.same_baseline:
        lines.append(f"[NOTE] terminal_gate_verdict_hash {DIFFERENT_BASELINES}")
    if comparison.only_attested_differ:
        if not comparison.states_baseline:
            lines.append(
                "[NOTE] attested fields differ; these documents predate the regression baseline, "
                "so this is not evidence of a determinism break"
            )
        elif comparison.same_baseline:
            lines.append("[NOTE] attested fields differ under the same regression baseline")
        else:
            lines.append("[NOTE] attested fields differ; the builds ruled against different baselines")
    return lines


def exit_with_verdict(
    passed: bool, trusted: TrustedKeys, failed: str, held: str = "Every check above passed.",
    banner: str = "VERIFICATION PASSED",
) -> None:
    """Print the verdict, naming the keys it was reached with, and exit: 0
    only when every check passed against production keys; NOT_PRODUCTION_EXIT,
    with the label the keys file gives, when it passed against keys of any
    other class; 1 when a check failed."""
    _say()
    _say("=" * 60)
    if not passed:
        _say("VERIFICATION FAILED")
        _say(failed)
        _say(keys_line(trusted))
        sys.exit(1)
    if trusted.key_class != PRODUCTION:
        _say(f"{trusted.label} — not a production attestation")
        _say(f"Every check above held against {trusted.key_class!r} keys, which are NOT production keys.")
        _say(keys_line(trusted))
        sys.exit(NOT_PRODUCTION_EXIT)
    _say(banner)
    _say(held)
    _say(keys_line(trusted))
    sys.exit(0)


def _document(path: Path) -> dict:
    """The JSON object ``path`` holds; exits 1 naming why when it is none."""
    try:
        return read_json(path)
    except (OSError, ValueError) as exc:
        _say(f"[FAIL] cannot read {path}: {exc}")
        _say("VERIFICATION FAILED")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Verify DevMatrix build fingerprints",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Verify spec and output against fingerprint
  python verify_fingerprint.py -f build_fingerprint.json -s spec.md -o generated/

  # Compare two fingerprints (from different runs)
  python verify_fingerprint.py -f fingerprint1.json --compare fingerprint2.json
        """
    )

    parser.add_argument(
        "-f", "--fingerprint",
        type=Path,
        help="Path to a fingerprint JSON (build output or evidence pack)"
    )

    parser.add_argument(
        "-s", "--spec",
        type=Path,
        help="Path to specification file (to verify spec_hash)"
    )

    parser.add_argument(
        "-o", "--output",
        type=Path,
        help="Path to generated output directory (to verify code_bundle_hash)"
    )

    parser.add_argument(
        "--compare",
        type=Path,
        help="Path to another document of the same schema to compare, field by field (for determinism testing)"
    )

    parser.add_argument(
        "--keys",
        type=Path,
        default=KEYS_FILE,
        help="Published public keys (default: keys.json next to this script)"
    )

    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Accept a flat build_fingerprint.json that carries no signature (hashes only)"
    )

    parser.add_argument(
        "--seal",
        type=Path,
        help="A platform seal's verification bundle (unzipped directory): bind each --attestation to it"
    )

    parser.add_argument(
        "--attestation",
        type=_attestation_argument,
        action="append",
        default=[],
        metavar="SERVICE=FILE",
        help="A build's delivered verification/<run>/fingerprint_attestation.json, named by its service"
    )

    parser.add_argument(
        "--evidence",
        type=Path,
        help="The seal's evidence bundle (unzipped directory): check the QA run reports and proof rows a seal-statement/7 rests on"
    )

    parser.add_argument(
        "--verdict-json",
        type=Path,
        help="With --seal: also write the verdict, each failure's reason class and the keys' class to this JSON file"
    )

    parser.add_argument(
        "--published",
        type=Path,
        help="The published attestation of the same build (attestations/<job>.json)"
    )

    args = parser.parse_args()

    if (args.seal is not None or args.attestation or args.published is not None or args.evidence is not None
            or args.verdict_json is not None):
        if args.verdict_json is not None:
            write_verdict_json(args.verdict_json, ABORTED_VERDICT)
        if args.seal is None or not args.attestation or args.fingerprint is not None:
            parser.error("--seal takes one or more --attestation SERVICE=FILE (and optionally --published, --evidence "
                         "and --verdict-json), without --fingerprint")
        trusted = load_trusted_keys(args.keys, args.verdict_json)
        if args.verdict_json is not None:
            write_verdict_json(args.verdict_json, ABORTED_VERDICT)
        _say("=" * 60)
        _say("DevMatrix Seal and Attestation Verification")
        _say("=" * 60)
        _say(keys_line(trusted))
        failed: list[Failure] = []
        passed = verify_binding(
            args.seal, args.attestation, args.published, trusted.keys, trusted.key_class, args.evidence, failed,
        )
        if args.verdict_json is not None:
            write_verdict_json(args.verdict_json, verdict_document(passed, failed, trusted.key_class))
        exit_with_verdict(passed, trusted, "At least one check above failed: see the [FAIL] lines.")
    if args.fingerprint is None:
        parser.error("name a --fingerprint, or a --seal with its --attestation files")

    # Load primary fingerprint
    if not args.fingerprint.exists():
        _say(f"ERROR: Fingerprint file not found: {args.fingerprint}")
        sys.exit(1)

    evidence = _document(args.fingerprint)
    fingerprint = flatten_fingerprint(evidence)
    trusted = load_trusted_keys(args.keys)
    keys, accept = trusted.keys, trusted.key_class

    _say("=" * 60)
    _say("DevMatrix Build Fingerprint Verification")
    _say("=" * 60)
    _say(keys_line(trusted))
    _say()
    _say(f"Fingerprint: {args.fingerprint}")
    print_identity(evidence)
    _say()

    #: A delivered attestation compared with another: the comparison decides,
    #: and the envelope of each is stated apart.
    envelope_notes: list[str] = []
    if is_delivered_attestation(signed_payload(evidence)):
        if args.compare:
            all_passed = compared_envelope("", evidence, keys, accept, args.allow_unsigned, envelope_notes)
        else:
            verified, message = check_delivered_attestation(evidence, keys, accept)
            _say(f"{'[OK]' if verified else '[FAIL]'} delivered attestation: {message}")
            all_passed = verified
    else:
        all_passed = check_signature(
            "", evidence, keys, args.allow_unsigned, accept
        )
        if not check_attestation("", evidence, keys, accept):
            all_passed = False

    # Mode 1: Compare two fingerprints
    if args.compare:
        if not args.compare.exists():
            _say(f"ERROR: Comparison fingerprint not found: {args.compare}")
            sys.exit(1)

        evidence2 = _document(args.compare)
        _say(f"Comparing with: {args.compare}")
        print_identity(evidence2)
        if is_delivered_attestation(signed_payload(evidence2)):
            if not compared_envelope(
                str(args.compare), evidence2, keys, accept, args.allow_unsigned, envelope_notes,
            ):
                all_passed = False
        else:
            if not check_signature(
                str(args.compare), evidence2, keys, args.allow_unsigned, accept
            ):
                all_passed = False
            if not check_attestation(str(args.compare), evidence2, keys, accept):
                all_passed = False
        _say()

        try:
            comparison = compare_fingerprints(signed_payload(evidence), signed_payload(evidence2))
        except ComparisonRefused as refused:
            _say(f"[FAIL] comparison: {refused}")
            all_passed = False
        else:
            _say(
                f"Compared by the {comparison.schema} table: {comparison.compared} values, "
                f"identical: {comparison.identical}"
            )
            for path, reason in sorted(comparison.excluded.items()):
                _say(f"[--] {path}: not compared ({reason})")
            if comparison.compared == 0:
                _say("[FAIL] comparison: no value compared, so none was shown identical")
            for difference in comparison.differences:
                _say(f"[FAIL] {difference}")
            for line in determinism_lines(comparison):
                _say(line)
            if comparison.passed:
                _say(f"[OK] every compared value is identical ({comparison.compared})")
            else:
                all_passed = False

    # Mode 2: Verify against actual files
    else:
        if args.spec:
            if not args.spec.exists():
                _say(f"ERROR: Spec file not found: {args.spec}")
                sys.exit(1)

            passed, message = verify_spec_hash(fingerprint, args.spec)
            status = "[OK]" if passed else "[FAIL]"
            _say(f"{status} {message}")
            if not passed:
                all_passed = False

        if args.output:
            if not args.output.exists():
                _say(f"ERROR: Output directory not found: {args.output}")
                sys.exit(1)

            passed, message = verify_code_bundle_hash(fingerprint, args.output)
            status = "[OK]" if passed else "[FAIL]"
            _say(f"{status} {message}")
            if not passed:
                all_passed = False

        if not args.spec and not args.output:
            _say("No verification targets specified.")
            _say("Use --spec and/or --output to verify hashes.")
            _say("Use --compare to compare two fingerprints.")

    held, banner = "Every check above passed.", "VERIFICATION PASSED"
    if envelope_notes:
        unverified = sum(note.startswith("NOT verified") for note in envelope_notes)
        held = (
            "The comparison passed: the verdict is the comparison's. "
            + (f"NOT verified: {unverified} of the {len(envelope_notes)} delivered attestations compared "
               "(see [NOTE] above)." if unverified else "Each delivered attestation compared is verified.")
        )
        if unverified:
            banner = f"COMPARISON PASSED ({unverified} of {len(envelope_notes)} delivered attestations NOT verified)"
    exit_with_verdict(all_passed, trusted, "At least one check above failed: see the [FAIL] lines.", held, banner)


if __name__ == "__main__":
    main()
