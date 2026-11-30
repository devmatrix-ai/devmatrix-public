"""The public verifier judges every edit of the shared seal vectors
as the set states the bundled verifier does: by verdict and reason class. The
edits are made by ``sweep.py``, which the set carries and its pin covers."""

import contextlib
import io
import json
import tempfile
import types
import unittest
from pathlib import Path

import verify_fingerprint as vf

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "conformance" / "seal-verifier-vectors"
#: Read, never imported: an import would write its bytecode inside the set.
sweep = types.ModuleType("seal_verifier_sweep")
exec(compile((VECTORS / "sweep.py").read_bytes(), str(VECTORS / "sweep.py"), "exec"), sweep.__dict__)


def _keys(path: Path) -> vf.TrustedKeys:
    return vf.trusted_keys_of(vf.read_json(path), str(path))


def _judge(seal: Path, evidence: "Path | None", downloads: dict[str, Path]) -> list[str]:
    trusted = _keys(VECTORS / "keys.fixture.json")
    failed: list[vf.Failure] = []
    with contextlib.redirect_stdout(io.StringIO()):
        held = vf.verify_binding(seal, list(downloads.items()), None, trusted.keys, trusted.key_class, evidence, failed)
    if held is bool(failed):
        raise AssertionError("the verdict is not what its failures say")
    return sorted({failure.reason_class for failure in failed})


def _reads_keys(path: Path) -> bool:
    try:
        _keys(path)
    except ValueError:
        return False
    return True


class EveryEdit(unittest.TestCase):
    def test_every_edit_is_judged_as_the_set_states(self) -> None:
        """MUT-RED: a check dropped, or one that raises; no edit judged."""
        stated = json.loads((VECTORS / "SWEEP.json").read_bytes())
        self.assertEqual(stated["schema"], sweep.SCHEMA)
        with tempfile.TemporaryDirectory() as work:
            answers = sweep.swept(VECTORS, stated["vectors"], Path(work), _judge, _reads_keys)
        self.assertEqual(sweep.differences(stated, answers), [])
        judged = [answer for held in answers.values() for each in held.values() for answer in each]
        self.assertGreater(len(judged), 11000)
        self.assertNotIn(sweep.RAISED, judged)
        self.assertGreater(sum(bool(answer) for answer in judged), 9000)


if __name__ == "__main__":
    unittest.main()
