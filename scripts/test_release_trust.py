"""The key check that release.yml runs before it builds."""
import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from check_release_trust import KEY_LENGTH, KEY_PREFIX, check

ROOT = Path(__file__).resolve().parents[1]
STAGING = ROOT / "app/trust/staging.json"


def key(fill, length=KEY_LENGTH, prefix=KEY_PREFIX):
    return base64.b64encode(prefix + fill * (length - len(prefix))).decode()


class ReleaseTrustTest(unittest.TestCase):
    def run_check(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "production.json"
            path.write_text(text if isinstance(text, str) else json.dumps(text))
            with contextlib.redirect_stdout(io.StringIO()) as log:
                check(path, STAGING)
            return log.getvalue()

    def refuses(self, text, reason):
        with self.assertRaisesRegex(SystemExit, reason):
            self.run_check(text)

    def test_accepts_a_key_of_its_own(self):
        self.run_check({"witness_key": key(b"a"), "seen_witness_key": "", "deployment": "", "notice_keys": []})
        self.run_check({"witness_key": key(b"a"), "seen_witness_key": key(b"b")})

    def test_says_when_there_is_no_second_witness(self):
        for keys in ({"witness_key": key(b"a")}, {"witness_key": key(b"a"), "seen_witness_key": ""}):
            self.assertIn("seen_witness_key is empty", self.run_check(keys))
        self.assertNotIn("seen_witness_key", self.run_check({"witness_key": key(b"a"), "seen_witness_key": key(b"b")}))

    def test_refuses_an_empty_or_missing_key(self):
        for keys in ({}, {"witness_key": ""}, {"witness_key": None}, {"witness_key": "", "seen_witness_key": key(b"b")}):
            self.refuses(keys, "witness_key is empty")

    def test_refuses_the_staging_key(self):
        staging = json.loads(STAGING.read_text())["witness_key"]
        self.refuses({"witness_key": staging}, "witness_key is a staging key")
        self.refuses({"witness_key": key(b"a"), "seen_witness_key": staging}, "seen_witness_key is a staging key")

    def test_refuses_what_is_no_key(self):
        for value in ("WITNESS_KEY", key(b"a", KEY_LENGTH - 1), key(b"a", prefix=b"other"), key(b"a") + "\n", ["x"]):
            self.refuses({"witness_key": value}, "not a witness public key")

    def test_refuses_a_broken_file(self):
        self.refuses("{", "Cannot read")
        self.refuses("[]", "one JSON object")


if __name__ == "__main__":
    unittest.main()
