"""Exercise the signing step of release.yml without keys, and check what a run may make public."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SIGNING_STEP = "Sign Play bundle and GitHub/F-Droid APKs and verify signatures and certificate fingerprint"


def workflow_step(name):
    lines = (ROOT / ".github/workflows/release.yml").read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    start = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |") + 1
    script = []
    for line in lines[start:]:
        if line and not line.startswith("          "):
            break
        script.append(line[10:])
    return "\n".join(script)


class SignedBundleTest(unittest.TestCase):
    """Runs the bundle check of the signing step against rows in jarsigner's own column format."""

    FINGERPRINT = "ab" * 32

    def check(self, flags):
        script = workflow_step(SIGNING_STEP)
        head = 'python3 - "${aab_out}" "${EXPECTED_CERT_SHA256}" <<\'PY\'\n'
        self.assertEqual(script.count(head), 1)
        block = script.split(head, 1)[1].split("\nPY\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sizes = {"small.pb": 628, "five.pb": 99999, "six.dex": 100000, "seven.dex": 2250224, "map file": 21702864}
            with zipfile.ZipFile(root / "app.aab", "w") as bundle:
                for name in sizes:
                    bundle.writestr(name, "x")
            rows = [f"{flags.get(name, 'sm')}    {size:>6} Wed Dec 31 19:00:00 EST 1969 {name}"
                    for name, size in sizes.items()]
            (root / "rows").write_text("\n".join(rows + ["", "jar verified.", ""]))
            (root / "bin").mkdir()
            for tool, body in (("jarsigner", f"cat '{root}/rows'"), ("keytool", f"echo 'SHA256: {self.FINGERPRINT}'")):
                (root / "bin" / tool).write_text(f"#!/bin/sh\n{body}\n")
                (root / "bin" / tool).chmod(0o755)
            return subprocess.run(
                [sys.executable, "-c", block, str(root / "app.aab"), self.FINGERPRINT],
                env=dict(os.environ, PATH=f"{root}/bin:{os.environ['PATH']}"), capture_output=True, text=True,
            )

    def test_reads_entries_of_every_size(self):
        result = self.check({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5 entries signed", result.stdout)

    def test_refuses_an_entry_that_is_not_signed(self):
        for name in ("small.pb", "seven.dex"):
            for flags in ("? ", "  ", " m"):
                result = self.check({name: flags})
                self.assertNotEqual(result.returncode, 0, (name, flags))
                self.assertIn(name, result.stderr)

    def test_apksigner_writes_no_extra_file(self):
        # With v4 on, apksigner leaves an .idsig beside each APK, and publishing accepts only the listed assets.
        script = workflow_step(SIGNING_STEP)
        self.assertEqual(script.count('"${apksigner}" sign'), 1)
        self.assertIn("--v4-signing-enabled false", script)


class BuildOnlyTest(unittest.TestCase):
    """A run makes nothing public unless it was started with `publish`."""

    WORKFLOW = (ROOT / ".github/workflows/release.yml").read_text()

    def test_publish_is_off_by_default(self):
        publish = self.WORKFLOW.split("\n      publish:\n", 1)[1].split("\n      upload_play:\n", 1)[0]
        self.assertIn("\n        default: false\n", publish)
        self.assertIn("\n        type: boolean", publish)
        upload_play = self.WORKFLOW.split("\n      upload_play:\n", 1)[1].split("\n\npermissions:", 1)[0]
        self.assertIn("\n        default: false\n", upload_play)
        self.assertIn("\n        type: boolean", upload_play)

    def test_every_public_step_needs_publish(self):
        job = self.WORKFLOW.split("\n  sign-and-publish:\n", 1)[1].split("\n  publish-play:\n", 1)
        public = [step for step in job[0].split("\n      - ")[1:]
                  if any(mark in step for mark in ("attest-build-provenance", "git/refs", "gh release", "draft=false"))]
        self.assertEqual(len(public), 2)
        for step in public:
            self.assertIn("\n        if: ${{ inputs.publish }}\n", step)
        self.assertIn("\n    if: github.ref == 'refs/heads/main' && (inputs.publish || inputs.upload_play)\n", job[1])
        # Nothing before the signing job can write to the repository.
        self.assertNotIn("contents: write", self.WORKFLOW.split("\n  sign-and-publish:\n", 1)[0])

    def test_the_bundle_is_kept_in_both_kinds_of_run(self):
        step = self.WORKFLOW.split("- name: Keep the signed Play bundle\n", 1)[1].split("\n      - ", 1)[0]
        self.assertNotIn("if: ", step.replace("if-no-files-found: ", ""))
        self.assertIn("path: release-dist/*-play.aab", step)

    def test_the_key_is_checked_before_the_build(self):
        check = self.WORKFLOW.index("python3 scripts/check_release_trust.py app/trust/production.json app/trust/staging.json")
        self.assertLess(check, self.WORKFLOW.index(":app:bundleKrotriPlayRelease"))


if __name__ == "__main__":
    unittest.main()
