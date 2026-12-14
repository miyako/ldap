"""Static Windows signing tests: synthetic PE bytes and evidence never execute or sign."""
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_provenance
import ci_config
import package_component
import verify_signed_windows_artifact as verifier
from build_provenance import record, record_signed, verify

from test_delivery import synthetic_pe, synthetic_universal


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def synthetic_signed_pe():
    result = bytearray(synthetic_pe())
    result.extend(b"\0" * 128)
    # Nonzero Security directory (entry 4) marks the PE as Authenticode-signed.
    struct.pack_into("<II", result, 64 + 24 + 144, 0, 4)
    return bytes(result)


def synthetic_evidence(original, signed, name):
    return {
        "schema_version": 1,
        "source": {
            "repository": "miyako/ldap", "repository_id": 1453251600,
            "owner_id": 1725068,
            "workflow_ref": "miyako/ldap/.github/workflows/publish.yml@refs/heads/main",
            "service_workflow_ref": verifier.CENTRAL_WORKFLOW,
            "policy_ref": verifier.CENTRAL_POLICY, "policy_sha": "a" * 40,
            "ref": "refs/heads/main", "event": "workflow_dispatch",
            "commit": "b" * 40, "run_id": 1, "run_attempt": 1,
            "artifact_id": 2, "artifact_sha256": "c" * 64,
        },
        "files": [{
            "path": name,
            "original_sha256": sha256_bytes(original),
            "signed_sha256": sha256_bytes(signed),
            "signature": {
                "valid": True, "timestamped": True,
                "subject": verifier.PUBLISHER_SUBJECT,
                "profile_eku": verifier.PROFILE_EKU,
                "signer_root_sha256": verifier.SIGNER_ROOT_SHA256,
                "timestamp_root_sha256": verifier.TIMESTAMP_ROOT_SHA256,
            },
        }],
    }


class WindowsSigningTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix=".windows-signing-test-", dir=ROOT)
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        for name in ("template.json", "package.json", "workflow-contract.json"):
            shutil.copyfile(ROOT / name, self.root / name)
        (self.root / "cli").mkdir()
        self.target = self.root / "build" / "windows-x64"
        self.target.mkdir(parents=True)
        self.unsigned_bytes = synthetic_pe()
        self.signed_bytes = synthetic_signed_pe()
        self.original = self.target / "ldap.exe"
        self.original.write_bytes(self.unsigned_bytes)
        record(self.root, "windows-x64", self.original, True, "synthetic test")
        self.evidence_path = self.target / "ldap.exe.signing-evidence.json"

    def write_evidence(self, original, signed, name="ldap.exe"):
        self.evidence_path.write_text(json.dumps(
            synthetic_evidence(original, signed, name), ensure_ascii=False,
            indent=2) + "\n", encoding="utf-8")
        return self.evidence_path

    def stage(self):
        self.write_evidence(self.unsigned_bytes, self.signed_bytes)
        self.original.write_bytes(self.signed_bytes)
        record_signed(self.root, "windows-x64", self.original, self.evidence_path)
        verify(self.root, "windows-x64", self.original)

    def test_record_signed_rebinds_manifest_and_verify_accepts(self):
        self.stage()
        manifest = json.loads((self.target / "build-manifest.json").read_text())
        self.assertEqual(manifest["binary_sha256"], sha256_bytes(self.signed_bytes))
        self.assertEqual(manifest["signing"]["original_binary_sha256"],
                         sha256_bytes(self.unsigned_bytes))
        self.assertEqual(manifest["signing"]["signature_evidence"],
                         "ldap.exe.signing-evidence.json")
        self.assertEqual(manifest["signing"]["service_workflow_ref"], verifier.CENTRAL_WORKFLOW)

    def test_stale_evidence_without_signing_manifest_is_rejected(self):
        self.evidence_path.write_text("{}")
        with self.assertRaisesRegex(ValueError, "stale signing evidence"):
            verify(self.root, "windows-x64", self.original)

    def test_signing_requires_adjacent_matching_evidence(self):
        # Evidence that binds the wrong original digest must be rejected.
        self.write_evidence(self.signed_bytes, self.signed_bytes)
        self.original.write_bytes(self.signed_bytes)
        with self.assertRaisesRegex(ValueError, "does not bind"):
            record_signed(self.root, "windows-x64", self.original, self.evidence_path)
        self.write_evidence(self.unsigned_bytes, self.signed_bytes)
        record_signed(self.root, "windows-x64", self.original, self.evidence_path)
        self.evidence_path.write_text('{"schema_version": 1}')
        with self.assertRaisesRegex(ValueError, "signature evidence does not match"):
            verify(self.root, "windows-x64", self.original)

    def test_assemble_requires_and_copies_signature_evidence(self):
        project = self.root / "component" / "ldap" / "Project"
        project.mkdir(parents=True)
        (project / "ldap.4DProject").write_text("{}", encoding="utf-8")
        inputs = []
        for target in ci_config.TARGETS:
            filename = "ldap" + (".exe" if target == "windows-x64" else "")
            path = self.root / "build" / target / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.unsigned_bytes if target == "windows-x64" else b"mock")
            record(self.root, target, path, True, "synthetic test")
            inputs.append(path)
        (self.root / "assets").mkdir()
        for name in ("logo.png", "logo.svg"):
            shutil.copyfile(ROOT / "assets" / name, self.root / "assets" / name)
        config = json.loads((self.root / "template.json").read_text(encoding="utf-8"))
        # lipo is mocked; pre-create the chmod target with placeholder bytes.
        destination = self.root / "component" / "ldap" / "Resources" / "bin"
        (destination / "macOS").mkdir(parents=True)
        (destination / "macOS" / "ldap").write_bytes(b"mock universal")
        self.original.write_bytes(self.signed_bytes)
        self.write_evidence(self.unsigned_bytes, self.signed_bytes)
        record_signed(self.root, "windows-x64", self.original, self.evidence_path)
        evidence_bytes = self.evidence_path.read_bytes()
        with patch.dict(os.environ, {}, clear=True):
            # A signed manifest without adjacent evidence must fail closed.
            self.evidence_path.unlink()
            with patch.object(ci_config, "load_config", return_value=config), \
                    patch.object(ci_config.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "signature evidence"):
                    ci_config.assemble(self.root)
                self.evidence_path.write_bytes(evidence_bytes)
                destination = ci_config.assemble(self.root)
            lipo_calls = [call for call in run.call_args_list if call.args[0][0] == "lipo"]
            self.assertEqual(lipo_calls, [
                unittest.mock.call(["lipo", "-create", str(inputs[0]), str(inputs[1]),
                                    "-output", str(destination / "macOS" / "ldap")], check=True),
                unittest.mock.call(["lipo", str(destination / "macOS" / "ldap"),
                                    "-verify_arch", "x86_64", "arm64"], check=True),
            ])
        resource = destination / "Windows" / "ldap.exe"
        self.assertEqual(resource.read_bytes(), self.signed_bytes)
        self.assertEqual((resource.with_name(resource.name + ".signing-evidence.json")).read_bytes(),
                         evidence_bytes)

    def test_package_rejects_evidence_without_signature_and_requires_it_after_signing(self):
        component = self.root / "component" / "ldap"
        mac = component / "Resources" / "bin" / "macOS" / "ldap"
        mac.parent.mkdir(parents=True)
        mac.write_bytes(synthetic_universal())
        windows = component / "Resources" / "bin" / "Windows" / "ldap.exe"
        windows.parent.mkdir()
        evidence = windows.with_name(windows.name + ".signing-evidence.json")
        windows.write_bytes(self.unsigned_bytes)
        evidence.write_text('{"schema_version": 1, "files": [{"path": "ldap.exe"}]}')
        with self.assertRaisesRegex(ValueError, "must not carry signature evidence"):
            package_component.validate_resources(component, "ldap")
        windows.write_bytes(self.signed_bytes)
        evidence.unlink()
        with self.assertRaisesRegex(ValueError, "requires adjacent signature evidence"):
            package_component.validate_resources(component, "ldap")
        self.write_evidence(self.unsigned_bytes, self.signed_bytes)
        shutil.copyfile(self.evidence_path, evidence)
        self.assertEqual(package_component.validate_resources(component, "ldap"),
                         (mac, windows))

    def test_central_artifact_files_must_bind_exact_pe_bytes_and_signature(self):
        work = self.root / "artifact"
        (work / "original").mkdir(parents=True)
        (work / "signed").mkdir()
        (work / "original" / "ldap.exe").write_bytes(self.unsigned_bytes)
        (work / "signed" / "ldap.exe").write_bytes(self.signed_bytes)
        (work / "evidence.json").write_text(json.dumps(
            synthetic_evidence(self.unsigned_bytes, self.signed_bytes, "ldap.exe"),
            ensure_ascii=False), encoding="utf-8")
        expected = {"run_id": "1", "run_attempt": "1", "head_sha": "b" * 40,
                    "artifact_id": "3", "artifact_digest": "d" * 64,
                    "unsigned_artifact_id": "2", "unsigned_artifact_digest": "c" * 64}
        evidence = verifier._verify_artifact_files(work, expected, "1")
        self.assertEqual(evidence["files"][0]["path"], "ldap.exe")
        # Any byte change in the signed executable must fail the digest binding.
        (work / "signed" / "ldap.exe").write_bytes(self.signed_bytes[:-1] + b"\x01")
        with self.assertRaisesRegex(ValueError, "failed verification"):
            verifier._verify_artifact_files(work, expected, "1")


if __name__ == "__main__":
    unittest.main()
