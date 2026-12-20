import plistlib
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from prepare_signing_entitlements import prepare_entitlements


class SigningEntitlementTests(unittest.TestCase):
    BUNDLE_ID = "cz.kolbi.wqfiles"
    TEAM_ID = "ABCDE12345"
    APP_ID = f"{TEAM_ID}.{BUNDLE_ID}"
    APP_GROUP = "group.cz.kolbi.wqfiles"
    CERTIFICATE = b"fixture-signing-certificate"

    def profile(self):
        return {
            "ApplicationIdentifierPrefix": [self.TEAM_ID],
            "TeamIdentifier": [self.TEAM_ID],
            "Platform": ["iOS"],
            "ExpirationDate": datetime.now(timezone.utc) + timedelta(days=1),
            "DeveloperCertificates": [self.CERTIFICATE],
            "Entitlements": {
                "application-identifier": self.APP_ID,
                "com.apple.developer.team-identifier": self.TEAM_ID,
                "get-task-allow": False,
                "com.apple.security.application-groups": [self.APP_GROUP],
                "keychain-access-groups": [f"{self.TEAM_ID}.*"],
            },
        }

    def test_builds_minimal_profile_authorized_entitlements(self):
        result = prepare_entitlements(
            {"com.apple.security.application-groups": [self.APP_GROUP]},
            self.profile(),
            self.BUNDLE_ID,
            self.CERTIFICATE,
        )

        self.assertEqual(result["application-identifier"], self.APP_ID)
        self.assertEqual(result["com.apple.developer.team-identifier"], self.TEAM_ID)
        self.assertFalse(result["get-task-allow"])
        self.assertEqual(result["com.apple.security.application-groups"], [self.APP_GROUP])
        self.assertEqual(result["keychain-access-groups"], [self.APP_ID])

    def test_rejects_profile_for_another_bundle_identifier(self):
        profile = self.profile()
        profile["Entitlements"]["application-identifier"] = f"{self.TEAM_ID}.other.app"

        with self.assertRaisesRegex(ValueError, "bundle identifier"):
            prepare_entitlements(
                {"com.apple.security.application-groups": [self.APP_GROUP]},
                profile,
                self.BUNDLE_ID,
                self.CERTIFICATE,
            )

    def test_rejects_profile_without_the_required_app_group(self):
        profile = self.profile()
        profile["Entitlements"]["com.apple.security.application-groups"] = []

        with self.assertRaisesRegex(ValueError, "does not authorize"):
            prepare_entitlements(
                {"com.apple.security.application-groups": [self.APP_GROUP]},
                profile,
                self.BUNDLE_ID,
                self.CERTIFICATE,
            )

    def test_rejects_requested_entitlements_not_authorized_by_profile(self):
        with self.assertRaisesRegex(ValueError, "does not authorize com.apple.developer.siri"):
            prepare_entitlements(
                {
                    "com.apple.security.application-groups": [self.APP_GROUP],
                    "com.apple.developer.siri": True,
                },
                self.profile(),
                self.BUNDLE_ID,
                self.CERTIFICATE,
            )

    def test_rejects_inconsistent_profile_team_identifiers(self):
        profile = self.profile()
        profile["Entitlements"]["com.apple.developer.team-identifier"] = "OTHERTEAM"

        with self.assertRaisesRegex(ValueError, "inconsistent team identifiers"):
            prepare_entitlements(
                {"com.apple.security.application-groups": [self.APP_GROUP]},
                profile,
                self.BUNDLE_ID,
                self.CERTIFICATE,
            )

    def test_rejects_certificate_not_in_profile(self):
        with self.assertRaisesRegex(ValueError, "signing certificate"):
            prepare_entitlements(
                {"com.apple.security.application-groups": [self.APP_GROUP]},
                self.profile(),
                self.BUNDLE_ID,
                b"another-certificate",
            )

    def test_rejects_expired_profile(self):
        profile = self.profile()
        profile["ExpirationDate"] = datetime.now(timezone.utc) - timedelta(days=1)

        with self.assertRaisesRegex(ValueError, "expired"):
            prepare_entitlements(
                {"com.apple.security.application-groups": [self.APP_GROUP]},
                profile,
                self.BUNDLE_ID,
                self.CERTIFICATE,
            )

    def test_cli_writes_profile_authorized_entitlement_plist(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            app_path = directory / "app-entitlements.plist"
            profile_path = directory / "profile.plist"
            certificate_path = directory / "signing.der"
            output_path = directory / "effective-entitlements.plist"
            with app_path.open("wb") as target:
                plistlib.dump(
                    {"com.apple.security.application-groups": [self.APP_GROUP]},
                    target,
                )
            with profile_path.open("wb") as target:
                plistlib.dump(self.profile(), target)
            certificate_path.write_bytes(self.CERTIFICATE)

            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "prepare_signing_entitlements.py"),
                    str(app_path),
                    str(profile_path),
                    self.BUNDLE_ID,
                    str(certificate_path),
                    str(output_path),
                ],
                capture_output=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
            with output_path.open("rb") as source:
                output = plistlib.load(source)
            self.assertEqual(output["application-identifier"], self.APP_ID)
            self.assertEqual(
                output["com.apple.security.application-groups"],
                [self.APP_GROUP],
            )


if __name__ == "__main__":
    unittest.main()
