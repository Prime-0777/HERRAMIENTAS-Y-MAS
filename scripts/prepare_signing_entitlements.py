#!/usr/bin/env python3
"""Build the least-privilege app entitlements authorized by an iOS profile."""

from __future__ import annotations

import fnmatch
import plistlib
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _is_authorized(requested: Any, allowed: Any) -> bool:
    if isinstance(requested, dict):
        return isinstance(allowed, dict) and all(
            key in allowed and _is_authorized(value, allowed[key])
            for key, value in requested.items()
        )
    if isinstance(requested, list):
        return isinstance(allowed, list) and all(
            any(_is_authorized(value, candidate) for candidate in allowed)
            for value in requested
        )
    if isinstance(requested, str) and isinstance(allowed, str):
        return fnmatch.fnmatchcase(requested, allowed)
    return requested == allowed


def prepare_entitlements(
    app_entitlements: dict[str, Any],
    profile: dict[str, Any],
    bundle_identifier: str,
    signing_certificate: bytes,
) -> dict[str, Any]:
    profile_entitlements = profile.get("Entitlements")
    prefixes = profile.get("ApplicationIdentifierPrefix")
    team_identifiers = profile.get("TeamIdentifier")
    if not isinstance(profile_entitlements, dict):
        raise ValueError("the provisioning profile has no Entitlements dictionary")
    if not isinstance(prefixes, list) or not prefixes:
        raise ValueError("the provisioning profile has no application identifier prefix")
    if not isinstance(team_identifiers, list) or not team_identifiers:
        raise ValueError("the provisioning profile has no TeamIdentifier")
    platforms = profile.get("Platform")
    if not isinstance(platforms, list) or "iOS" not in platforms:
        raise ValueError("the provisioning profile is not for iOS")
    expiration = profile.get("ExpirationDate")
    if not isinstance(expiration, datetime):
        raise ValueError("the provisioning profile has no valid expiration date")
    if expiration.tzinfo is None:
        expiration = expiration.replace(tzinfo=timezone.utc)
    if expiration <= datetime.now(timezone.utc):
        raise ValueError("the provisioning profile has expired")
    developer_certificates = profile.get("DeveloperCertificates")
    if not isinstance(developer_certificates, list) or signing_certificate not in developer_certificates:
        raise ValueError("the signing certificate is not authorized by the provisioning profile")

    profile_app_identifier = profile_entitlements.get("application-identifier")
    expected_app_identifiers = {
        f"{prefix}.{bundle_identifier}" for prefix in prefixes
        if isinstance(prefix, str)
    }
    if (
        not isinstance(profile_app_identifier, str)
        or profile_app_identifier not in expected_app_identifiers
    ):
        raise ValueError("the provisioning profile does not match the app bundle identifier")

    team_identifier = team_identifiers[0]
    profile_team_identifier = profile_entitlements.get(
        "com.apple.developer.team-identifier"
    )
    if not isinstance(team_identifier, str) or profile_team_identifier != team_identifier:
        raise ValueError("the provisioning profile has inconsistent team identifiers")

    signer_entitlements = {
        "application-identifier": profile_app_identifier,
        "com.apple.developer.team-identifier": team_identifier,
    }
    if "get-task-allow" in profile_entitlements:
        signer_entitlements["get-task-allow"] = profile_entitlements["get-task-allow"]

    for key, requested in app_entitlements.items():
        if key in signer_entitlements:
            if requested != signer_entitlements[key]:
                raise ValueError(f"the app entitlement {key} conflicts with the profile")
            continue
        allowed = profile_entitlements.get(key)
        if allowed is None or not _is_authorized(requested, allowed):
            raise ValueError(f"the provisioning profile does not authorize {key}")

    result = dict(app_entitlements)
    result.update(signer_entitlements)

    requested_keychain_groups = app_entitlements.get("keychain-access-groups")
    allowed_keychain_groups = profile_entitlements.get("keychain-access-groups", [])
    if requested_keychain_groups is not None:
        if not _is_authorized(requested_keychain_groups, allowed_keychain_groups):
            raise ValueError("the provisioning profile does not authorize keychain groups")
        result["keychain-access-groups"] = requested_keychain_groups
    elif isinstance(allowed_keychain_groups, list) and any(
        isinstance(group, str)
        and fnmatch.fnmatchcase(profile_app_identifier, group)
        for group in allowed_keychain_groups
    ):
        result["keychain-access-groups"] = [profile_app_identifier]

    return result


def _read_plist(path: Path) -> dict[str, Any]:
    with path.open("rb") as source:
        value = plistlib.load(source)
    if not isinstance(value, dict):
        raise ValueError(f"{path} does not contain a property-list dictionary")
    return value


def main(argv: list[str]) -> int:
    if len(argv) != 6:
        print(
            "usage: prepare_signing_entitlements.py "
            "<app-entitlements.plist> <decoded-profile.plist> "
            "<bundle-id> <signing-certificate.der> <output.plist>",
            file=sys.stderr,
        )
        return 2
    app_path = Path(argv[1])
    profile_path = Path(argv[2])
    bundle_identifier = argv[3]
    certificate_path = Path(argv[4])
    output_path = Path(argv[5])
    try:
        entitlements = prepare_entitlements(
            _read_plist(app_path),
            _read_plist(profile_path),
            bundle_identifier,
            certificate_path.read_bytes(),
        )
        with output_path.open("wb") as destination:
            plistlib.dump(entitlements, destination, sort_keys=True)
    except (OSError, ValueError, plistlib.InvalidFileException) as error:
        print(f"signing entitlement preparation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
