#!/usr/bin/env python3
"""
Validates CMS-decoded Apple App Store provisioning profile XML plist(s) — for
both the main app target and an optional WidgetKit/app-extension target —
against expected Team ID, Bundle ID(s), shared App Groups entitlements,
Xcode project.pbxproj target configurations, expiration, and App Store
distribution constraints, then generates a manual-signing ExportOptions.plist
and per-target Release xcconfig metadata.

Uses Python 3.9+ stdlib `plistlib` natively so <date> and <data> entries present
in every Apple .mobileprovision plist are handled cleanly (unlike `plutil -convert json`).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import plistlib
import re
import sys
from typing import Dict, List, Optional, Set, Tuple

UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"
)
TEAM_RE = re.compile(r"^[A-Z0-9]{10}$")
BUNDLE_RE = re.compile(r"^[A-Za-z0-9]+(\.[A-Za-z0-9-]+)+$")
APP_GROUP_RE = re.compile(r"^group\.[A-Za-z0-9]+(\.[A-Za-z0-9-]+)+$")
PBX_BUNDLE_RE = re.compile(r'\bPRODUCT_BUNDLE_IDENTIFIER\s*=\s*"?([^";\s]+)"?;')
OBJ_START_RE = re.compile(
    r'^\t\t([0-9A-F]{24})(?:\s*/\*.*?\*/)?\s*=\s*\{', re.MULTILINE
)


def _is_safe_rel_path(rel_path: str) -> bool:
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        return False
    parts = rel_path.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def _parse_pbxproj_objects(pbx_text: str) -> Dict[str, Tuple[str, str]]:
    """Parse top-level Xcode pbxproj `objects` entries into {uuid: (isa, body)}."""
    obj_match = re.search(r'\tobjects = \{\n(.*?)\n\t\};', pbx_text, re.DOTALL)
    if not obj_match:
        return {}
    obj_text = obj_match.group(1)
    defs: Dict[str, Tuple[str, str]] = {}
    pos = 0
    length = len(obj_text)
    while pos < length:
        m = OBJ_START_RE.search(obj_text, pos)
        if not m:
            break
        uid = m.group(1)
        brace_pos = m.end() - 1
        depth = 0
        in_str = False
        i = brace_pos
        while i < length:
            c = obj_text[i]
            if in_str:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    in_str = False
                i += 1
                continue
            if c == "/" and i + 1 < length and obj_text[i + 1] == "*":
                end_comment = obj_text.find("*/", i + 2)
                if end_comment == -1:
                    raise ValueError("Unterminated block comment in project.pbxproj")
                i = end_comment + 2
                continue
            if c == '"':
                in_str = True
                i += 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = obj_text[brace_pos : i + 1]
        isa_m = re.search(r"\bisa\s*=\s*([A-Za-z0-9_]+);", body)
        if isa_m:
            defs[uid] = (isa_m.group(1), body)
        pos = i + 1
    return defs


def _resolve_pbx_file_paths(defs: Dict[str, Tuple[str, str]]) -> Dict[str, str]:
    """Resolve `<group>` PBXFileReference UUIDs to relative paths under `ios/`."""
    groups: Dict[str, str] = {}
    parent_of: Dict[str, str] = {}
    for uid, (isa, body) in defs.items():
        if isa in ("PBXGroup", "PBXVariantGroup"):
            pm = re.search(r'\bpath\s*=\s*"?([^";]+)"?;', body)
            groups[uid] = pm.group(1) if pm else ""
            ch_m = re.search(r"\bchildren\s*=\s*\((.*?)\);", body, re.DOTALL)
            if ch_m:
                for child_uid in re.findall(r"\b([0-9A-F]{24})\b", ch_m.group(1)):
                    parent_of[child_uid] = uid

    resolved: Dict[str, str] = {}
    for uid, (isa, body) in defs.items():
        if isa != "PBXFileReference":
            continue
        st_m = re.search(r'\bsourceTree\s*=\s*"?([^";]+)"?;', body)
        pm = re.search(r'\bpath\s*=\s*"?([^";]+)"?;', body)
        if not (st_m and st_m.group(1) == "<group>" and pm):
            continue
        parts: List[str] = []
        cur = uid
        seen: Set[str] = set()
        while cur in parent_of and cur not in seen:
            seen.add(cur)
            cur = parent_of[cur]
            gpath = groups.get(cur, "")
            if gpath:
                parts.append(gpath)
        parts.reverse()
        parts.append(pm.group(1))
        rel = "/".join(parts)
        resolved[uid] = rel
    return resolved


def _extract_release_target_metadata(
    pbx_text: str,
) -> Tuple[bool, Dict[str, Dict[str, Optional[str]]]]:
    """
    Inspect `XCBuildConfiguration` entries named `Release` in `project.pbxproj`.
    Returns `(has_xcbuild_configs, by_bundle_id)` where each entry holds:
      {"xcconfig": Optional[str], "entitlements": Optional[str]}
    """
    defs = _parse_pbxproj_objects(pbx_text)
    if not defs:
        return False, {}
    file_paths = _resolve_pbx_file_paths(defs)
    has_configs = False
    by_bundle: Dict[str, Dict[str, Optional[str]]] = {}
    for _uid, (isa, body) in defs.items():
        if isa != "XCBuildConfiguration":
            continue
        has_configs = True
        name_m = re.search(r'\bname\s*=\s*"?([^";\s]+)"?;', body)
        if not name_m or name_m.group(1) != "Release":
            continue
        bid_m = PBX_BUNDLE_RE.search(body)
        if not bid_m:
            continue
        bid = bid_m.group(1)
        if bid.endswith(".RunnerTests"):
            continue
        base_m = re.search(r"\bbaseConfigurationReference\s*=\s*([0-9A-F]{24})\b", body)
        xcconfig_rel: Optional[str] = None
        if base_m:
            xcconfig_rel = file_paths.get(base_m.group(1))
        ent_m = re.search(r'\bCODE_SIGN_ENTITLEMENTS\s*=\s*"?([^";]+)"?;', body)
        ent_rel = ent_m.group(1).strip() if ent_m else None
        by_bundle[bid] = {
            "xcconfig": xcconfig_rel,
            "entitlements": ent_rel,
        }
    return has_configs, by_bundle


def _read_entitlements_app_groups(ios_dir: str, rel_path: str) -> List[str]:
    if not _is_safe_rel_path(rel_path):
        raise ValueError(f"Unsafe CODE_SIGN_ENTITLEMENTS path: {rel_path}")
    full_path = os.path.join(ios_dir, rel_path)
    if not os.path.isfile(full_path):
        raise ValueError(f"Entitlements file declared in Xcode project not found: {rel_path}")
    with open(full_path, "rb") as fh:
        data = plistlib.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Entitlements file root must be a dict: {rel_path}")
    raw_groups = data.get("com.apple.security.application-groups")
    if raw_groups is None:
        return []
    if not isinstance(raw_groups, list) or not all(isinstance(g, str) for g in raw_groups):
        raise ValueError(f"Invalid com.apple.security.application-groups in {rel_path}")
    return [g.strip() for g in raw_groups if g.strip()]


def _validate_single_profile(
    profile_plist_path: str,
    expected_team_id: str,
    expected_bundle_id: str,
    check_now: datetime.datetime,
    label: str,
) -> Tuple[str, Dict[str, object]]:
    with open(profile_plist_path, "rb") as fh:
        profile = plistlib.load(fh)
    if not isinstance(profile, dict):
        raise ValueError(f"{label} provisioning profile plist root must be a dict")

    uuid = profile.get("UUID")
    if not isinstance(uuid, str) or not UUID_RE.match(uuid.strip()):
        raise ValueError(f"{label} provisioning profile UUID missing or invalid")
    uuid = uuid.strip()

    teams = profile.get("TeamIdentifier")
    if not isinstance(teams, list) or expected_team_id not in teams:
        raise ValueError(
            f"{label} provisioning profile TeamIdentifier does not match expected Team ID"
        )

    # App Store distribution profile assertions (reject Dev, Ad-Hoc, and Enterprise profiles).
    if profile.get("ProvisionedDevices"):
        raise ValueError(
            f"{label} provisioning profile contains ProvisionedDevices (Development/Ad-Hoc profile rejected)"
        )
    if profile.get("ProvisionsAllDevices"):
        raise ValueError(
            f"{label} provisioning profile sets ProvisionsAllDevices (Enterprise profile rejected)"
        )

    entitlements = profile.get("Entitlements")
    if not isinstance(entitlements, dict):
        raise ValueError(f"{label} provisioning profile missing Entitlements dictionary")
    if entitlements.get("get-task-allow") is True:
        raise ValueError(
            f"{label} provisioning profile allows debugging (get-task-allow=true rejected)"
        )

    app_id = entitlements.get("application-identifier")
    expected_app_id = f"{expected_team_id}.{expected_bundle_id}"
    if app_id != expected_app_id:
        raise ValueError(
            f"{label} provisioning profile application-identifier does not match TeamID.BundleID"
        )

    exp = profile.get("ExpirationDate")
    if not isinstance(exp, datetime.datetime):
        raise ValueError(f"{label} provisioning profile missing ExpirationDate")
    exp_utc = (
        exp.replace(tzinfo=datetime.timezone.utc)
        if exp.tzinfo is None
        else exp.astimezone(datetime.timezone.utc)
    )
    if exp_utc <= check_now:
        raise ValueError(f"{label} provisioning profile is expired")

    return uuid, entitlements


def _extract_profile_app_groups(entitlements: Dict[str, object], label: str) -> List[str]:
    raw = entitlements.get("com.apple.security.application-groups")
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(g, str) for g in raw):
        raise ValueError(
            f"{label} provisioning profile has malformed com.apple.security.application-groups"
        )
    return [g.strip() for g in raw if g.strip()]


def validate_and_generate(
    profile_plist_path: str,
    pbxproj_path: str,
    export_plist_path: str,
    meta_out_path: str,
    expected_team_id: str,
    expected_bundle_id: str,
    now_utc: Optional[datetime.datetime] = None,
    widget_profile_plist_path: Optional[str] = None,
    expected_widget_bundle_id: Optional[str] = None,
    expected_app_group: Optional[str] = None,
) -> str:
    if not TEAM_RE.match(expected_team_id):
        raise ValueError("Invalid expected Team ID format")
    if not BUNDLE_RE.match(expected_bundle_id):
        raise ValueError("Invalid expected Bundle ID format")
    if bool(widget_profile_plist_path) != bool(expected_widget_bundle_id):
        raise ValueError(
            "Both widget profile plist and widget bundle ID must be supplied together"
        )
    if expected_widget_bundle_id is not None:
        if not BUNDLE_RE.match(expected_widget_bundle_id):
            raise ValueError("Invalid expected Widget Bundle ID format")
        if not expected_widget_bundle_id.startswith(f"{expected_bundle_id}."):
            raise ValueError(
                "Widget Bundle ID must be prefixed by the parent App Bundle ID"
            )
    if expected_app_group is not None and not APP_GROUP_RE.match(expected_app_group):
        raise ValueError("Invalid expected App Group identifier format")

    check_now = now_utc or datetime.datetime.now(datetime.timezone.utc)

    app_uuid, app_entitlements = _validate_single_profile(
        profile_plist_path=profile_plist_path,
        expected_team_id=expected_team_id,
        expected_bundle_id=expected_bundle_id,
        check_now=check_now,
        label="App",
    )

    widget_uuid: Optional[str] = None
    widget_entitlements: Optional[Dict[str, object]] = None
    if widget_profile_plist_path is not None and expected_widget_bundle_id is not None:
        widget_uuid, widget_entitlements = _validate_single_profile(
            profile_plist_path=widget_profile_plist_path,
            expected_team_id=expected_team_id,
            expected_bundle_id=expected_widget_bundle_id,
            check_now=check_now,
            label="Widget extension",
        )
        if widget_uuid == app_uuid:
            raise ValueError(
                "Widget extension provisioning profile UUID must be distinct from App profile UUID"
            )

    with open(pbxproj_path, "r", encoding="utf-8") as fh:
        pbx = fh.read()
    bundle_matches = [
        m.group(1)
        for m in PBX_BUNDLE_RE.finditer(pbx)
        if not m.group(1).endswith(".RunnerTests")
    ]
    unique_bundles = set(bundle_matches)
    if not unique_bundles:
        raise ValueError("Xcode project contains no non-test PRODUCT_BUNDLE_IDENTIFIER entries")

    expected_bundles: Set[str] = {expected_bundle_id}
    if expected_widget_bundle_id is not None:
        expected_bundles.add(expected_widget_bundle_id)
    if expected_bundle_id not in unique_bundles:
        raise ValueError("Xcode project PRODUCT_BUNDLE_IDENTIFIER does not match APPLE_BUNDLE_ID")
    if expected_widget_bundle_id is not None and expected_widget_bundle_id not in unique_bundles:
        raise ValueError(
            "Xcode project does not contain expected APPLE_WIDGET_BUNDLE_ID target"
        )
    unexpected_bundles = unique_bundles - expected_bundles
    if unexpected_bundles:
        raise ValueError(
            "Xcode project contains additional target bundle identifier(s) without matching provisioning profile(s)"
        )

    has_xcbuild_configs, release_meta = _extract_release_target_metadata(pbx)
    ios_dir = os.path.dirname(os.path.dirname(os.path.abspath(pbxproj_path)))

    app_release_xcconfig: Optional[str] = None
    widget_release_xcconfig: Optional[str] = None
    required_app_groups: Set[str] = set()
    required_widget_groups: Set[str] = set()

    if expected_app_group:
        required_app_groups.add(expected_app_group)
        if expected_widget_bundle_id is not None:
            required_widget_groups.add(expected_app_group)

    if has_xcbuild_configs:
        app_cfg = release_meta.get(expected_bundle_id)
        if not app_cfg:
            raise ValueError("Missing Release XCBuildConfiguration for App target")
        app_release_xcconfig = app_cfg.get("xcconfig")
        if not app_release_xcconfig or not _is_safe_rel_path(app_release_xcconfig):
            raise ValueError(
                "App target Release configuration missing valid baseConfigurationReference xcconfig"
            )
        if app_cfg.get("entitlements"):
            required_app_groups.update(
                _read_entitlements_app_groups(ios_dir, str(app_cfg["entitlements"]))
            )

        if expected_widget_bundle_id is not None:
            widget_cfg = release_meta.get(expected_widget_bundle_id)
            if not widget_cfg:
                raise ValueError("Missing Release XCBuildConfiguration for Widget extension target")
            widget_release_xcconfig = widget_cfg.get("xcconfig")
            if not widget_release_xcconfig or not _is_safe_rel_path(widget_release_xcconfig):
                raise ValueError(
                    "Widget extension Release configuration missing valid baseConfigurationReference xcconfig"
                )
            if widget_release_xcconfig == app_release_xcconfig:
                raise ValueError(
                    "Widget extension Release xcconfig must be distinct from App Release xcconfig to prevent provisioning profile cross-inheritance"
                )
            if widget_cfg.get("entitlements"):
                required_widget_groups.update(
                    _read_entitlements_app_groups(ios_dir, str(widget_cfg["entitlements"]))
                )

    app_profile_groups = set(_extract_profile_app_groups(app_entitlements, "App"))
    for req_grp in sorted(required_app_groups):
        if req_grp not in app_profile_groups:
            raise ValueError(
                "App provisioning profile missing required com.apple.security.application-groups entitlement"
            )

    if widget_entitlements is not None:
        widget_profile_groups = set(
            _extract_profile_app_groups(widget_entitlements, "Widget extension")
        )
        for req_grp in sorted(required_widget_groups):
            if req_grp not in widget_profile_groups:
                raise ValueError(
                    "Widget extension provisioning profile missing required com.apple.security.application-groups entitlement"
                )
        if (app_profile_groups or widget_profile_groups) and not (
            app_profile_groups & widget_profile_groups
        ):
            raise ValueError(
                "App and Widget extension provisioning profiles do not share a common com.apple.security.application-groups value"
            )

    provisioning_profiles: Dict[str, str] = {expected_bundle_id: app_uuid}
    if expected_widget_bundle_id is not None and widget_uuid is not None:
        provisioning_profiles[expected_widget_bundle_id] = widget_uuid

    export_options = {
        "method": "app-store-connect",
        "signingStyle": "manual",
        "signingCertificate": "Apple Distribution",
        "teamID": expected_team_id,
        "provisioningProfiles": provisioning_profiles,
        "stripSwiftSymbols": True,
        "uploadSymbols": True,
    }

    export_fd = os.open(export_plist_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(export_fd, "wb") as out_plist:
        plistlib.dump(export_options, out_plist, fmt=plistlib.FMT_XML, sort_keys=False)

    meta_payload: Dict[str, Optional[str]] = {"uuid": app_uuid}
    if widget_uuid is not None:
        meta_payload["widget_uuid"] = widget_uuid
    if app_release_xcconfig is not None:
        meta_payload["app_release_xcconfig"] = app_release_xcconfig
    if widget_release_xcconfig is not None:
        meta_payload["widget_release_xcconfig"] = widget_release_xcconfig

    meta_fd = os.open(meta_out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(meta_fd, "w", encoding="utf-8") as out_meta:
        json.dump(meta_payload, out_meta)

    return app_uuid


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--profile-plist", required=True)
    parser.add_argument("--pbxproj", required=True)
    parser.add_argument("--export-plist", required=True)
    parser.add_argument("--meta-out", required=True)
    parser.add_argument("--team-id", required=True)
    parser.add_argument("--bundle-id", required=True)
    parser.add_argument("--widget-profile-plist", default=None)
    parser.add_argument("--widget-bundle-id", default=None)
    parser.add_argument("--app-group", default=None)
    args = parser.parse_args()

    validate_and_generate(
        profile_plist_path=args.profile_plist,
        pbxproj_path=args.pbxproj,
        export_plist_path=args.export_plist,
        meta_out_path=args.meta_out,
        expected_team_id=args.team_id,
        expected_bundle_id=args.bundle_id,
        widget_profile_plist_path=args.widget_profile_plist,
        expected_widget_bundle_id=args.widget_bundle_id,
        expected_app_group=args.app_group,
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        sys.stderr.write(f"Profile validation error: {exc}\n")
        sys.exit(1)
