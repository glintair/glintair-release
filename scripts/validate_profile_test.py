#!/usr/bin/env python3
import datetime
import json
import os
import plistlib
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from validate_profile import validate_and_generate

SAMPLE_UUID = "12345678-1234-4123-8123-1234567890AB"
SAMPLE_WIDGET_UUID = "87654321-4321-4321-8321-BA0987654321"
SAMPLE_TEAM = "AB12CD34EF"
SAMPLE_BUNDLE = "com.example.app"
SAMPLE_WIDGET_BUNDLE = "com.example.app.widgets"
SAMPLE_APP_GROUP = "group.com.example.shared"


def make_profile_dict(bundle_id=SAMPLE_BUNDLE, uuid=SAMPLE_UUID, app_groups=None, **overrides):
    entitlements = {
        "application-identifier": f"{SAMPLE_TEAM}.{bundle_id}",
        "beta-reports-active": True,
        "com.apple.developer.team-identifier": SAMPLE_TEAM,
        "get-task-allow": False,
    }
    if app_groups is not None:
        entitlements["com.apple.security.application-groups"] = list(app_groups)
    base = {
        "AppIDName": "Example App Store",
        "CreationDate": datetime.datetime(2026, 1, 1, 0, 0, 0),
        "DeveloperCertificates": [b"\x30\x82\x01\x0aFAKE_DER_CERT_BYTES"],
        "DER-Encoded-Profile": b"\x30\x82\x02\x00FAKE_DER_PROFILE",
        "Entitlements": entitlements,
        "ExpirationDate": datetime.datetime(2030, 1, 1, 0, 0, 0),
        "Name": "Example App Store Profile",
        "TeamIdentifier": [SAMPLE_TEAM],
        "UUID": uuid,
    }
    base.update(overrides)
    return base


def make_full_pbxproj(
    app_bundle=SAMPLE_BUNDLE,
    widget_bundle=SAMPLE_WIDGET_BUNDLE,
    shared_xcconfig=False,
):
    widget_xcconfig_ref = (
        "7AFA3C8E1D35360C0083082E" if shared_xcconfig else "AA2000092F00000100AA0001"
    )
    return f"""// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 54;
	objects = {{
		7AFA3C8E1D35360C0083082E /* Release.xcconfig */ = {{isa = PBXFileReference; lastKnownFileType = text.xcconfig; name = Release.xcconfig; path = Flutter/Release.xcconfig; sourceTree = "<group>"; }};
		AA2000092F00000100AA0001 /* Widgets-Release.xcconfig */ = {{isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = "Widgets-Release.xcconfig"; sourceTree = "<group>"; }};
		9740EEB11CF90186004384FC /* Flutter */ = {{
			isa = PBXGroup;
			children = (
				7AFA3C8E1D35360C0083082E /* Release.xcconfig */,
			);
			name = Flutter;
			sourceTree = "<group>";
		}};
		AA2000212F00000100AA0001 /* Widgets */ = {{
			isa = PBXGroup;
			children = (
				AA2000092F00000100AA0001 /* Widgets-Release.xcconfig */,
			);
			path = Widgets;
			sourceTree = "<group>";
		}};
		AA2000222F00000100AA0001 /* Extensions */ = {{
			isa = PBXGroup;
			children = (
				AA2000212F00000100AA0001 /* Widgets */,
			);
			path = Extensions;
			sourceTree = "<group>";
		}};
		97C146E51CF9000F007C117D = {{
			isa = PBXGroup;
			children = (
				9740EEB11CF90186004384FC /* Flutter */,
				AA2000222F00000100AA0001 /* Extensions */,
			);
			sourceTree = "<group>";
		}};
		97C147071CF9000F007C117D /* Release */ = {{
			isa = XCBuildConfiguration;
			baseConfigurationReference = 7AFA3C8E1D35360C0083082E /* Release.xcconfig */;
			buildSettings = {{
				CODE_SIGN_ENTITLEMENTS = Runner/Runner.entitlements;
				PRODUCT_BUNDLE_IDENTIFIER = {app_bundle};
			}};
			name = Release;
		}};
		AA2000522F00000100AA0001 /* Release */ = {{
			isa = XCBuildConfiguration;
			baseConfigurationReference = {widget_xcconfig_ref} /* Widgets-Release.xcconfig */;
			buildSettings = {{
				CODE_SIGN_ENTITLEMENTS = Extensions/Widgets/Widgets.entitlements;
				PRODUCT_BUNDLE_IDENTIFIER = {widget_bundle};
			}};
			name = Release;
		}};
		331C8089294A63A400263BE5 /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_BUNDLE_IDENTIFIER = {app_bundle}.RunnerTests;
			}};
			name = Release;
		}};
	}};
}}
"""


class ValidateProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ios_dir = os.path.join(self.tmp.name, "ios")
        self.xcodeproj_dir = os.path.join(self.ios_dir, "Runner.xcodeproj")
        os.makedirs(self.xcodeproj_dir, exist_ok=True)
        self.profile_plist = os.path.join(self.tmp.name, "profile.plist")
        self.widget_profile_plist = os.path.join(self.tmp.name, "widget_profile.plist")
        self.pbxproj = os.path.join(self.xcodeproj_dir, "project.pbxproj")
        self.export_plist = os.path.join(self.tmp.name, "ExportOptions.plist")
        self.meta_out = os.path.join(self.tmp.name, "meta.json")
        with open(self.pbxproj, "w", encoding="utf-8") as fh:
            fh.write(
                f"PRODUCT_BUNDLE_IDENTIFIER = {SAMPLE_BUNDLE};\n"
                f"PRODUCT_BUNDLE_IDENTIFIER = {SAMPLE_BUNDLE}.RunnerTests;\n"
            )

    def tearDown(self):
        self.tmp.cleanup()

    def write_plist(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            plistlib.dump(data, fh, fmt=plistlib.FMT_XML)

    def write_profile(self, data):
        self.write_plist(self.profile_plist, data)

    def write_widget_profile(self, data):
        self.write_plist(self.widget_profile_plist, data)

    def write_entitlements(self, groups=None):
        payload = {}
        if groups is not None:
            payload["com.apple.security.application-groups"] = list(groups)
        self.write_plist(os.path.join(self.ios_dir, "Runner", "Runner.entitlements"), payload)
        self.write_plist(
            os.path.join(self.ios_dir, "Extensions", "Widgets", "Widgets.entitlements"),
            payload,
        )

    def test_valid_app_store_profile_with_dates_and_binary_data(self):
        self.write_profile(make_profile_dict())
        uuid = validate_and_generate(
            self.profile_plist,
            self.pbxproj,
            self.export_plist,
            self.meta_out,
            SAMPLE_TEAM,
            SAMPLE_BUNDLE,
            now_utc=datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc),
        )
        self.assertEqual(uuid, SAMPLE_UUID)

        with open(self.export_plist, "rb") as fh:
            exported = plistlib.load(fh)
        self.assertEqual(exported["method"], "app-store-connect")
        self.assertEqual(exported["signingStyle"], "manual")
        self.assertEqual(exported["signingCertificate"], "Apple Distribution")
        self.assertEqual(exported["teamID"], SAMPLE_TEAM)
        self.assertEqual(exported["provisioningProfiles"], {SAMPLE_BUNDLE: SAMPLE_UUID})
        self.assertTrue(exported["stripSwiftSymbols"])
        self.assertTrue(exported["uploadSymbols"])

        with open(self.meta_out, "r", encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), {"uuid": SAMPLE_UUID})

    def test_valid_multi_target_app_and_widget_profiles_with_app_groups_and_distinct_xcconfigs(self):
        with open(self.pbxproj, "w", encoding="utf-8") as fh:
            fh.write(make_full_pbxproj())
        self.write_entitlements([SAMPLE_APP_GROUP])
        self.write_profile(make_profile_dict(app_groups=[SAMPLE_APP_GROUP]))
        self.write_widget_profile(
            make_profile_dict(
                bundle_id=SAMPLE_WIDGET_BUNDLE,
                uuid=SAMPLE_WIDGET_UUID,
                app_groups=[SAMPLE_APP_GROUP],
            )
        )

        uuid = validate_and_generate(
            self.profile_plist,
            self.pbxproj,
            self.export_plist,
            self.meta_out,
            SAMPLE_TEAM,
            SAMPLE_BUNDLE,
            now_utc=datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc),
            widget_profile_plist_path=self.widget_profile_plist,
            expected_widget_bundle_id=SAMPLE_WIDGET_BUNDLE,
        )
        self.assertEqual(uuid, SAMPLE_UUID)

        with open(self.export_plist, "rb") as fh:
            exported = plistlib.load(fh)
        self.assertEqual(
            exported["provisioningProfiles"],
            {
                SAMPLE_BUNDLE: SAMPLE_UUID,
                SAMPLE_WIDGET_BUNDLE: SAMPLE_WIDGET_UUID,
            },
        )

        with open(self.meta_out, "r", encoding="utf-8") as fh:
            meta = json.load(fh)
        self.assertEqual(meta["uuid"], SAMPLE_UUID)
        self.assertEqual(meta["widget_uuid"], SAMPLE_WIDGET_UUID)
        self.assertEqual(meta["app_release_xcconfig"], "Flutter/Release.xcconfig")
        self.assertEqual(
            meta["widget_release_xcconfig"],
            "Extensions/Widgets/Widgets-Release.xcconfig",
        )

    def test_rejects_missing_widget_profile_when_pbxproj_has_extension_target(self):
        with open(self.pbxproj, "w", encoding="utf-8") as fh:
            fh.write(make_full_pbxproj())
        self.write_entitlements([SAMPLE_APP_GROUP])
        self.write_profile(make_profile_dict(app_groups=[SAMPLE_APP_GROUP]))
        with self.assertRaises(ValueError):
            validate_and_generate(
                self.profile_plist,
                self.pbxproj,
                self.export_plist,
                self.meta_out,
                SAMPLE_TEAM,
                SAMPLE_BUNDLE,
                now_utc=datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc),
            )

    def test_rejects_shared_release_xcconfig_between_app_and_widget(self):
        with open(self.pbxproj, "w", encoding="utf-8") as fh:
            fh.write(make_full_pbxproj(shared_xcconfig=True))
        self.write_entitlements([SAMPLE_APP_GROUP])
        self.write_profile(make_profile_dict(app_groups=[SAMPLE_APP_GROUP]))
        self.write_widget_profile(
            make_profile_dict(
                bundle_id=SAMPLE_WIDGET_BUNDLE,
                uuid=SAMPLE_WIDGET_UUID,
                app_groups=[SAMPLE_APP_GROUP],
            )
        )
        with self.assertRaises(ValueError):
            validate_and_generate(
                self.profile_plist,
                self.pbxproj,
                self.export_plist,
                self.meta_out,
                SAMPLE_TEAM,
                SAMPLE_BUNDLE,
                now_utc=datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc),
                widget_profile_plist_path=self.widget_profile_plist,
                expected_widget_bundle_id=SAMPLE_WIDGET_BUNDLE,
            )

    def test_rejects_missing_or_mismatched_app_groups_and_invalid_widget_profiles(self):
        with open(self.pbxproj, "w", encoding="utf-8") as fh:
            fh.write(make_full_pbxproj())
        self.write_entitlements([SAMPLE_APP_GROUP])
        now = datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc)

        cases = [
            (
                "widget missing app group",
                make_profile_dict(app_groups=[SAMPLE_APP_GROUP]),
                make_profile_dict(bundle_id=SAMPLE_WIDGET_BUNDLE, uuid=SAMPLE_WIDGET_UUID),
            ),
            (
                "app missing app group",
                make_profile_dict(),
                make_profile_dict(
                    bundle_id=SAMPLE_WIDGET_BUNDLE,
                    uuid=SAMPLE_WIDGET_UUID,
                    app_groups=[SAMPLE_APP_GROUP],
                ),
            ),
            (
                "widget wrong app group",
                make_profile_dict(app_groups=[SAMPLE_APP_GROUP]),
                make_profile_dict(
                    bundle_id=SAMPLE_WIDGET_BUNDLE,
                    uuid=SAMPLE_WIDGET_UUID,
                    app_groups=["group.com.example.other"],
                ),
            ),
            (
                "widget wrong team",
                make_profile_dict(app_groups=[SAMPLE_APP_GROUP]),
                make_profile_dict(
                    bundle_id=SAMPLE_WIDGET_BUNDLE,
                    uuid=SAMPLE_WIDGET_UUID,
                    app_groups=[SAMPLE_APP_GROUP],
                    TeamIdentifier=["ZZZZZZZZZZ"],
                ),
            ),
            (
                "widget expired",
                make_profile_dict(app_groups=[SAMPLE_APP_GROUP]),
                make_profile_dict(
                    bundle_id=SAMPLE_WIDGET_BUNDLE,
                    uuid=SAMPLE_WIDGET_UUID,
                    app_groups=[SAMPLE_APP_GROUP],
                    ExpirationDate=datetime.datetime(2025, 1, 1, 0, 0, 0),
                ),
            ),
            (
                "widget dev profile",
                make_profile_dict(app_groups=[SAMPLE_APP_GROUP]),
                make_profile_dict(
                    bundle_id=SAMPLE_WIDGET_BUNDLE,
                    uuid=SAMPLE_WIDGET_UUID,
                    app_groups=[SAMPLE_APP_GROUP],
                    ProvisionedDevices=["00008110-0001"],
                ),
            ),
            (
                "duplicate uuid",
                make_profile_dict(app_groups=[SAMPLE_APP_GROUP]),
                make_profile_dict(
                    bundle_id=SAMPLE_WIDGET_BUNDLE,
                    uuid=SAMPLE_UUID,
                    app_groups=[SAMPLE_APP_GROUP],
                ),
            ),
        ]
        for label, app_data, widget_data in cases:
            with self.subTest(label=label):
                self.write_profile(app_data)
                self.write_widget_profile(widget_data)
                with self.assertRaises(ValueError):
                    validate_and_generate(
                        self.profile_plist,
                        self.pbxproj,
                        self.export_plist,
                        self.meta_out,
                        SAMPLE_TEAM,
                        SAMPLE_BUNDLE,
                        now_utc=now,
                        widget_profile_plist_path=self.widget_profile_plist,
                        expected_widget_bundle_id=SAMPLE_WIDGET_BUNDLE,
                    )

    def test_rejects_dev_adhoc_enterprise_debug_expired_and_mismatched_profiles(self):
        cases = [
            ("ProvisionedDevices", make_profile_dict(ProvisionedDevices=["00008110-0001"])),
            ("ProvisionsAllDevices", make_profile_dict(ProvisionsAllDevices=True)),
            (
                "get-task-allow",
                make_profile_dict(
                    Entitlements={
                        "application-identifier": f"{SAMPLE_TEAM}.{SAMPLE_BUNDLE}",
                        "get-task-allow": True,
                    }
                ),
            ),
            ("expired", make_profile_dict(ExpirationDate=datetime.datetime(2025, 1, 1, 0, 0, 0))),
            ("wrong team", make_profile_dict(TeamIdentifier=["ZZZZZZZZZZ"])),
            (
                "wrong app-id",
                make_profile_dict(
                    Entitlements={"application-identifier": f"{SAMPLE_TEAM}.com.other.app"}
                ),
            ),
        ]
        now = datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc)
        for label, data in cases:
            with self.subTest(label=label):
                self.write_profile(data)
                with self.assertRaises(ValueError):
                    validate_and_generate(
                        self.profile_plist,
                        self.pbxproj,
                        self.export_plist,
                        self.meta_out,
                        SAMPLE_TEAM,
                        SAMPLE_BUNDLE,
                        now_utc=now,
                    )

    def test_rejects_pbxproj_bundle_mismatch(self):
        self.write_profile(make_profile_dict())
        with open(self.pbxproj, "w", encoding="utf-8") as fh:
            fh.write("PRODUCT_BUNDLE_IDENTIFIER = com.wrong.bundle;\n")
        with self.assertRaises(ValueError):
            validate_and_generate(
                self.profile_plist,
                self.pbxproj,
                self.export_plist,
                self.meta_out,
                SAMPLE_TEAM,
                SAMPLE_BUNDLE,
                now_utc=datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc),
            )


if __name__ == "__main__":
    unittest.main()
