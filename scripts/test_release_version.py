import io
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from release_version import Release, ReleaseError, check_registry, load_release, published_versions


class ReleaseVersionTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        (self.root / "js").mkdir()
        (self.root / "scripts").mkdir()

    def write_manifests(self, crate, npm=None, target="0.3.0", npm_name="@twtcloud/one-auth"):
        (self.root / "Cargo.toml").write_text(f'[package]\nname = "one-auth"\nversion = "{crate}"\n')
        (self.root / "js/package.json").write_text(json.dumps({"name": npm_name, "version": npm or crate}))
        (self.root / "scripts/release-target.txt").write_text(f"{target}\n")

    def test_beta_routes_to_next_and_github_prerelease(self):
        self.write_manifests("0.3.0-beta.1")
        for registry, tag in [("crates-io", "v0.3.0-beta.1"), ("npm", "js-v0.3.0-beta.1")]:
            with self.subTest(registry=registry):
                release = load_release(self.root, registry, tag)
                self.assertEqual(release.version, "0.3.0-beta.1")
                self.assertEqual(release.npm_tag, "next")
                self.assertTrue(release.prerelease)

    def test_final_routes_to_latest_and_normal_github_release(self):
        self.write_manifests("0.3.0")
        for registry, tag in [("crates-io", "v0.3.0"), ("npm", "js-v0.3.0")]:
            with self.subTest(registry=registry):
                release = load_release(self.root, registry, tag)
                self.assertEqual(release.version, "0.3.0")
                self.assertEqual(release.npm_tag, "latest")
                self.assertFalse(release.prerelease)

    def test_manual_run_without_tag_still_validates(self):
        self.write_manifests("0.3.0-beta.12")
        self.assertEqual(load_release(self.root, "npm").npm_tag, "next")

    def test_different_manifest_versions_are_refused_in_both_workflows(self):
        self.write_manifests("0.3.0", "0.1.0")
        for registry in ("crates-io", "npm"):
            with self.subTest(registry=registry), self.assertRaisesRegex(ReleaseError, "differs"):
                load_release(self.root, registry)

    def test_beta_must_target_the_planned_final(self):
        for version in ("0.4.0-beta.1", "0.3.1-beta.1", "0.2.0-beta.1"):
            with self.subTest(version=version), self.assertRaisesRegex(ReleaseError, "must target"):
                self.write_manifests(version)
                load_release(self.root, "npm")

    def test_final_must_match_the_release_target(self):
        self.write_manifests("0.4.0")
        with self.assertRaisesRegex(ReleaseError, "must target"):
            load_release(self.root, "crates-io")

    def test_release_target_must_be_stable(self):
        self.write_manifests("0.3.0-beta.1", target="0.3.0-beta.1")
        with self.assertRaisesRegex(ReleaseError, "must contain a final"):
            load_release(self.root, "crates-io")

    def test_unsupported_version_formats_are_refused(self):
        for version in ("0.3", "00.3.0", "0.3.0-rc.1", "0.3.0-beta.01", "0.3.0+build"):
            with self.subTest(version=version), self.assertRaisesRegex(ReleaseError, "Expected X.Y.Z"):
                self.write_manifests(version)
                load_release(self.root, "npm")

    def test_npm_package_keeps_its_scope(self):
        self.write_manifests("0.3.0-beta.1", npm_name="one-auth")
        for registry in ("crates-io", "npm"):
            with self.subTest(registry=registry), self.assertRaisesRegex(ReleaseError, "must name @twtcloud/one-auth"):
                load_release(self.root, registry)

    def test_tag_must_match_registry_and_version(self):
        self.write_manifests("0.3.0-beta.1")
        for registry, tag in [("crates-io", "js-v0.3.0-beta.1"), ("npm", "js-v0.3.0")]:
            with self.subTest(registry=registry), self.assertRaisesRegex(ReleaseError, "does not match"):
                load_release(self.root, registry, tag)


class RegistryTests(unittest.TestCase):
    def test_yanked_crate_version_is_still_reserved(self):
        index = b'{"vers":"0.2.0","yanked":false}\n{"vers":"0.3.0-beta.1","yanked":true}\n'
        with patch("release_version.urlopen", return_value=io.BytesIO(index)):
            with self.assertRaisesRegex(ReleaseError, "already published on crates-io"):
                check_registry(Release("0.3.0-beta.1", "0.3.0"), "crates-io")

    def test_npm_duplicate_is_refused_even_when_it_has_no_dist_tag(self):
        packument = b'{"dist-tags":{},"versions":{"0.3.0":{}}}'
        with patch("release_version.urlopen", return_value=io.BytesIO(packument)):
            with self.assertRaisesRegex(ReleaseError, "already published on npm"):
                check_registry(Release("0.3.0", "0.3.0"), "npm")

    def test_older_stable_does_not_block_beta_for_a_new_cycle(self):
        with patch("release_version.published_versions", return_value={"0.2.0"}):
            check_registry(Release("0.3.0-beta.1", "0.3.0"), "crates-io")

    def test_beta_is_refused_once_its_final_is_published(self):
        with patch("release_version.published_versions", return_value={"0.3.0"}):
            with self.assertRaisesRegex(ReleaseError, "Final version .* is already published"):
                check_registry(Release("0.3.0-beta.2", "0.3.0"), "npm")

    def test_already_published_beta_does_not_block_its_final(self):
        with patch("release_version.published_versions", return_value={"0.3.0-beta.1"}):
            check_registry(Release("0.3.0", "0.3.0"), "npm")

    def test_missing_npm_package_allows_its_first_version(self):
        missing = HTTPError("https://registry.npmjs.org/@twtcloud%2fone-auth", 404, "Not Found", None, None)
        with patch("release_version.urlopen", side_effect=missing):
            check_registry(Release("0.3.0-beta.1", "0.3.0"), "npm")

    def test_failed_or_invalid_registry_response_does_not_appear_empty(self):
        unavailable = HTTPError("https://registry.npmjs.org/@twtcloud%2fone-auth", 503, "Unavailable", None, None)
        for error in (unavailable, URLError("timeout")):
            with self.subTest(error=error), patch("release_version.urlopen", side_effect=error):
                with self.assertRaisesRegex(ReleaseError, "Unable to check npm"):
                    published_versions("npm")
        with patch("release_version.urlopen", return_value=io.BytesIO(b'{"versions":[]}')):
            with self.assertRaisesRegex(ReleaseError, "invalid version metadata"):
                published_versions("npm")
