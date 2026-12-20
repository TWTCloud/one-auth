"""Validate the Cargo and npm manifests for a one-auth release."""

import argparse
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


CRATE_NAME = "one-auth"
# npm refuses the unscoped name one-auth as too similar to the existing oneauth package.
NPM_NAME = "@twtcloud/one-auth"
REGISTRIES = {
    "crates-io": ("v", "https://index.crates.io/on/e-/one-auth"),
    "npm": ("js-v", "https://registry.npmjs.org/@twtcloud%2fone-auth"),
}
NUMBER = r"(?:0|[1-9][0-9]*)"
VERSION = re.compile(rf"(?P<core>{NUMBER}\.{NUMBER}\.{NUMBER})(?P<beta>-beta\.{NUMBER})?")


class ReleaseError(ValueError):
    pass


@dataclass(frozen=True)
class Release:
    version: str
    final_version: str

    @property
    def prerelease(self) -> bool:
        return self.version != self.final_version

    @property
    def npm_tag(self) -> str:
        return "next" if self.prerelease else "latest"


def load_release(root: Path, registry: str, tag: str | None = None) -> Release:
    with (root / "Cargo.toml").open("rb") as manifest:
        crate = tomllib.load(manifest)["package"]
    npm = json.loads((root / "js/package.json").read_text(encoding="utf-8"))
    if crate.get("name") != CRATE_NAME:
        raise ReleaseError(f"Cargo.toml must name {CRATE_NAME}")
    if npm.get("name") != NPM_NAME:
        raise ReleaseError(f"js/package.json must name {NPM_NAME}")

    version = crate["version"]
    if version != npm["version"]:
        raise ReleaseError(f"Cargo.toml version {version} differs from js/package.json version {npm['version']}")
    candidate = VERSION.fullmatch(version) if isinstance(version, str) else None
    if candidate is None:
        raise ReleaseError(f"Expected X.Y.Z or X.Y.Z-beta.N, got {version!r}")

    final_version = (root / "scripts/release-target.txt").read_text(encoding="utf-8").strip()
    target = VERSION.fullmatch(final_version)
    if target is None or target["beta"]:
        raise ReleaseError(f"scripts/release-target.txt must contain a final X.Y.Z version, got {final_version!r}")
    if candidate["core"] != final_version:
        raise ReleaseError(f"Version {version} must target final version {final_version}")

    tag_prefix, _ = REGISTRIES[registry]
    expected_tag = f"{tag_prefix}{version}"
    if tag is not None and tag != expected_tag:
        raise ReleaseError(f"Tag {tag!r} does not match expected tag {expected_tag}")
    return Release(version, final_version)


def published_versions(registry: str) -> set[str]:
    _, url = REGISTRIES[registry]
    request = Request(url, headers={"Cache-Control": "no-cache", "User-Agent": "TWTCloud/one-auth"})
    try:
        with urlopen(request, timeout=15) as response:
            data = response.read()
    except HTTPError as error:
        with error:
            if error.code == 404:
                return set()
            raise ReleaseError(f"Unable to check {registry}: HTTP {error.code}") from error
    except OSError as error:
        raise ReleaseError(f"Unable to check {registry}: {error}") from error

    try:
        if registry == "crates-io":
            # The index includes yanked versions, whose version numbers are still reserved.
            versions = {json.loads(line)["vers"] for line in data.splitlines()}
            if not versions or any(not isinstance(version, str) for version in versions):
                raise ValueError("Invalid crate versions")
            return versions
        versions = json.loads(data)["versions"]
        if not isinstance(versions, dict):
            raise ValueError("Invalid npm versions")
        return set(versions)
    except (KeyError, TypeError, ValueError) as error:
        raise ReleaseError(f"{registry} returned invalid version metadata") from error


def check_registry(release: Release, registry: str) -> None:
    published = published_versions(registry)
    if release.version in published:
        raise ReleaseError(f"one-auth {release.version} is already published on {registry}")
    if release.prerelease and release.final_version in published:
        raise ReleaseError(f"Final version {release.final_version} is already published on {registry}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", choices=REGISTRIES)
    parser.add_argument("--tag", help="Publication tag when the workflow runs on a tag")
    parser.add_argument("--check-registry", action="store_true", help="Require an unpublished version")
    args = parser.parse_args()
    try:
        release = load_release(Path(__file__).resolve().parents[1], args.registry, args.tag)
        if args.check_registry:
            check_registry(release, args.registry)
    except (KeyError, OSError, ValueError) as error:
        parser.exit(1, f"Release refused: {error}\n")

    print(f"version={release.version}")
    print(f"npm_tag={release.npm_tag}")
    print(f"prerelease={str(release.prerelease).lower()}")


if __name__ == "__main__":
    main()
