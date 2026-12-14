"""scripts/bump_nuclei.py and .github/workflows/upstream.yml: the bi-weekly nuclei bump.

The script takes the newest nuclei and nuclei-templates releases that are at least --min-age-days old, the per-arch
SHA-256 from the release's checksums file and the commit of the templates tag, and rewrites the pins in place. No
network here: the GitHub API is a dictionary of fixtures.

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("bump_nuclei_under_test", ROOT / "scripts" / "bump_nuclei.py")
bump = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = bump  # dataclasses look their module up
_spec.loader.exec_module(bump)

NOW = datetime(2026, 12, 14, 4, 17, tzinfo=timezone.utc)
API = "https://api.github.com/repos/"
NUCLEI = "projectdiscovery/nuclei"
TEMPLATES = "projectdiscovery/nuclei-templates"
FILES = ("servers/nuclei/Dockerfile", "servers/nuclei/PROVENANCE.md", "README.md")


def ago(days: float) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def checksums(version: str, amd64: str = "a" * 64, arm64: str = "b" * 64) -> bytes:
    lines = [f"{'c' * 64}  nuclei_{version}_windows_amd64.zip", f"{amd64}  nuclei_{version}_linux_amd64.zip",
             f"{'d' * 64}  nuclei_{version}_macOS_arm64.zip", f"{arm64}  nuclei_{version}_linux_arm64.zip"]
    return ("\n".join(lines) + "\n").encode()


def release(tag: str, days: float, *, repo: str = NUCLEI, draft=False, prerelease=False, assets=True) -> dict:
    version = tag.lstrip("v")
    name = f"nuclei_{version}_checksums.txt"
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease, "published_at": ago(days),
            "assets": [{"name": name,
                        "browser_download_url": f"https://github.com/{repo}/releases/download/{tag}/{name}"}]
            if assets else []}


class Api:
    """fetch(url) -> bytes from fixtures; remembers what was asked."""

    def __init__(self, nuclei_releases, templates_releases, files=None, refs=None, tags=None):
        self.urls = {f"{API}{NUCLEI}/releases?per_page=100": nuclei_releases,
                     f"{API}{TEMPLATES}/releases?per_page=100": templates_releases}
        for tag, obj in (refs or {}).items():
            self.urls[f"{API}{TEMPLATES}/git/ref/tags/{tag}"] = {"ref": f"refs/tags/{tag}", "object": obj}
        for sha, obj in (tags or {}).items():
            self.urls[f"{API}{TEMPLATES}/git/tags/{sha}"] = {"sha": sha, "object": obj}
        self.urls.update(files or {})
        self.asked = []

    def __call__(self, url: str) -> bytes:
        self.asked.append(url)
        if url not in self.urls:
            raise bump.BumpError(f"404 {url}")
        data = self.urls[url]
        return data if isinstance(data, bytes) else json.dumps(data).encode()


def standard_api(nuclei="v3.12.0", nuclei_days=20, templates="v10.6.0", templates_days=15,
                 commit="1" * 40, amd64="a" * 64, arm64="b" * 64) -> Api:
    version = nuclei.lstrip("v")
    return Api([release("v3.13.0", 2), release(nuclei, nuclei_days), release("v3.0.0", 60)],
               [release("v10.7.0", 3, repo=TEMPLATES, assets=False),
                release(templates, templates_days, repo=TEMPLATES, assets=False)],
               files={f"https://github.com/{NUCLEI}/releases/download/{nuclei}/nuclei_{version}_checksums.txt":
                      checksums(version, amd64, arm64)},
               refs={templates: {"type": "commit", "sha": commit}})


class PickRelease(unittest.TestCase):
    def test_the_newest_release_old_enough(self):
        releases = [release("v3.13.0", 2), release("v3.12.0", 20), release("v3.11.1", 60)]
        self.assertEqual(bump.pick_release(releases, 14, NOW)["tag_name"], "v3.12.0")
        self.assertEqual(bump.pick_release(releases, 0, NOW)["tag_name"], "v3.13.0")
        self.assertEqual(bump.pick_release(releases, 30, NOW)["tag_name"], "v3.11.1")

    def test_by_version_not_by_order(self):
        releases = [release("v3.10.9", 15), release("v3.12.0", 20), release("v3.11.1", 16)]
        self.assertEqual(bump.pick_release(releases, 14, NOW)["tag_name"], "v3.12.0")

    def test_drafts_prereleases_and_odd_tags_are_skipped(self):
        releases = [release("v3.13.0", 30, draft=True), release("v3.12.0", 30, prerelease=True),
                    release("nightly", 30), release("v3.11.1", 30)]
        self.assertEqual(bump.pick_release(releases, 14, NOW)["tag_name"], "v3.11.1")

    def test_none_old_enough(self):
        with self.assertRaisesRegex(bump.BumpError, "14 days"):
            bump.pick_release([release("v3.13.0", 2)], 14, NOW)


class Checksums(unittest.TestCase):
    def test_both_arches(self):
        self.assertEqual(bump.parse_checksums(checksums("3.12.0").decode(), "3.12.0"),
                         {"amd64": "a" * 64, "arm64": "b" * 64})

    def test_binary_mode_marker_and_upper_case(self):
        text = f"{'A' * 64} *nuclei_3.12.0_linux_amd64.zip\n{'b' * 64}  nuclei_3.12.0_linux_arm64.zip\n"
        self.assertEqual(bump.parse_checksums(text, "3.12.0"), {"amd64": "a" * 64, "arm64": "b" * 64})

    def test_a_missing_arch_is_refused(self):
        text = "\n".join(line for line in checksums("3.12.0").decode().splitlines() if "linux_arm64" not in line)
        with self.assertRaisesRegex(bump.BumpError, "linux_arm64"):
            bump.parse_checksums(text, "3.12.0")

    def test_another_version_is_not_taken(self):
        with self.assertRaisesRegex(bump.BumpError, "linux_amd64"):
            bump.parse_checksums(checksums("3.11.1").decode(), "3.12.0")

    def test_malformed_is_refused(self):
        for text in (f"{'a' * 63}  nuclei_3.12.0_linux_amd64.zip\n{'b' * 64}  nuclei_3.12.0_linux_arm64.zip\n",
                     checksums("3.12.0").decode() + "<html>not a checksums file</html>\n",
                     checksums("3.12.0").decode() + f"{'e' * 64}  nuclei_3.12.0_linux_amd64.zip\n",
                     ""):
            with self.subTest(text=text[-40:]), self.assertRaises(bump.BumpError):
                bump.parse_checksums(text, "3.12.0")

    def test_no_checksums_asset_is_refused(self):
        api = standard_api()
        api.urls[f"{API}{NUCLEI}/releases?per_page=100"] = [release("v3.12.0", 20, assets=False)]
        with self.assertRaisesRegex(bump.BumpError, "checksums"):
            bump.upstream(api, 14, NOW)


class TemplatesTag(unittest.TestCase):
    def test_lightweight_tag(self):
        api = Api([], [], refs={"v10.6.0": {"type": "commit", "sha": "1" * 40}})
        self.assertEqual(bump.resolve_tag(api, TEMPLATES, "v10.6.0"), "1" * 40)

    def test_annotated_tag_is_dereferenced(self):
        api = Api([], [], refs={"v10.6.0": {"type": "tag", "sha": "2" * 40}},
                  tags={"2" * 40: {"type": "commit", "sha": "3" * 40}})
        self.assertEqual(bump.resolve_tag(api, TEMPLATES, "v10.6.0"), "3" * 40)

    def test_not_a_commit_is_refused(self):
        for obj in ({"type": "tree", "sha": "4" * 40}, {"type": "commit", "sha": "xyz"}):
            api = Api([], [], refs={"v10.6.0": obj})
            with self.subTest(obj=obj), self.assertRaises(bump.BumpError):
                bump.resolve_tag(api, TEMPLATES, "v10.6.0")

    def test_a_tag_loop_is_refused(self):
        api = Api([], [], refs={"v10.6.0": {"type": "tag", "sha": "5" * 40}},
                  tags={"5" * 40: {"type": "tag", "sha": "5" * 40}})
        with self.assertRaises(bump.BumpError):
            bump.resolve_tag(api, TEMPLATES, "v10.6.0")


class Requests(unittest.TestCase):
    def test_the_token_goes_to_the_api_only(self):
        api = bump.build_request("https://api.github.com/repos/x/y/releases", "secret")
        self.assertEqual(api.get_header("Authorization"), "Bearer secret")
        download = bump.build_request("https://github.com/x/y/releases/download/v1/f.txt", "secret")
        self.assertIsNone(download.get_header("Authorization"))
        self.assertIsNone(bump.build_request("https://api.github.com/repos/x", None).get_header("Authorization"))


class Rewrite(unittest.TestCase):
    """main() on a copy of this repository's files."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        for name in FILES:
            (self.tmp / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.tmp / name)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def texts(self):
        return {name: (self.tmp / name).read_text() for name in FILES}

    def run_main(self, api, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bump.main(["--root", str(self.tmp), *args], fetch=api, now=NOW)
        return code, out.getvalue(), err.getvalue()

    def test_this_repository_is_consistent(self):
        self.assertEqual(bump.check_consistent(ROOT), [])
        pins = bump.read_pins(ROOT)
        self.assertRegex(pins.nuclei, r"^\d+\.\d+\.\d+$")
        self.assertRegex(pins.templates_commit, r"^[0-9a-f]{40}$")

    def test_bump_then_already_current(self):
        before = bump.read_pins(self.tmp)
        code, out, err = self.run_main(standard_api(commit="7" * 40))
        self.assertEqual(code, 0, err)
        self.assertIn(f"nuclei: {before.nuclei} -> 3.12.0", out)
        self.assertIn(f"nuclei-templates: v{before.templates} -> v10.6.0", out)
        self.assertEqual(bump.check_consistent(self.tmp), [])
        self.assertEqual(bump.read_pins(self.tmp), bump.Pins("3.12.0", "a" * 64, "b" * 64, "10.6.0", "7" * 40))
        texts = self.texts()
        docker = texts["servers/nuclei/Dockerfile"]
        for line in ("ARG NUCLEI_VERSION=3.12.0", "# sha256 from the release's nuclei_3.12.0_checksums.txt",
                     f"ARG NUCLEI_SHA256_AMD64={'a' * 64}", f"ARG NUCLEI_SHA256_ARM64={'b' * 64}",
                     "# nuclei-templates v10.6.0", f"ARG TEMPLATES_COMMIT={'7' * 40}"):
            self.assertIn(f"\n{line}\n", docker)
        self.assertIn('description="nuclei 3.12.0 with nuclei-templates 10.6.0 and', docker)
        self.assertNotIn(before.nuclei_sha256_amd64, docker)
        provenance = texts["servers/nuclei/PROVENANCE.md"]
        self.assertIn(f"at `{'7' * 40}` (tag v10.6.0) |", provenance)
        self.assertIn("ProjectDiscovery nuclei 3.12.0, release archive `nuclei_3.12.0_linux_<arch>.zip`", provenance)
        self.assertIn(f"- 2026-12-14: nuclei {before.nuclei} -> 3.12.0; nuclei-templates v{before.templates} -> "
                      f"v10.6.0 (`{'7' * 40}`)", provenance)
        self.assertLess(provenance.index("- 2026-12-14: nuclei 3."), provenance.index("## Audit"))
        self.assertIn("ProjectDiscovery **nuclei** 3.12.0 + nuclei-templates 10.6.0 |", texts["README.md"])

        code, out, err = self.run_main(standard_api(commit="7" * 40))
        self.assertEqual(code, 3, err)
        self.assertIn("already current", out)
        self.assertEqual(self.texts(), texts, "a second run changes nothing")

    def test_already_current(self):
        pins = bump.read_pins(self.tmp)
        texts = self.texts()
        api = standard_api(nuclei=f"v{pins.nuclei}", templates=f"v{pins.templates}", commit=pins.templates_commit,
                           amd64=pins.nuclei_sha256_amd64, arm64=pins.nuclei_sha256_arm64)
        code, out, _ = self.run_main(api)
        self.assertEqual(code, 3)
        self.assertEqual(self.texts(), texts)

    def test_check_changes_nothing(self):
        texts = self.texts()
        code, out, _ = self.run_main(standard_api(), "--check")
        self.assertEqual(code, 0)
        self.assertIn("-> 3.12.0", out)
        self.assertEqual(self.texts(), texts)

    def test_only_the_templates(self):
        pins = bump.read_pins(self.tmp)
        tool_row = re.search(r"(?m)^\| Tool \|.*$", (self.tmp / "servers/nuclei/PROVENANCE.md").read_text())[0]
        api = standard_api(nuclei=f"v{pins.nuclei}", amd64=pins.nuclei_sha256_amd64, arm64=pins.nuclei_sha256_arm64)
        code, out, err = self.run_main(api)
        self.assertEqual(code, 0, err)
        self.assertIn(f"nuclei: {pins.nuclei} (current)", out)
        provenance = (self.tmp / "servers/nuclei/PROVENANCE.md").read_text()
        self.assertIn(tool_row, provenance, "the row of a component that stays is left as it is")
        self.assertIn(f"- 2026-12-14: nuclei-templates v{pins.templates} -> v10.6.0", provenance)

    def test_never_a_downgrade(self):
        # the pinned templates may be newer than the newest release old enough (an explicit early bump)
        pins = bump.read_pins(self.tmp)
        texts = self.texts()
        api = standard_api(nuclei=f"v{pins.nuclei}", amd64=pins.nuclei_sha256_amd64, arm64=pins.nuclei_sha256_arm64,
                           templates="v10.0.0")
        code, out, _ = self.run_main(api)
        self.assertEqual(code, 3)
        self.assertIn(f"nuclei-templates: v{pins.templates} (current; newest old enough: v10.0.0)", out)
        self.assertEqual(self.texts(), texts)

    def test_same_release_other_checksums_is_refused(self):
        pins = bump.read_pins(self.tmp)
        texts = self.texts()
        api = standard_api(nuclei=f"v{pins.nuclei}", templates=f"v{pins.templates}", commit=pins.templates_commit,
                           amd64="f" * 64, arm64=pins.nuclei_sha256_arm64)
        code, _, err = self.run_main(api)
        self.assertEqual(code, 1)
        self.assertIn("differ", err)
        self.assertEqual(self.texts(), texts)

    def test_same_tag_other_commit_is_refused(self):
        pins = bump.read_pins(self.tmp)
        api = standard_api(nuclei=f"v{pins.nuclei}", templates=f"v{pins.templates}", commit="9" * 40,
                           amd64=pins.nuclei_sha256_amd64, arm64=pins.nuclei_sha256_arm64)
        code, _, err = self.run_main(api)
        self.assertEqual(code, 1)
        self.assertIn("moved", err)

    def test_files_that_disagree_are_refused(self):
        readme = self.tmp / "README.md"
        readme.write_text(re.sub(r"nuclei-templates \d+\.\d+\.\d+", "nuclei-templates 1.0.0", readme.read_text()))
        code, _, err = self.run_main(standard_api())
        self.assertEqual(code, 1)
        self.assertIn("README.md", err)

    def test_a_network_error_is_an_error(self):
        code, _, err = self.run_main(Api([], []))
        self.assertEqual(code, 1)
        self.assertTrue(err)


class UpstreamWorkflow(unittest.TestCase):
    """.github/workflows/upstream.yml (read as text): weekly, nuclei every second week, a PR and a build run."""

    def setUp(self):
        self.text = (ROOT / ".github/workflows/upstream.yml").read_text()
        self.build = (ROOT / ".github/workflows/build.yml").read_text()

    def test_weekly_and_by_hand(self):
        self.assertRegex(self.text, r'(?m)^  schedule:\n    - cron: "\d+ \d+ \* \* 1"')
        self.assertRegex(self.text, r"(?m)^  workflow_dispatch:\n    inputs:\n      force:")

    def test_nuclei_every_second_week(self):
        self.assertRegex(self.text, r"(?m)^  nuclei:$")
        self.assertIn("date -u +%V", self.text)
        self.assertIn("% 2", self.text)
        self.assertIn("inputs.force", self.text)

    def test_the_bump_a_pr_and_a_build(self):
        self.assertIn("python3 scripts/bump_nuclei.py", self.text)
        self.assertIn('branch="bump/nuclei-$(date -u +%Y-%m-%d)"', self.text)
        self.assertIn("gh pr create", self.text)
        self.assertIn("--record-review nuclei", self.text)
        self.assertIn('gh workflow run build.yml --ref "$branch"', self.text)
        for permission in ("contents: write", "pull-requests: write", "actions: write"):
            self.assertIn(permission, self.text)

    def test_actions_pinned_as_build_yml_pins_them(self):
        uses = re.findall(r"(?m)^\s*(?:- )?uses: (\S+)@(\S+) # (v\S+)$", self.text)
        self.assertTrue(uses)
        build_uses = dict((name, (sha, tag)) for name, sha, tag in
                          re.findall(r"(?m)^\s*(?:- )?uses: (\S+)@(\S+) # (v\S+)$", self.build))
        for name, sha, tag in uses:
            self.assertRegex(sha, r"^[0-9a-f]{40}$")
            self.assertEqual(build_uses.get(name), (sha, tag), f"{name}: the pin of build.yml")
        self.assertEqual({name for name, _, _ in uses}, {"actions/checkout"}, "no other action")
        self.assertEqual(len(re.findall(r"(?m)^\s*(?:- )?uses: ", self.text)), len(uses), "every action pinned")


if __name__ == "__main__":
    unittest.main()
