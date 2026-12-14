#!/usr/bin/env python3
"""Raise servers/nuclei's pins to the newest nuclei and nuclei-templates releases (standard library, Python 3.9+).

Reads the GitHub REST API (the token of GITHUB_TOKEN when set, sent to api.github.com only):

- nuclei: the newest release (no draft, no pre-release) at least --min-age-days old; the SHA-256 of
  nuclei_<ver>_linux_amd64.zip and nuclei_<ver>_linux_arm64.zip from its asset nuclei_<ver>_checksums.txt
  (refused when missing or malformed);
- nuclei-templates: the newest release at least --min-age-days old, its tag resolved to a commit (an annotated
  tag dereferenced).

A release older than the pinned one is never taken (an early bump stays); the pinned release with other
checksums or a moved tag is refused. Rewrites in place: servers/nuclei/Dockerfile (ARGs, their comments, the
image description), servers/nuclei/PROVENANCE.md (the Tool and Templates rows, a dated line under "Updates") and
the nuclei row of README.md. The review of the changed Dockerfile is the maintainer's
(scripts/sign_catalog.py --record-review nuclei).

    scripts/bump_nuclei.py [--min-age-days 14] [--check] [--root DIR]

Exit 0: changed (with --check: would change), 3: already current, 1: error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

ROOT = Path(__file__).resolve().parent.parent
API = "https://api.github.com"
NUCLEI_REPO = "projectdiscovery/nuclei"
TEMPLATES_REPO = "projectdiscovery/nuclei-templates"
DOCKERFILE = "servers/nuclei/Dockerfile"
PROVENANCE = "servers/nuclei/PROVENANCE.md"
README = "README.md"
ARCHES = ("amd64", "arm64")
EXIT_CHANGED, EXIT_ERROR, EXIT_CURRENT = 0, 1, 3

Fetch = Callable[[str], bytes]
_VERSION = re.compile(r"^v?(\d+(?:\.\d+){1,3})$")


class BumpError(Exception):
    """Something this script will not pin; the text says why."""


@dataclass(frozen=True)
class Pins:
    nuclei: str                 # "3.11.1"
    nuclei_sha256_amd64: str
    nuclei_sha256_arm64: str
    templates: str              # "10.5.4" (the tag without its "v")
    templates_commit: str


# --- the network ------------------------------------------------------------------------------------------------

def build_request(url: str, token: Optional[str]) -> urllib.request.Request:
    request = urllib.request.Request(url, headers={"User-Agent": "axross-mcp-hub-bump",
                                                   "Accept": "application/vnd.github+json"})
    if token and url.startswith(API + "/"):
        # not forwarded on a redirect (a release download leaves github.com)
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    return request


def make_fetch(token: Optional[str]) -> Fetch:
    def fetch(url: str) -> bytes:
        if not url.startswith("https://"):
            raise BumpError(f"not https: {url}")
        with urllib.request.urlopen(build_request(url, token), timeout=60) as answer:
            return answer.read(16 * 1024 * 1024)
    return fetch


def get_json(fetch: Fetch, url: str):
    try:
        return json.loads(fetch(url).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise BumpError(f"{url}: not JSON ({error})") from None


# --- upstream ---------------------------------------------------------------------------------------------------

def version_of(tag: str) -> Optional[tuple]:
    match = _VERSION.match(tag or "")
    return tuple(int(part) for part in match[1].split(".")) if match else None


def _published(release: dict) -> Optional[datetime]:
    try:
        return datetime.strptime(release.get("published_at") or "", "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def pick_release(releases: list, min_age_days: float, now: datetime) -> dict:
    """The release with the highest version among those published at least MIN_AGE_DAYS before NOW (no draft, no
    pre-release, a tag vX.Y.Z)."""
    if not isinstance(releases, list):
        raise BumpError("the releases are not a list")
    cutoff = now - timedelta(days=min_age_days)
    eligible = [r for r in releases if isinstance(r, dict) and not r.get("draft") and not r.get("prerelease")
                and version_of(r.get("tag_name")) and _published(r) and _published(r) <= cutoff]
    if not eligible:
        raise BumpError(f"no release at least {min_age_days:g} days old")
    return max(eligible, key=lambda r: version_of(r["tag_name"]))


_CHECKSUM_LINE = re.compile(r"^([0-9a-fA-F]{64}) [ *]?(\S+)$")


def parse_checksums(text: str, version: str) -> dict:
    """{arch: sha256} for nuclei_VERSION_linux_ARCH.zip from a sha256sum file; every line must be one."""
    sums: dict = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = _CHECKSUM_LINE.match(line.strip())
        if not match:
            raise BumpError(f"checksums line {number} is malformed: {line[:80]!r}")
        digest, name = match[1].lower(), match[2]
        if sums.get(name, digest) != digest:
            raise BumpError(f"checksums name {name} twice with different hashes")
        sums[name] = digest
    result = {}
    for arch in ARCHES:
        name = f"nuclei_{version}_linux_{arch}.zip"
        if name not in sums:
            raise BumpError(f"checksums have no {name}")
        result[arch] = sums[name]
    return result


def resolve_tag(fetch: Fetch, repo: str, tag: str) -> str:
    """The commit TAG of REPO names (annotated tags dereferenced)."""
    obj = (get_json(fetch, f"{API}/repos/{repo}/git/ref/tags/{tag}") or {}).get("object") or {}
    seen = set()
    while obj.get("type") == "tag":
        sha = obj.get("sha")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha) or sha in seen or len(seen) >= 5:
            raise BumpError(f"{repo} tag {tag}: cannot dereference {sha!r}")
        seen.add(sha)
        obj = (get_json(fetch, f"{API}/repos/{repo}/git/tags/{sha}") or {}).get("object") or {}
    sha = obj.get("sha")
    if obj.get("type") != "commit" or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise BumpError(f"{repo} tag {tag} names no commit ({obj.get('type')!r} {sha!r})")
    return sha


@dataclass(frozen=True)
class Candidate:
    tag: str
    published: str


def upstream(fetch: Fetch, min_age_days: float, now: datetime, current: Optional[Pins] = None):
    """(Pins, {"nuclei": Candidate, "templates": Candidate}) of the newest releases old enough; a component
    whose candidate is older than CURRENT's keeps CURRENT's pins."""
    nuclei = pick_release(get_json(fetch, f"{API}/repos/{NUCLEI_REPO}/releases?per_page=100"), min_age_days, now)
    templates = pick_release(get_json(fetch, f"{API}/repos/{TEMPLATES_REPO}/releases?per_page=100"),
                             min_age_days, now)
    found = {"nuclei": Candidate(nuclei["tag_name"], nuclei["published_at"][:10]),
             "templates": Candidate(templates["tag_name"], templates["published_at"][:10])}

    nuclei_version = ".".join(map(str, version_of(nuclei["tag_name"])))
    if current and version_of(nuclei_version) < version_of(current.nuclei):
        sums = {"amd64": current.nuclei_sha256_amd64, "arm64": current.nuclei_sha256_arm64}
        nuclei_version = current.nuclei
    else:
        name = f"nuclei_{nuclei_version}_checksums.txt"
        url = next((a.get("browser_download_url") for a in nuclei.get("assets") or []
                    if isinstance(a, dict) and a.get("name") == name), None)
        if not url:
            raise BumpError(f"nuclei {nuclei['tag_name']}: no asset {name} (checksums)")
        if not url.startswith(f"https://github.com/{NUCLEI_REPO}/releases/download/"):
            raise BumpError(f"nuclei {nuclei['tag_name']}: {name} is not a release download of {NUCLEI_REPO}: {url}")
        try:
            text = fetch(url).decode("utf-8")
        except UnicodeDecodeError:
            raise BumpError(f"{name} is not text") from None
        sums = parse_checksums(text, nuclei_version)
        if current and nuclei_version == current.nuclei and (
                sums != {"amd64": current.nuclei_sha256_amd64, "arm64": current.nuclei_sha256_arm64}):
            raise BumpError(f"nuclei {nuclei_version}: the release's checksums differ from the pinned ones "
                            "(the release was changed: check it by hand)")

    templates_version = ".".join(map(str, version_of(templates["tag_name"])))
    if current and version_of(templates_version) < version_of(current.templates):
        templates_version, commit = current.templates, current.templates_commit
    else:
        commit = resolve_tag(fetch, TEMPLATES_REPO, templates["tag_name"])
        if current and templates_version == current.templates and commit != current.templates_commit:
            raise BumpError(f"nuclei-templates {templates['tag_name']}: the tag moved from "
                            f"{current.templates_commit} to {commit} (check it by hand)")
    return Pins(nuclei_version, sums["amd64"], sums["arm64"], templates_version, commit), found


# --- the files --------------------------------------------------------------------------------------------------

def _one(pattern: str, text: str, where: str) -> re.Match:
    matches = list(re.finditer(pattern, text, re.M))
    if len(matches) != 1:
        raise BumpError(f"{where}: {len(matches)} matches of {pattern!r} (want 1)")
    return matches[0]


_DOCKER = {
    "nuclei": r"^ARG NUCLEI_VERSION=(\d+(?:\.\d+)+)$",
    "checksums_comment": r"^# sha256 from the release's nuclei_(\d+(?:\.\d+)+)_checksums\.txt$",
    "amd64": r"^ARG NUCLEI_SHA256_AMD64=([0-9a-f]{64})$",
    "arm64": r"^ARG NUCLEI_SHA256_ARM64=([0-9a-f]{64})$",
    "templates_comment": r"^# nuclei-templates v(\d+(?:\.\d+)+)$",
    "commit": r"^ARG TEMPLATES_COMMIT=([0-9a-f]{40})$",
    "label": r'description="nuclei (\d+(?:\.\d+)+) with nuclei-templates (\d+(?:\.\d+)+) and ',
}
_TOOL_ROW = r"^\| Tool \| ProjectDiscovery nuclei (\d+(?:\.\d+)+), .*\|$"
_TEMPLATES_ROW = r"^\| Templates \| https://github\.com/projectdiscovery/nuclei-templates at `([0-9a-f]{40})` " \
                 r"\(tag v(\d+(?:\.\d+)+)\) \|$"
_README_ROW = r"^(\| \[nuclei\]\(servers/nuclei\) \| [^|]*\| ProjectDiscovery \*\*nuclei\*\* )(\d+(?:\.\d+)+)" \
              r"( \+ nuclei-templates )(\d+(?:\.\d+)+)( \|.*)$"


def read_pins(root: Path) -> Pins:
    """The pins of the Dockerfile."""
    text = (root / DOCKERFILE).read_text(encoding="utf-8")
    get = {key: _one(pattern, text, DOCKERFILE) for key, pattern in _DOCKER.items()}
    return Pins(get["nuclei"][1], get["amd64"][1], get["arm64"][1], get["templates_comment"][1], get["commit"][1])


def check_consistent(root: Path) -> list:
    """Where the Dockerfile, PROVENANCE.md and README.md disagree on the pins (empty: they agree)."""
    try:
        pins = read_pins(root)
        docker = (root / DOCKERFILE).read_text(encoding="utf-8")
        provenance = (root / PROVENANCE).read_text(encoding="utf-8")
        readme = (root / README).read_text(encoding="utf-8")
        label = _one(_DOCKER["label"], docker, DOCKERFILE)
        tool = _one(_TOOL_ROW, provenance, PROVENANCE)
        templates = _one(_TEMPLATES_ROW, provenance, PROVENANCE)
        row = _one(_README_ROW, readme, README)
    except (BumpError, OSError) as error:
        return [str(error)]
    problems = []
    seen = {
        f"{DOCKERFILE}: the checksums comment": (_one(_DOCKER["checksums_comment"], docker, DOCKERFILE)[1],
                                                 pins.nuclei),
        f"{DOCKERFILE}: the image description (nuclei)": (label[1], pins.nuclei),
        f"{DOCKERFILE}: the image description (templates)": (label[2], pins.templates),
        f"{PROVENANCE}: the Tool row": (tool[1], pins.nuclei),
        f"{PROVENANCE}: the Templates row (commit)": (templates[1], pins.templates_commit),
        f"{PROVENANCE}: the Templates row (tag)": (templates[2], pins.templates),
        f"{README}: the nuclei row (nuclei)": (row[2], pins.nuclei),
        f"{README}: the nuclei row (templates)": (row[4], pins.templates),
    }
    for where, (found, want) in seen.items():
        if found != want:
            problems.append(f"{where} says {found}, the Dockerfile {want}")
    for arch in ARCHES:
        digest = getattr(pins, f"nuclei_sha256_{arch}")
        if f"{arch} `{digest[:8]}..." not in tool[0]:
            problems.append(f"{PROVENANCE}: the Tool row does not name the {arch} SHA-256 {digest[:8]}...")
    return problems


def _sub(pattern: str, replacement: str, text: str, where: str) -> str:
    _one(pattern, text, where)
    return re.sub(pattern, lambda _m: replacement, text, count=1, flags=re.M)


def render(root: Path, old: Pins, new: Pins) -> dict:
    """{path: text} of the three files with NEW's pins (no Updates line); the PROVENANCE.md row of a component
    that keeps OLD's pins stays as it is."""
    docker = (root / DOCKERFILE).read_text(encoding="utf-8")
    for key, line in (("nuclei", f"ARG NUCLEI_VERSION={new.nuclei}"),
                      ("checksums_comment", f"# sha256 from the release's nuclei_{new.nuclei}_checksums.txt"),
                      ("amd64", f"ARG NUCLEI_SHA256_AMD64={new.nuclei_sha256_amd64}"),
                      ("arm64", f"ARG NUCLEI_SHA256_ARM64={new.nuclei_sha256_arm64}"),
                      ("templates_comment", f"# nuclei-templates v{new.templates}"),
                      ("commit", f"ARG TEMPLATES_COMMIT={new.templates_commit}"),
                      ("label", f'description="nuclei {new.nuclei} with nuclei-templates {new.templates} and ')):
        docker = _sub(_DOCKER[key], line, docker, DOCKERFILE)

    provenance = (root / PROVENANCE).read_text(encoding="utf-8")
    short = lambda digest: f"`{digest[:8]}...{digest[-4:]}`"  # noqa: E731
    if old.nuclei_sha256_amd64 != new.nuclei_sha256_amd64 or old.nuclei_sha256_arm64 != new.nuclei_sha256_arm64 \
            or old.nuclei != new.nuclei:
        provenance = _sub(_TOOL_ROW, (
            f"| Tool | ProjectDiscovery nuclei {new.nuclei}, release archive `nuclei_{new.nuclei}_linux_<arch>.zip`, "
            f"checked against the SHA-256 of the release's `nuclei_{new.nuclei}_checksums.txt` "
            f"(amd64 {short(new.nuclei_sha256_amd64)}, arm64 {short(new.nuclei_sha256_arm64)}) |"),
            provenance, PROVENANCE)
    if (old.templates, old.templates_commit) != (new.templates, new.templates_commit):
        provenance = _sub(_TEMPLATES_ROW, (
            f"| Templates | https://github.com/projectdiscovery/nuclei-templates at `{new.templates_commit}` "
            f"(tag v{new.templates}) |"), provenance, PROVENANCE)

    readme = (root / README).read_text(encoding="utf-8")
    row = _one(_README_ROW, readme, README)
    readme = _sub(_README_ROW, f"{row[1]}{new.nuclei}{row[3]}{new.templates}{row[5]}", readme, README)
    return {DOCKERFILE: docker, PROVENANCE: provenance, README: readme}


def changes(old: Pins, new: Pins) -> list:
    """What changed, one phrase per component."""
    out = []
    if (old.nuclei, old.nuclei_sha256_amd64, old.nuclei_sha256_arm64) != \
            (new.nuclei, new.nuclei_sha256_amd64, new.nuclei_sha256_arm64):
        out.append(f"nuclei {old.nuclei} -> {new.nuclei}")
    if (old.templates, old.templates_commit) != (new.templates, new.templates_commit):
        out.append(f"nuclei-templates v{old.templates} -> v{new.templates} (`{new.templates_commit}`)")
    return out


def add_update_line(provenance: str, line: str) -> str:
    """LINE appended to the list under "## Updates" (the section made before "## Audit" when missing)."""
    section = re.search(r"(?m)^## Updates\n\n((?:- .*\n)*)", provenance)
    if section:
        return provenance[:section.end()] + line + "\n" + provenance[section.end():]
    audit = _one(r"^## Audit$", provenance, PROVENANCE)
    return provenance[:audit.start()] + f"## Updates\n\n{line}\n\n" + provenance[audit.start():]


# --- main -------------------------------------------------------------------------------------------------------

def _status(name: str, old: str, new: str, candidate: Candidate, prefix: str = "") -> str:
    if old == new:
        note = "" if version_of(new) == version_of(candidate.tag) else f"; newest old enough: {candidate.tag}"
        return f"- {name}: {prefix}{new} (current{note})"
    return f"- {name}: {prefix}{old} -> {prefix}{new} ({candidate.tag}, released {candidate.published})"


def main(argv=None, fetch: Optional[Fetch] = None, now: Optional[datetime] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--min-age-days", type=float, default=14,
                        help="take only releases at least this many days old (default 14)")
    parser.add_argument("--check", action="store_true", help="change nothing; exit 0 when an update is due")
    parser.add_argument("--root", type=Path, default=ROOT, help="the repository (default: this one)")
    args = parser.parse_args(argv)
    if args.min_age_days < 0:
        parser.error("--min-age-days: 0 or more")
    fetch = fetch or make_fetch(os.environ.get("GITHUB_TOKEN") or None)
    now = now or datetime.now(timezone.utc)
    try:
        problems = check_consistent(args.root)
        if problems:
            raise BumpError("the pins disagree:\n  " + "\n  ".join(problems))
        old = read_pins(args.root)
        new, found = upstream(fetch, args.min_age_days, now, old)
        print(_status("nuclei", old.nuclei, new.nuclei, found["nuclei"]))
        print(_status("nuclei-templates", old.templates, new.templates, found["templates"], prefix="v"))
        what = changes(old, new)
        if not what:
            print("already current")
            return EXIT_CURRENT
        texts = render(args.root, old, new)
        texts[PROVENANCE] = add_update_line(
            texts[PROVENANCE], f"- {now:%Y-%m-%d}: {'; '.join(what)} - scripts/bump_nuclei.py, releases at least "
                               f"{args.min_age_days:g} days old.")
        if args.check:
            print("update due (--check: nothing changed)")
            return EXIT_CHANGED
        for path, text in texts.items():
            if (args.root / path).read_text(encoding="utf-8") != text:
                (args.root / path).write_text(text, encoding="utf-8")
                print(f"- wrote {path}")
        problems = check_consistent(args.root)
        if problems:
            raise BumpError("after the rewrite the pins disagree:\n  " + "\n  ".join(problems))
        return EXIT_CHANGED
    except BumpError as error:
        print(f"bump_nuclei: {error}", file=sys.stderr)
    except OSError as error:  # urllib's errors included
        print(f"bump_nuclei: {type(error).__name__}: {error}", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
