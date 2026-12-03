#!/usr/bin/env python3
"""Which archives a release publishes, and whether the tag allows it (release.yml, `publish` job).

Usage: scripts/release-archives.py --tag TAG --dist DIR

A plain v<version> tag is the official release and needs all four target archives. A pre-release tag
(v<version>-<suffix>) may be published when some targets did not build, but it must still carry at least one archive,
and at least one Linux archive (x86_64 or aarch64), and it names exactly which archives it carries.

With a passing check, DIR gets a SHA256SUMS covering exactly the archives present (each checked against its
.sha256 file; the .sha256 files are removed) and RELEASE-NOTES.md listing them and any missing targets. Exit status:
0 on success, 1 when the tag does not allow what is present. Standard library only.
"""

import argparse
import hashlib
import pathlib
import sys

TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
)
LINUX = TARGETS[:2]


def archive_name(target):
    return f"vta-agent-memory-{target}.tar.gz"


def present_targets(names):
    """The targets with an archive among `names`, in TARGETS order."""
    return [t for t in TARGETS if archive_name(t) in names]


def check(tag, names):
    """Every reason `tag` may not publish the archives in `names`; an empty list when it may."""
    present = present_targets(names)
    missing = [t for t in TARGETS if t not in present]
    problems = []
    if not present:
        return ["no archive was built, so there is nothing to publish"]
    if "-" not in tag:
        if missing:
            problems.append(f"{tag} is an official release and needs all four archives; missing: {', '.join(missing)}")
    elif not any(t in present for t in LINUX):
        problems.append(f"neither linux archive ({', '.join(LINUX)}) was built")
    return problems


def notes(names):
    """The release notes' own lines: the archives present, and the targets that are not."""
    present = present_targets(names)
    missing = [t for t in TARGETS if t not in present]
    lines = [f"Archives in this release ({len(present)} of {len(TARGETS)}):", ""]
    lines += [f"- {archive_name(t)}" for t in present]
    if missing:
        lines += ["", "Not built for this release: " + ", ".join(missing) + "."]
    if "aarch64-apple-darwin" in present:
        lines += [
            "",
            "The aarch64-apple-darwin archive is cross-compiled on an Intel macOS runner; CI does not run it on arm hardware.",
        ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True)
    ap.add_argument("--dist", required=True)
    args = ap.parse_args(argv)
    dist = pathlib.Path(args.dist)
    names = {p.name for p in dist.glob("*.tar.gz")}
    problems = check(args.tag, names)
    if problems:
        for p in problems:
            print(f"::error::{p}")
        return 1
    present = present_targets(names)
    lines = []
    for t in present:
        archive = dist / archive_name(t)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        recorded = (dist / (archive.name + ".sha256")).read_text().split()[0]
        if digest != recorded:
            print(f"::error::{archive.name} does not match its recorded checksum")
            return 1
        lines.append(f"{digest}  {archive.name}")
    (dist / "SHA256SUMS").write_text("\n".join(sorted(lines, key=lambda l: l.split()[1])) + "\n")
    for f in dist.glob("*.sha256"):
        f.unlink()
    (dist / "RELEASE-NOTES.md").write_text(notes(names))
    print((dist / "RELEASE-NOTES.md").read_text())
    print((dist / "SHA256SUMS").read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
