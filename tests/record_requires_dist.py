"""Records the requirements the package index states for each package of the
securelock's requirements.txt at the version it pins: for every name==version
of the list, info.requires_dist of https://pypi.org/pypi/<name>/<version>/json,
each line as the index gives it (null where the index states none). It writes
them to securelock_requires_dist.json beside this file, keyed by name==version
with the names in their canonical form, the keys and each package's lines
sorted. test_build_pins.py holds that file to the list and walks it.

Run by hand, from any directory: python tests/record_requires_dist.py
It reads the list, contacts pypi.org alone and writes that one file."""
import json
import re
import urllib.request
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import Version

REPO = Path(__file__).resolve().parents[1]
LIST = REPO / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "build" / "securelock" / "requirements.txt"
RECORD = Path(__file__).resolve().parent / "securelock_requires_dist.json"
INDEX = "https://pypi.org/pypi/{name}/{version}/json"


def listed(text):
    """[(canonical name, version)] of every name==version line of a
    requirements file's text."""
    return [(canonicalize_name(name), version)
            for name, version in re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)", text, re.M)]


def requires_dist(name, version):
    """info.requires_dist of the index's document of `name` at `version`,
    sorted, or None where the document states none. A document of another
    package or version raises ValueError."""
    request = urllib.request.Request(INDEX.format(name=name, version=version),
                                     headers={"Accept": "application/json",
                                              "User-Agent": "ethernity-cloud-sdk-py-tests"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        info = json.load(answer)["info"]
    if canonicalize_name(info["name"]) != name or Version(info["version"]) != Version(version):
        raise ValueError(f"the index answered {info['name']} {info['version']} for {name}=={version}")
    lines = info["requires_dist"]
    return None if lines is None else sorted(lines)


def main():
    record = {f"{name}=={version}": requires_dist(name, version)
              for name, version in listed(LIST.read_text(encoding="utf-8"))}
    RECORD.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{RECORD}: {len(record)} packages")


if __name__ == "__main__":
    main()
