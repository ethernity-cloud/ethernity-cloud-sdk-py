"""The inputs of the securelock's build named by digest and by hash: every
image Dockerfile.tpl names that is no stage of its own and no image the
build makes is named by digest, those etny-pynithy's trustedzone names by
the same digest, and the SCONE Python base by digest in BASE_IMAGE_TAG;
the build's registry is registry:2 by the digest a node agent runs; the LAS
is named by its tag and by digest, and the publish's Kubo by digest unless
ECLD_KUBO_IMAGE names another; the securelock's packages are installed with
--require-hashes from requirements.txt alone, the build directory's one
list: each line but web3's, websockets' and types-requests' etny-pynithy's,
those three by the SHA-256 of their wheels, web3 at the version this
interpreter holds; and each requirement a package of the list states on the
freeze stage, and each it states under an extra a requirement walked asks
of it, names a package of the list at a version it admits. The requirements
are those the package index states for each package at the version the list
pins, as securelock_requires_dist.json records them
(record_requires_dist.py writes it), and that file holds the list's names
at its versions alone. The lines read from etny-pynithy and mvp-pox-node are
read by commit from a checkout beside this repository, and those tests skip
without one. No docker, no network."""
import importlib.metadata
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from ethernity_cloud_sdk_py.commands import enums
from ethernity_cloud_sdk_py.commands.pynithy import build, local_registry
from tests.record_requires_dist import RECORD

REPO = Path(__file__).resolve().parents[1]
SECURELOCK = REPO / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "build" / "securelock"
# The commits of the other programs the pins are read from.
PYNITHY_COMMIT = "1041774"
AGENT_COMMIT = "c2b7ab3"
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
# The images Dockerfile.tpl's stages are made FROM that the build makes.
BUILT = {"etny-securelock-base", "etny-securelock-serverless"}
# The version of web3, websockets and types-requests, and the SHA-256 of the
# py3-none-any wheel the package index lists for each: the file pip installs
# on CPython 3.14 with musl.
WHEELS = {
    "web3": ("7.6.0", ["670dac222b2ec5ce72f4572d8e5d91afe79fcac03af9dabfc69da4fe9f6621df"]),
    "websockets": ("13.1", ["a9a396a6ad26130cdae92ae10c36af09d9bfe6cafe69670fd3b6da9b07b4044f"]),
    "types-requests": ("2.33.0.20261030", ["06cfc2e92399bf46eda78a65cd0e2203d29ebbeede78b4ab0a5922f749ce1492"]),
}
# The variables a requirement's marker reads, of the freeze stage's
# interpreter: CPython 3.14 on x86-64 Linux.
FREEZE_STAGE = {"os_name": "posix", "sys_platform": "linux", "platform_system": "Linux",
                "platform_machine": "x86_64", "platform_release": "", "platform_version": "",
                "platform_python_implementation": "CPython", "implementation_name": "cpython",
                "implementation_version": "3.14", "python_version": "3.14", "python_full_version": "3.14"}


def _read(path):
    return Path(path).read_text(encoding="utf-8").replace("\r\n", "\n")


def _checkout(name, variable):
    """`variable` of the environment, else the first `name` beside this
    repository or beside a directory above it that holds a .git; None."""
    candidates = [Path(os.environ[variable])] if os.environ.get(variable) else []
    candidates += [base.parent / name for base in [REPO] + list(REPO.parents)]
    return next((c for c in candidates if (c / ".git").exists()), None)


def _shown(name, variable, commit, path):
    checkout = _checkout(name, variable)
    if checkout is None:
        pytest.skip(f"no {name} checkout beside this repository (set {variable})")
    shown = subprocess.run(["git", "-C", str(checkout), "show", f"{commit}:{path}"], capture_output=True)
    if shown.returncode != 0:
        pytest.skip(f"the {name} checkout holds no {commit}")
    return shown.stdout.decode("utf-8").replace("\r\n", "\n")


def _froms(dockerfile):
    """(image, stage name or None) of every FROM and COPY --from of a
    Dockerfile's text."""
    froms = re.findall(r"^FROM (\S+)(?: AS (\S+))?$", dockerfile, re.M)
    copies = [(image, None) for image in re.findall(r"^COPY --from=(\S+) ", dockerfile, re.M)]
    return froms + copies


def test_every_image_the_dockerfile_takes_is_named_by_digest_or_made_by_the_build():
    dockerfile = _read(SECURELOCK / "Dockerfile.tpl")
    stages = {name for _, name in _froms(dockerfile) if name}
    pulled = sorted({image for image, _ in _froms(dockerfile) if image not in stages | BUILT})
    assert pulled and [image for image in pulled if not DIGEST.search(image)] == []
    assert enums.BASE_IMAGE_TAG.startswith("python-3.14.6-alpine3.24-scone6.0.7@sha256:")
    assert DIGEST.search(enums.BASE_IMAGE_TAG)
    rendered = build.render_base_dockerfile(_read(SECURELOCK / "Dockerfile.base.tpl"), enums.BASE_IMAGES,
                                            enums.BASE_IMAGE_TAG)
    assert rendered.startswith(f"FROM {enums.BASE_IMAGES}:{enums.BASE_IMAGE_TAG} AS release\n")


def test_the_digests_are_the_python_trustedzone_s():
    theirs = _shown("etny-pynithy", "ETNY_PYNITHY", PYNITHY_COMMIT, "v3/build/trustedzone/Dockerfile.tmpl")
    named = {image for image, _ in _froms(theirs) if DIGEST.search(image)}
    ours = {image for image, _ in _froms(_read(SECURELOCK / "Dockerfile.tpl")) if DIGEST.search(image)}
    assert ours <= named
    assert f"{enums.BASE_IMAGES}:{enums.BASE_IMAGE_TAG}" in named


def test_the_build_s_registry_is_the_agent_s_registry_2():
    theirs = _shown("mvp-pox-node", "MVP_POX_NODE", AGENT_COMMIT, "node/etny-node.py")
    assert f"REGISTRY_IMAGE = '{local_registry.REGISTRY_IMAGE}'" in theirs
    assert DIGEST.search(local_registry.REGISTRY_IMAGE)


def test_the_las_is_named_by_its_tag_and_by_digest():
    assert re.fullmatch(r"registry\.ethernity\.cloud:443/\S+/sconecuratedimages/las:scone6\.0\.7@sha256:[0-9a-f]{64}",
                        build.LAS_IMAGE)


def _kubo_image(environment):
    """local_kubo.KUBO_IMAGE as an interpreter of its own imports it, in this
    environment without ECLD_KUBO_IMAGE and with `environment` over it."""
    env = {name: value for name, value in os.environ.items() if name != "ECLD_KUBO_IMAGE"}
    env.update(environment)
    imported = subprocess.run(
        [sys.executable, "-c", "from ethernity_cloud_sdk_py.commands.pynithy import local_kubo; "
                               "print(local_kubo.KUBO_IMAGE)"],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=120)
    assert imported.returncode == 0, imported.stderr
    return imported.stdout.strip()


def test_the_publish_s_kubo_is_ipfs_kubo_by_digest_unless_ecld_kubo_image_names_another():
    assert re.fullmatch(r"ipfs/kubo@sha256:[0-9a-f]{64}", _kubo_image({}))
    assert _kubo_image({"ECLD_KUBO_IMAGE": "ipfs/kubo:v0.39.0"}) == "ipfs/kubo:v0.39.0"


def _entries(text):
    """{name: (version, [hashes])} of a requirements file's text."""
    found = {}
    for name, version, rest in re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)((?: \\\n\s+--hash=sha256:[0-9a-f]{64})*)",
                                          text, re.M):
        found[name.lower()] = (version, re.findall(r"sha256:([0-9a-f]{64})", rest))
    return found


def test_each_package_is_pinned_by_one_hash_and_all_but_three_as_etny_pynithy_pins_them():
    ours = _entries(_read(SECURELOCK / "requirements.txt"))
    assert len(ours) == 46 and all(len(hashes) == 1 for _, hashes in ours.values())
    for name in ("cryptography", "pycryptodome", "web3", "eth-account", "eth-hash", "eth-keys", "eth-abi", "minio",
                 "urllib3", "certifi"):
        assert name in ours, name
    theirs = _entries(_shown("etny-pynithy", "ETNY_PYNITHY", PYNITHY_COMMIT, "v3/build/trustedzone/requirements.txt"))
    others = {name: entry for name, entry in ours.items() if name not in WHEELS}
    assert len(others) == 43 and {name: theirs.get(name) for name in others} == others


def test_web3_websockets_and_types_requests_are_pinned_by_their_wheels_web3_at_this_interpreter_s_version():
    ours = _entries(_read(SECURELOCK / "requirements.txt"))
    assert {name: ours.get(name) for name in WHEELS} == WHEELS
    assert ours["web3"][0] == importlib.metadata.version("web3")


def _pins():
    """{canonical name: version} of requirements.txt, in its order."""
    return {canonicalize_name(name): version
            for name, (version, _) in _entries(_read(SECURELOCK / "requirements.txt")).items()}


def _recorded():
    """securelock_requires_dist.json: {name==version: the Requires-Dist lines
    the package index states for it, or None where it states none}."""
    return json.loads(RECORD.read_text(encoding="utf-8"))


def _requires(pins):
    """{name: the recorded Requires-Dist lines of name at its version} of
    every package of `pins`."""
    recorded = _recorded()
    return {name: recorded[f"{name}=={version}"] for name, version in pins.items()}


def _unmet(pins, requires):
    """The walk of a list, `pins` ({canonical name: version}), over `requires`
    ({canonical name: its Requires-Dist lines, or None}): each package of the
    list with no extra, then each package a walked requirement names with
    the extras that requirement asks of it. A walked package's requirement
    whose marker holds on the freeze stage with no extra or under one of the
    extras the package is walked with is unmet when it names no package of
    the list, or one at a version it does not admit. Returns the unmet ones
    as [(package, requirement line)], and every (package, extras) walked."""
    unmet, walked = [], [(name, ()) for name in pins]
    for name, extras in walked:
        for line in requires.get(name) or []:
            requirement = Requirement(line)
            if requirement.marker is not None and not any(
                    requirement.marker.evaluate({**FREEZE_STAGE, "extra": extra}) for extra in ("", *extras)):
                continue
            needed = canonicalize_name(requirement.name)
            if needed not in pins or not requirement.specifier.contains(pins[needed], prereleases=True):
                if (name, line) not in unmet:
                    unmet.append((name, line))
            elif requirement.extras:
                asked = (needed, tuple(sorted(canonicalize_name(extra) for extra in requirement.extras)))
                if asked not in walked:
                    walked.append(asked)
    return unmet, walked


def test_the_recorded_requirements_are_of_the_list_s_packages_at_its_versions_in_one_order():
    recorded = _recorded()
    # The same names at the same versions, none more and none fewer.
    assert sorted(recorded) == sorted(f"{name}=={version}" for name, version in _pins().items())
    # The keys sorted, each package's lines sorted, None where the index states none.
    assert list(recorded) == sorted(recorded)
    assert [key for key, lines in recorded.items()
            if lines is not None and not (lines == sorted(lines) and all(isinstance(line, str) for line in lines))] == []


def test_what_each_package_of_the_list_requires_on_the_freeze_stage_is_in_the_list_at_a_version_it_admits():
    pins = _pins()
    unmet, walked = _unmet(pins, _requires(pins))
    assert unmet == []
    assert set(WHEELS) <= {name for name, _ in walked}
    # web3 asks eth-hash's extra pycryptodome, so eth-hash is walked under it too.
    assert ("eth-hash", ("pycryptodome",)) in walked


def test_a_list_without_py_ecc_leaves_eth_keyfile_s_requirement_of_it_unmet_alone():
    pins = {name: version for name, version in _pins().items() if name != "py-ecc"}
    assert _unmet(pins, _requires(pins))[0] == [("eth-keyfile", "py_ecc>=5.2.0")]


def test_a_pin_outside_what_a_requirement_admits_leaves_that_requirement_unmet():
    pins = _pins()
    requires = _requires(pins)
    # The requirements of each package are the record's of the list's version.
    assert _unmet({**pins, "websockets": "14.0"}, requires)[0] == [("web3", "websockets<14.0.0,>=10.0.0")]
    # eth-keyfile's own requirement, and eth-hash's under the extra web3 asks.
    assert _unmet({**pins, "pycryptodome": "4.0.0"}, requires)[0] == [
        ("eth-keyfile", "pycryptodome<4,>=3.6.6"), ("eth-hash", 'pycryptodome<4,>=3.6.6; extra == "pycryptodome"')]


def test_the_build_directory_holds_the_one_list(tmp_path):
    assert build.copy_from_module_to_build_dir(tmp_path) is True
    listed = sorted(path.name for path in (tmp_path / "securelock").glob("requirements*"))
    assert listed == ["requirements.txt"]
    assert (tmp_path / "securelock" / "requirements.txt").read_bytes() == (SECURELOCK / "requirements.txt").read_bytes()
    assert sorted(path.name for path in SECURELOCK.glob("requirements*")) == ["requirements.txt"]
