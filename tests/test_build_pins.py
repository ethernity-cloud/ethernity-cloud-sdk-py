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
interpreter holds, and what the three need on Linux among the list at a
version it admits. The lines read from etny-pynithy and mvp-pox-node are
read by commit from a checkout beside this repository, and those tests skip
without one. No docker."""
import importlib.metadata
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
    assert len(ours) == 45 and all(len(hashes) == 1 for _, hashes in ours.values())
    for name in ("cryptography", "pycryptodome", "web3", "eth-account", "eth-hash", "eth-keys", "eth-abi", "minio",
                 "urllib3", "certifi"):
        assert name in ours, name
    theirs = _entries(_shown("etny-pynithy", "ETNY_PYNITHY", PYNITHY_COMMIT, "v3/build/trustedzone/requirements.txt"))
    others = {name: entry for name, entry in ours.items() if name not in WHEELS}
    assert len(others) == 42 and {name: theirs.get(name) for name in others} == others


def test_web3_websockets_and_types_requests_are_pinned_by_their_wheels_web3_at_this_interpreter_s_version():
    ours = _entries(_read(SECURELOCK / "requirements.txt"))
    assert {name: ours.get(name) for name in WHEELS} == WHEELS
    assert ours["web3"][0] == importlib.metadata.version("web3")


def _needs(name, version, extras=()):
    """The requirements, on the freeze stage, of the distribution `name` with
    `extras`, as this interpreter's metadata of it states them; the test skips
    when the interpreter holds no `name` at `version`."""
    try:
        held = importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        held = None
    if held != version:
        pytest.skip(f"this interpreter holds {name} {held}, not {version}")
    return [requirement for requirement in map(Requirement, importlib.metadata.requires(name) or [])
            if requirement.marker is None
            or any(requirement.marker.evaluate({**FREEZE_STAGE, "extra": extra}) for extra in ("", *extras))]


def test_what_web3_websockets_and_types_requests_need_on_linux_is_in_the_list_at_a_version_it_admits():
    pinned = {canonicalize_name(name): version
              for name, (version, _) in _entries(_read(SECURELOCK / "requirements.txt")).items()}
    assert set(WHEELS) <= set(pinned)
    # Each of the three, then each package one of them needs with an extra,
    # with that extra.
    unmet, needed = [], [(name, ()) for name in WHEELS]
    for name, extras in needed:
        for requirement in _needs(name, pinned[canonicalize_name(name)], extras):
            version = pinned.get(canonicalize_name(requirement.name))
            with_extras = (requirement.name, tuple(sorted(requirement.extras)))
            if version is None or not requirement.specifier.contains(version, prereleases=True):
                unmet.append(str(requirement))
            elif requirement.extras and with_extras not in needed:
                needed.append(with_extras)
    assert unmet == []
    assert ("eth-hash", ("pycryptodome",)) in needed


def test_the_build_directory_holds_the_one_list(tmp_path):
    assert build.copy_from_module_to_build_dir(tmp_path) is True
    listed = sorted(path.name for path in (tmp_path / "securelock").glob("requirements*"))
    assert listed == ["requirements.txt"]
    assert (tmp_path / "securelock" / "requirements.txt").read_bytes() == (SECURELOCK / "requirements.txt").read_bytes()
    assert sorted(path.name for path in SECURELOCK.glob("requirements*")) == ["requirements.txt"]
