"""The inputs of the securelock's build named by digest and by hash: every
image Dockerfile.tpl names that is no stage of its own and no image the
build makes is named by digest, those etny-pynithy's trustedzone names by
the same digest, and the SCONE Python base by digest in BASE_IMAGE_TAG;
the build's registry is registry:2 by the digest a node agent runs; the
securelock's packages are installed with --require-hashes from
requirements.txt, each line etny-pynithy's, and the rest by version from
requirements-versions.txt, web3 at the version this interpreter holds. The
lines read from etny-pynithy and mvp-pox-node are read by commit from a
checkout beside this repository, and those tests skip without one. No
docker."""
import importlib.metadata
import os
import re
import subprocess
from pathlib import Path

import pytest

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


def _entries(text):
    """{name: (version, [hashes])} of a requirements file's text."""
    found = {}
    for name, version, rest in re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)((?: \\\n\s+--hash=sha256:[0-9a-f]{64})*)",
                                          text, re.M):
        found[name.lower()] = (version, re.findall(r"sha256:([0-9a-f]{64})", rest))
    return found


def test_each_package_of_requirements_txt_is_pinned_by_one_hash_as_etny_pynithy_pins_it():
    ours = _entries(_read(SECURELOCK / "requirements.txt"))
    assert len(ours) == 42 and all(len(hashes) == 1 for _, hashes in ours.values())
    for name in ("cryptography", "pycryptodome", "eth-account", "eth-hash", "eth-keys", "eth-abi", "minio", "urllib3",
                 "certifi"):
        assert name in ours, name
    theirs = _entries(_shown("etny-pynithy", "ETNY_PYNITHY", PYNITHY_COMMIT, "v3/build/trustedzone/requirements.txt"))
    assert {name: theirs.get(name) for name in ours} == ours


def test_the_rest_is_pinned_by_version_web3_at_the_version_this_interpreter_holds():
    versions = _entries(_read(SECURELOCK / "requirements-versions.txt"))
    assert {name: version for name, (version, _) in versions.items()} == {
        "web3": importlib.metadata.version("web3"), "websockets": "13.1", "types-requests": "2.33.0.20261030"}
    assert not set(versions) & set(_entries(_read(SECURELOCK / "requirements.txt")))


def test_the_build_directory_holds_both_lists(tmp_path):
    assert build.copy_from_module_to_build_dir(tmp_path) is True
    for listing in ("requirements.txt", "requirements-versions.txt"):
        assert (tmp_path / "securelock" / listing).read_bytes() == (SECURELOCK / listing).read_bytes()
