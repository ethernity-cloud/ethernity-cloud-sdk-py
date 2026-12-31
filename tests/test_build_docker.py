"""ecld-build over the docker stand-in of tests/docker_stand_in.py, on a
machine that holds a container named `registry` and an image named
`my-etny-tool`: the build's docker commands in their order, its own registry
on 127.0.0.1 at a port free there and its own containers, named
ecld-build-<project>-*, the three digests it records, the tree it saves,
and nothing of the machine's own touched; every step that fails ends the
build with its reason, nothing after it run and the build's registry
removed; what the securelock's docker build is handed of the store's
credential: its reader, its host path, its records in the fixed start's
header and its directory. No docker daemon, no chain."""
import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.pynithy import build
from tests.docker_stand_in import PACKAGES, SIGNED, DockerStandIn
from tests.test_store_credential import READER_SHA256, SECURELOCK

TEMPLATE = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py" / "templates" / "src" / "serverless"
TRUSTEDZONE = ("registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/"
               "etny-pynithy-testnet-pox20/trustedzone:bloxberg_testnet_pox20")
# The LAS, pulled by its tag and digest.
LAS = ("registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/las:scone6.0.7"
       "@sha256:ef62f107aa9b8c72444b334e5f654b5c6728aa76f5a48bb2da63aa90d99f10c8")
FORMAT = "{{range .RepoDigests}}{{println .}}{{end}}"
REGISTRY = "ecld-build-demo-registry"
READ = "ecld-build-demo-read"


def _project(tmp_path, network="BLOXBERG_TESTNET", serverless_dockerfile=True):
    """A hello-world project for `network` in tmp_path, the CWD; without
    `serverless_dockerfile` its src/serverless holds no Dockerfile.serverless
    and no requirements.txt."""
    shutil.copytree(TEMPLATE, tmp_path / "src" / "serverless")
    if not serverless_dockerfile:
        (tmp_path / "src" / "serverless" / "Dockerfile.serverless").unlink()
        (tmp_path / "src" / "serverless" / "requirements.txt").unlink()
    (tmp_path / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": network, "DAPP_TYPE": "Pynithy", "VERSION": 1,
        "MEMORY_TO_ALLOCATE": "1G"}), encoding="utf-8")
    cfg = Config(tmp_path / ".config.json")
    cfg.load()
    return cfg


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """The machine: the stand-in holding the container `registry` and the
    image `my-etny-tool`, the project in tmp_path. Answers (docker, build
    over the project, which takes the project's keywords)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ECLD_NON_INTERACTIVE", "1")
    monkeypatch.delenv(build.BAKE_SETTING, raising=False)
    docker = DockerStandIn(containers=["registry"], images=["my-etny-tool", "registry:2"]).install(monkeypatch)

    def run(**project):
        cfg = _project(tmp_path, **project)
        monkeypatch.setattr(build, "config", cfg)
        try:
            build.main()
        finally:
            monkeypatch.chdir(tmp_path)
        return cfg

    yield docker, run
    docker.close()


def _port(docker):
    (run,) = [args for args in docker.log if args[:2] == ["run", "-d"]]
    return re.search(r"127\.0\.0\.1:(\d+):5000", " ".join(run)).group(1)


def expected(docker, tree, serverless_dockerfile=True):
    """The docker commands of a build of the hello-world project for the
    bloxberg testnet, in order."""
    host = f"127.0.0.1:{_port(docker)}"
    commands = [
        ["info", "--format", "{{.ServerVersion}}"],
        ["rm", "-f", "-v", REGISTRY],
        ["run", "-d", "--name", REGISTRY, "-p", f"{host}:5000", build_registry_image()],
        ["build", "-f", "Dockerfile.base", "-t", "etny-securelock-base:latest", "."],
        (["build", "-f", "src/serverless/Dockerfile.serverless", "-t", "etny-securelock-serverless:latest", "."]
         if serverless_dockerfile else ["tag", "etny-securelock-base:latest", "etny-securelock-serverless:latest"]),
        ["build", "--build-arg", "SECURELOCK_SESSION=demo_SECURELOCK_V3_testnet_1", "-t", "etny-securelock:latest",
         "."],
        ["rm", "-f", READ],
        ["run", "--rm", "--name", READ, "--entrypoint", "cat", "etny-securelock:latest", "/securelock_packages.txt"],
        ["tag", "etny-securelock:latest", f"{host}/etny-securelock:latest"],
        ["push", f"{host}/etny-securelock:latest"],
        ["inspect", f"{host}/etny-securelock", "--format", FORMAT],
        ["rm", "-f", READ],
        ["run", "--rm", "--name", READ, "--entrypoint", "cat", "etny-securelock:latest", "/signed_mrenclave.txt"],
        ["pull", TRUSTEDZONE],
        ["tag", TRUSTEDZONE, f"{host}/etny-trustedzone:latest"],
        ["push", f"{host}/etny-trustedzone:latest"],
        ["inspect", f"{host}/etny-trustedzone", "--format", FORMAT],
        ["rm", "-f", READ],
        ["run", "--rm", "--name", READ, "--entrypoint", "cat", TRUSTEDZONE, "/signed_mrenclave.txt"],
        ["pull", LAS],
        ["tag", LAS, f"{host}/etny-las:latest"],
        ["push", f"{host}/etny-las:latest"],
        ["inspect", f"{host}/etny-las", "--format", FORMAT],
    ]
    return commands + [
        ["cp", f"{REGISTRY}:/var/lib/registry", str(tree)],
        ["rm", "-f", "-v", REGISTRY],
        ["rmi", f"{host}/etny-las", f"{host}/etny-securelock", f"{host}/etny-trustedzone"],
    ]


def build_registry_image():
    from ethernity_cloud_sdk_py.commands.pynithy.local_registry import REGISTRY_IMAGE
    return REGISTRY_IMAGE


def _untouched(docker):
    """Nothing of the machine's own was named or removed."""
    assert "registry" in docker.containers and "my-etny-tool:latest" in docker.images
    words = [word for args in docker.log for word in args]
    assert "registry" not in words and not [word for word in words if "my-etny-tool" in word]
    assert not [args for args in docker.log if args[0] in ("ps", "images", "stop")]


def test_a_build_runs_its_commands_on_its_own_registry_and_touches_nothing_of_the_machine(machine, tmp_path, capsys):
    docker, run = machine
    cfg = run()
    tree = tmp_path / "build" / "registry"
    assert docker.log == expected(docker, tree)
    _untouched(docker)
    host = f"127.0.0.1:{_port(docker)}"
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") == docker.pushed[(host, "etny-securelock")]
    assert cfg.read("TRUSTEDZONE_IMAGE_DIGEST") == docker.pushed[(host, "etny-trustedzone")]
    assert cfg.read("LAS_IMAGE_DIGEST") == docker.pushed[(host, "etny-las")]
    assert cfg.read("MRENCLAVE_SECURELOCK_SIGNED") == cfg.read("MRENCLAVE_TRUSTEDZONE_SIGNED") == SIGNED
    assert [cfg.read(key) for key in ("BUILD_NETWORK", "BUILD_TEMPLATE")] == ["BLOXBERG_TESTNET", "Pynithy"]
    repositories = tree / "docker" / "registry" / "v2" / "repositories"
    assert sorted(p.name for p in repositories.iterdir()) == ["etny-las", "etny-securelock", "etny-trustedzone"]
    assert REGISTRY not in docker.containers
    assert not [ref for ref in docker.images if ref.startswith(host)]
    assert not (tmp_path / "build" / "securelock" / "src" / "serverless").exists()
    out = capsys.readouterr().out
    for line in PACKAGES.splitlines():
        assert f"\t   {line}" in out
    for name in ("Dockerfile.serverless", "__init__.py", "backend.py", "requirements.txt"):
        assert f"\t   src/serverless/{name}\n" in out


def test_a_project_without_dockerfile_serverless_and_requirements_builds(machine, tmp_path):
    docker, run = machine
    run(serverless_dockerfile=False)
    assert docker.log == expected(docker, tmp_path / "build" / "registry", serverless_dockerfile=False)


def test_the_securelock_s_build_hands_docker_the_credential_s_reader_its_host_path_its_records_and_its_directory(
        machine):
    docker, run = machine
    given = {}

    def read_context(args):
        """At the securelock's docker build, the files of its context, the
        working directory; no command fails."""
        if args[0] == "build" and "etny-securelock:latest" in args:
            assert args[-1] == "." and "-f" not in args
            given.update({p.relative_to(Path.cwd()).as_posix(): p.read_bytes().replace(b"\r\n", b"\n")
                          for p in Path.cwd().rglob("*") if p.is_file()})
        return False
    docker.fails = read_context
    run()
    for name in ("src/store_credential.py", "src/swift_stream_service.py", "template/securelock.py.tmpl",
                 "scripts/binary-fs-build.sh", "fixed-start/securelock.h", "fixed-start/fixed_start.c"):
        source = SECURELOCK / name.replace("template/", "src/")
        assert given[name] == source.read_bytes().replace(b"\r\n", b"\n"), name
    assert hashlib.sha256(given["src/store_credential.py"]).hexdigest() == READER_SHA256
    assert b"\n  --host-path=/run/ecld \\\n" in given["scripts/binary-fs-build.sh"]
    assert b"{ 'N', \"/run/ecld\", \"store.json\\0\" }" in given["fixed-start/securelock.h"]
    dockerfile = given["Dockerfile"].decode("utf-8").rstrip("\n").split("\n")
    assert dockerfile[-2:] == ["RUN mkdir -p -m 0700 /run/ecld",
                               'ENTRYPOINT ["/usr/local/bin/python", "-I", "/etny-securelock/securelock.py"]']
    assert "COPY ./src /etny-securelock/" in dockerfile
    assert "RUN bash /etny-securelock-build/binary-fs-build.sh" in dockerfile


# (name, the command that fails) of each step of a build, in order.
STEPS = [
    ("the docker check", lambda a: a[0] == "info"),
    ("the registry's start", lambda a: a[:2] == ["run", "-d"]),
    ("the base image", lambda a: a[0] == "build" and "Dockerfile.base" in a),
    ("the customizations", lambda a: a[0] == "build" and "src/serverless/Dockerfile.serverless" in a),
    ("the securelock image", lambda a: a[0] == "build" and "--build-arg" in a),
    ("the packages' list", lambda a: a[0] == "run" and a[-1] == "/securelock_packages.txt"),
    ("the securelock's tag", lambda a: a[:2] == ["tag", "etny-securelock:latest"]),
    ("the securelock's push", lambda a: a[0] == "push" and "/etny-securelock:" in a[1]),
    ("the securelock's digest", lambda a: a[0] == "inspect" and a[1].endswith("/etny-securelock")),
    ("the securelock's measurement", lambda a: a[0] == "run" and a[-2:] == ["etny-securelock:latest",
                                                                             "/signed_mrenclave.txt"]),
    ("the trustedzone's pull", lambda a: a[:2] == ["pull", TRUSTEDZONE]),
    ("the trustedzone's tag", lambda a: a[:2] == ["tag", TRUSTEDZONE]),
    ("the trustedzone's push", lambda a: a[0] == "push" and "/etny-trustedzone:" in a[1]),
    ("the trustedzone's digest", lambda a: a[0] == "inspect" and a[1].endswith("/etny-trustedzone")),
    ("the trustedzone's measurement", lambda a: a[0] == "run" and a[-2:] == [TRUSTEDZONE, "/signed_mrenclave.txt"]),
    ("the LAS's pull", lambda a: a[:2] == ["pull", LAS]),
    ("the LAS's tag", lambda a: a[:2] == ["tag", LAS]),
    ("the LAS's push", lambda a: a[0] == "push" and "/etny-las:" in a[1]),
    ("the LAS's digest", lambda a: a[0] == "inspect" and a[1].endswith("/etny-las")),
    ("the tree's copy", lambda a: a[0] == "cp"),
]


@pytest.mark.parametrize("step", STEPS, ids=[name for name, _ in STEPS])
def test_a_step_that_fails_ends_the_build_with_its_reason_and_the_build_s_registry_removed(machine, tmp_path, capsys,
                                                                                          step):
    docker, run = machine
    name, fails = step
    docker.fails = fails
    with pytest.raises((build.BuildError, SystemExit)) as ended:
        run()
    if isinstance(ended.value, SystemExit):
        assert ended.value.code == 1
    failed = next(i for i, args in enumerate(docker.log) if fails(args))
    after = docker.log[failed + 1:]
    cleanup = [args for args in after if args[:4] == ["rm", "-f", "-v", REGISTRY] or args[0] == "rmi"]
    assert after == cleanup, (name, after)
    if name != "the docker check":
        assert ["rm", "-f", "-v", REGISTRY] in after
    assert REGISTRY not in docker.containers
    _untouched(docker)
    cfg = Config(tmp_path / ".config.json")
    assert cfg.load().get("BUILD_NETWORK") is None
    assert not (tmp_path / "build" / "registry" / "docker").exists() or name == "the tree's copy"
    assert not (tmp_path / "build" / "securelock" / "src" / "serverless").exists() or name == "the docker check"
    text = capsys.readouterr().out + (str(ended.value) if isinstance(ended.value, build.BuildError) else "")
    assert ("the stand-in fails it" in text or "exited with 1" in text or "Docker service is not running" in text
            or "records no digest" in text or "holds no signed MRENCLAVE" in text), (name, text[-400:])
