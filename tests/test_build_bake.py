"""What ecld-build bakes of src/serverless into the securelock's image, which
is published: every file and link it bakes is printed, a hidden one among
them; a .env*, key or credentials file (*.pem, *.key, *.p12, id_*, .npmrc,
.netrc, pip.conf, .pypirc) and a link that leads
out of src/serverless end the build unless ECLD_BAKE names them, and a name
ECLD_BAKE holds that is no such entry ends it too; a .env or .env.<name> file
ends it whatever ECLD_BAKE names (the fixed start's refusal); an empty
directory is said and not baked; an entry that is neither a file, a
directory nor a link, one more than 64 names below the enclave's root, one
of a path of 4096 bytes or more and one whose path holds a newline end the
build, each in its own words. The copy keeps a link as a link and leaves the
bytecode of the machine out. No docker."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from ethernity_cloud_sdk_py.commands.pynithy import build

TEMPLATE = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py" / "templates" / "src" / "serverless"


@pytest.fixture
def project(monkeypatch, tmp_path):
    """A hello-world project in tmp_path, the CWD, without ECLD_BAKE."""
    shutil.copytree(TEMPLATE, tmp_path / "src" / "serverless")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(build.BAKE_SETTING, raising=False)
    return tmp_path / "src" / "serverless"


def _copy(tmp_path):
    return build.copy_backend_to_build_dir(tmp_path / "build")


def _baked(tmp_path):
    root = tmp_path / "build" / "securelock" / "src" / "serverless"
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if not p.is_dir() or p.is_symlink())


def _symlink(path, target):
    try:
        os.symlink(target, path)
    except OSError as e:
        pytest.skip(f"this host makes no symbolic link: {e}")


def test_every_file_baked_is_printed_a_hidden_one_among_them(project, tmp_path, capsys):
    (project / ".settings").write_text("x", encoding="utf-8")
    (project / "data").mkdir()
    (project / "data" / "table.csv").write_text("a,b\n", encoding="utf-8")
    assert _copy(tmp_path) is True
    out = capsys.readouterr().out
    names = [".settings", "Dockerfile.serverless", "__init__.py", "backend.py", "data/table.csv", "requirements.txt"]
    for name in names:
        assert f"\t   src/serverless/{name}\n" in out
    assert _baked(tmp_path) == sorted(names)
    assert "published and readable by anyone" in out


@pytest.mark.parametrize("name", [".envrc", ".env_local", "server.pem", "KEY.PEM", "tls.key", "bundle.p12", "id_rsa",
                                  "keys/id_ed25519", ".npmrc", ".netrc", "pip.conf", "conf/.pypirc", ".NPMRC"])
def test_a_env_key_or_credentials_file_ends_the_build_unless_ecld_bake_names_it(project, tmp_path, capsys,
                                                                                 monkeypatch, name):
    (project / name).parent.mkdir(parents=True, exist_ok=True)
    (project / name).write_text("secret", encoding="utf-8")
    with pytest.raises(SystemExit) as ended:
        _copy(tmp_path)
    assert ended.value.code == 1
    out = capsys.readouterr().out
    assert f"src/serverless/{name} (a .env*, key or credentials file)" in out
    assert f"name it in {build.BAKE_SETTING}" in out
    assert not (tmp_path / "build" / "securelock" / "src" / "serverless").exists()
    monkeypatch.setenv(build.BAKE_SETTING, name)
    assert _copy(tmp_path) is True
    assert name in _baked(tmp_path)
    assert f"\t   src/serverless/{name}\n" in capsys.readouterr().out


def test_ecld_bake_is_paths_under_src_serverless_with_commas_between_them(project, tmp_path, monkeypatch):
    (project / "a.pem").write_text("1", encoding="utf-8")
    (project / "certs").mkdir()
    (project / "certs" / "b.key").write_text("2", encoding="utf-8")
    monkeypatch.setenv(build.BAKE_SETTING, " a.pem ,./certs/b.key,")
    assert _copy(tmp_path) is True
    assert {"a.pem", "certs/b.key"} <= set(_baked(tmp_path))
    assert build.baked_exceptions(" a.pem ,./certs/b.key,") == {"a.pem", "certs/b.key"}
    assert build.baked_exceptions(None) == set() and build.baked_exceptions("") == set()


def test_a_name_ecld_bake_holds_that_is_no_such_entry_ends_the_build(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(build.BAKE_SETTING, "backend.py,gone.pem")
    with pytest.raises(SystemExit):
        _copy(tmp_path)
    out = capsys.readouterr().out
    assert f"{build.BAKE_SETTING} names backend.py, which src/serverless holds as no such file" in out
    assert f"{build.BAKE_SETTING} names gone.pem, which src/serverless holds as no such file" in out


def test_a_dotenv_file_ends_the_build_whatever_ecld_bake_names(project, monkeypatch, capsys):
    (project / ".env").write_text("KEY=1\n", encoding="utf-8")
    monkeypatch.setenv(build.BAKE_SETTING, ".env")
    with pytest.raises(SystemExit) as ended:
        build.refuse_serverless_env_files(project)
    assert ended.value.code == 1
    assert "src/serverless/.env" in capsys.readouterr().out


@pytest.mark.parametrize("target", ["/etc/passwd", "../../secret.txt", "../serverless/../x"])
def test_a_link_that_leads_out_of_src_serverless_ends_the_build_unless_ecld_bake_names_it(project, tmp_path, capsys,
                                                                                          monkeypatch, target):
    _symlink(project / "out", target)
    with pytest.raises(SystemExit):
        _copy(tmp_path)
    assert f"src/serverless/out (a link to {target}, outside src/serverless)" in capsys.readouterr().out
    monkeypatch.setenv(build.BAKE_SETTING, "out")
    assert _copy(tmp_path) is True
    copied = tmp_path / "build" / "securelock" / "src" / "serverless" / "out"
    assert copied.is_symlink() and os.readlink(copied) == target
    assert f"\t   src/serverless/out -> {target}\n" in capsys.readouterr().out


def test_a_link_inside_src_serverless_is_baked_as_a_link(project, tmp_path, capsys):
    (project / "lib").mkdir()
    (project / "lib" / "real.py").write_text("X = 1\n", encoding="utf-8")
    _symlink(project / "alias.py", "lib/real.py")
    assert _copy(tmp_path) is True
    copied = tmp_path / "build" / "securelock" / "src" / "serverless" / "alias.py"
    assert copied.is_symlink() and os.readlink(copied) == "lib/real.py"
    assert "\t   src/serverless/alias.py -> lib/real.py\n" in capsys.readouterr().out


def test_an_empty_directory_is_said_and_not_baked_and_no_bytecode_is(project, tmp_path, capsys):
    (project / "empty").mkdir()
    (project / "cache_only" / "__pycache__").mkdir(parents=True)
    (project / "cache_only" / "__pycache__" / "m.cpython-311.pyc").write_bytes(b"\0")
    (project / "__pycache__").mkdir()
    (project / "__pycache__" / "backend.cpython-311.pyc").write_bytes(b"\0")
    assert _copy(tmp_path) is True
    out = capsys.readouterr().out
    assert "src/serverless/empty/ holds nothing: the image holds no empty directory, and it is not baked." in out
    assert "src/serverless/cache_only/ holds nothing" in out
    assert not [name for name in _baked(tmp_path) if "__pycache__" in name or name.endswith(".pyc")]
    assert "__pycache__" not in out


def test_a_tree_more_than_64_names_below_the_enclave_s_root_ends_the_build(project, monkeypatch, capsys):
    # /etny-securelock/serverless is 2 names: an entry 62 names below it is
    # the 64th below the root.
    at_64 = "/".join(["d"] * 61 + ["f"])
    monkeypatch.setattr(build, "_entries", lambda directory, rel: [(at_64, "file", None)])
    assert build.baked_files(project, set()) == [(at_64, None)]
    monkeypatch.setattr(build, "_entries", lambda directory, rel: [("d/" + at_64, "file", None)])
    with pytest.raises(SystemExit):
        build.baked_files(project, set())
    assert f"src/serverless/d/{at_64} lies more than 64 names below the enclave's root" in capsys.readouterr().out


@pytest.mark.parametrize("entry, words", [
    (("fifo", "other", None), "src/serverless/fifo is neither a regular file, a directory nor a symbolic link"),
    (("a" * 4069, "file", None), "takes 4096 bytes or more as the enclave's path"),
    (("a\nb", "file", None), "a path or a link's target holds a newline"),
    (("l", "link", "x\ny"), "a path or a link's target holds a newline"),
])
def test_an_entry_the_enclave_s_image_cannot_hold_ends_the_build_in_its_own_words(project, monkeypatch, capsys,
                                                                                  entry, words):
    """The entries of a directory as _entries reads them, one of each kind
    the binary-fs or the launcher refuses."""
    monkeypatch.setattr(build, "_entries", lambda directory, rel: [("backend.py", "file", None), entry])
    with pytest.raises(SystemExit) as ended:
        build.baked_files(project, set())
    assert ended.value.code == 1
    out = capsys.readouterr().out
    assert "src/serverless holds what the enclave's image cannot hold" in out and words in out


def test_a_path_of_4095_bytes_in_the_enclave_is_baked(project, monkeypatch):
    rel = "a" * (4095 - len(build.SERVERLESS_IN_ENCLAVE) - 1)
    monkeypatch.setattr(build, "_entries", lambda directory, rel_: [(rel, "file", None)])
    assert build.baked_files(project, set()) == [(rel, None)]


def test_a_fifo_is_read_as_neither_a_file_a_directory_nor_a_link(project):
    if not hasattr(os, "mkfifo"):
        pytest.skip("this host makes no named pipe")
    os.mkfifo(project / "pipe")
    assert ("pipe", "other", None) in build._entries(project, "")
