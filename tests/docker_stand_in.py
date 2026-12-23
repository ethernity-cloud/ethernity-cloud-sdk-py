"""A docker stand-in for the build's tests: it takes the place of
subprocess.run for every argument list that starts with "docker", logs it,
and answers as a docker daemon would from a state of its own (containers,
images, what each registry holds). `docker run -d ... -p
127.0.0.1:<port>:5000 <registry image>` serves the registry's /v2/ on that
loopback port, which LocalRegistry's readiness probe reads, until the
container is removed. Every other argument list goes to the real
subprocess.run. No docker daemon is reached."""
import hashlib
import re
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SIGNED = "81a7f8e8" + "0" * 56
PACKAGES = "certifi==2026.11.20\ncryptography==50.0.2\nweb3==7.6.0\n"


class _V2(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200 if self.path == "/v2/" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class DockerStandIn:
    """The docker of a machine holding `containers` (names) and `images`
    (references). `fails` names the command that exits 1: a predicate over
    the argument list after "docker", or None. `log` holds every argument
    list after "docker", in order."""

    def __init__(self, containers=(), images=(), fails=None, signed=SIGNED):
        self.containers = {name: {"server": None} for name in containers}
        self.images = {self._full(ref): f"sha256:{hashlib.sha256(ref.encode()).hexdigest()}" for ref in images}
        self.fails = fails
        self.signed = signed
        self.log = []
        # (registry host, repository) -> manifest digest pushed.
        self.pushed = {}
        self._real_run = subprocess.run

    @staticmethod
    def _full(ref):
        return ref if re.search(r":[^/]+$", ref) else f"{ref}:latest"

    def install(self, monkeypatch):
        monkeypatch.setattr(subprocess, "run", self)
        return self

    def close(self):
        for container in self.containers.values():
            if container["server"] is not None:
                container["server"].shutdown()
                container["server"].server_close()
                container["server"] = None

    def __call__(self, args, **kwargs):
        if isinstance(args, (list, tuple)) and args and args[0] == "docker":
            args = list(args[1:])
            self.log.append(args)
            if self.fails is not None and self.fails(args):
                return subprocess.CompletedProcess(["docker", *args], 1, stdout="", stderr="the stand-in fails it")
            out = getattr(self, "_" + args[0].replace("-", "_"))(args[1:])
            if out is None:
                return subprocess.CompletedProcess(["docker", *args], 1, stdout="", stderr="no such object")
            return subprocess.CompletedProcess(["docker", *args], 0, stdout=out, stderr="")
        return self._real_run(args, **kwargs)

    # ---- the commands the build gives

    def _info(self, args):
        return "27.0.0\n"

    def _rm(self, args):
        name = args[-1]
        container = self.containers.pop(name, None)
        if container is None:
            return None
        if container["server"] is not None:
            container["server"].shutdown()
            container["server"].server_close()
        return f"{name}\n"

    def _rmi(self, args):
        refs = [self._full(a) for a in args if not a.startswith("-")]
        missing = [ref for ref in refs if ref not in self.images]
        for ref in refs:
            self.images.pop(ref, None)
        return None if missing else ""

    def _run(self, args):
        name = args[args.index("--name") + 1] if "--name" in args else None
        if "-d" in args:
            port = int(re.search(r"127\.0\.0\.1:(\d+):5000", " ".join(args)).group(1))
            server = ThreadingHTTPServer(("127.0.0.1", port), _V2)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.containers[name] = {"server": server, "port": port}
            return "c0ffee\n"
        image, path = args[-2], args[-1]
        if self._full(image) not in self.images:
            return None
        if path == "/signed_mrenclave.txt":
            return f"{self.signed}\n"
        if path == "/securelock_packages.txt":
            return PACKAGES
        return None

    def _build(self, args):
        tag = args[args.index("-t") + 1]
        dockerfile = args[args.index("-f") + 1] if "-f" in args else "Dockerfile"
        if not Path(dockerfile).is_file():
            return None
        self.images[self._full(tag)] = f"sha256:{hashlib.sha256(tag.encode()).hexdigest()}"
        return ""

    def _tag(self, args):
        source, target = self._full(args[0]), self._full(args[1])
        if source not in self.images:
            return None
        self.images[target] = self.images[source]
        return ""

    def _pull(self, args):
        ref = self._full(args[0])
        self.images.setdefault(ref, f"sha256:{hashlib.sha256(ref.encode()).hexdigest()}")
        return ""

    def _push(self, args):
        ref = self._full(args[0])
        host, repository = ref.split("/", 1)[0], ref.split("/", 1)[1].rsplit(":", 1)[0]
        port = int(host.split(":")[1]) if host.startswith("127.0.0.1:") else None
        if ref not in self.images or not any(c.get("port") == port for c in self.containers.values()):
            return None
        self.pushed[(host, repository)] = "sha256:" + hashlib.sha256(self.images[ref].encode()).hexdigest()
        return ""

    def _inspect(self, args):
        ref = args[0]
        repository = ref.rsplit(":", 1)[0] if re.search(r":[^/]+$", ref) else ref
        host, name = repository.split("/", 1)[0], repository.split("/", 1)[-1]
        digest = self.pushed.get((host, name))
        return "" if digest is None else f"{repository}@{digest}\n"

    def _cp(self, args):
        source, dest = args
        container = source.split(":", 1)[0]
        if container not in self.containers:
            return None
        port = self.containers[container].get("port")
        repositories = Path(dest) / "docker" / "registry" / "v2" / "repositories"
        for (host, repository), digest in self.pushed.items():
            if host == f"127.0.0.1:{port}":
                link = repositories / repository / "_manifests" / "tags" / "latest" / "current" / "link"
                link.parent.mkdir(parents=True, exist_ok=True)
                link.write_text(digest, encoding="ascii")
        repositories.mkdir(parents=True, exist_ok=True)
        return ""
