"""The registries of a build and of a publish, each a registry:2 container of
the project's own, published on the loopback interface at a port free there.

ecld-build pushes the securelock, the trustedzone and, on every network but
an -unsafe one, the LAS into a registry of its own
(`ecld-build-<project>-registry`, its storage a volume of the container's
own) and copies that registry's storage out as `build/registry`, the image
tree the publish uploads and registers. The publish measures the enclave
from that tree: it runs a registry of its own (`ecld-registry-<project>`)
with the tree mounted read-only, and renders the local compose against that
address. The shipped compose keeps `localhost:5000`, the address the
registry answers at on a node. Each container is removed, with its volume
and the tags of its address, when its command ends, on success and on
failure alike.
"""
import os
import re
import subprocess
import time

import requests

from ethernity_cloud_sdk_py.commands.pynithy.local_kubo import free_port

# registry:2 for linux/amd64 by its digest, the image a node agent serves an
# order's tree with (mvp-pox-node node/etny-node.py REGISTRY_IMAGE).
REGISTRY_IMAGE = "registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
READY_SECONDS = 30
# The repositories ecld-build pushes (etny-las on every network but an -unsafe
# one), as the tree and the composes name them.
REPOSITORIES = ("etny-las", "etny-securelock", "etny-trustedzone")
# Where registry:2 keeps what is pushed to it.
STORAGE = "/var/lib/registry"


def container_name(prefix, project):
    """`<prefix>-<project>`, every character of the project's name outside
    [A-Za-z0-9_.-] written `-`."""
    return f"{prefix}-{re.sub(r'[^A-Za-z0-9_.-]', '-', project)}"


class LocalRegistry:
    def __init__(self, name, tree, container=None):
        """The registry of the project `name`: serving the image tree `tree`
        read-only, as the publish's, or, with `tree` None, taking pushes
        into its own volume, as the build's. `container` is its container's
        name, `ecld-registry-<name>` by default."""
        self.container = container or container_name("ecld-registry", name)
        self.tree = tree
        # `127.0.0.1:<port>` once the container runs.
        self.host = None

    @classmethod
    def for_build(cls, project):
        """The registry ecld-build pushes the project's images to:
        `ecld-build-<project>-registry`, its storage a volume of its own."""
        return cls(project, None, container_name("ecld-build", project) + "-registry")

    def start(self):
        """Remove a container of this name a previous run left, start one
        and wait until it answers. Raises when the tree is not a build's,
        docker cannot run the container or it does not answer in time, with
        the container removed; returns True (the spinner marks a falsy
        result failed)."""
        if self.tree is not None and not os.path.isdir(os.path.join(self.tree, "docker", "registry", "v2")):
            raise Exception(f"{self.tree} holds no image tree; run ecld-build first")
        self.stop()
        port = free_port()
        volume = [] if self.tree is None else ["-v", f"{self.tree}:{STORAGE}:ro"]
        run = subprocess.run(
            ["docker", "run", "-d", "--name", self.container, "-p", f"127.0.0.1:{port}:5000", *volume,
             REGISTRY_IMAGE],
            capture_output=True, text=True)
        if run.returncode != 0:
            # A run refused a port leaves the created container behind.
            self.stop()
            raise Exception(f"docker could not start {REGISTRY_IMAGE}: {run.stderr.strip()}")
        self.host = f"127.0.0.1:{port}"
        deadline = time.time() + READY_SECONDS
        while True:
            try:
                requests.get(f"http://{self.host}/v2/", timeout=5).raise_for_status()
                return True
            except Exception:
                if time.time() > deadline:
                    self.stop()
                    raise Exception(f"the registry {self.container} did not answer in {READY_SECONDS}s")
                time.sleep(1)

    def image(self, repository):
        """The reference of `repository` in this registry, as the local
        compose names it (`127.0.0.1:<port>/etny-securelock`)."""
        return f"{self.host}/{repository}"

    def save_tree(self, dest):
        """Copy the registry's storage, what was pushed to it, to `dest`,
        which does not exist yet. Raises where docker cannot copy it."""
        copied = subprocess.run(["docker", "cp", f"{self.container}:{STORAGE}", str(dest)],
                                capture_output=True, text=True)
        if copied.returncode != 0:
            raise Exception(f"docker could not copy the registry's storage to {dest}: {copied.stderr.strip()}")
        return True

    def stop(self):
        """Remove the container with its anonymous volumes (`-v`), and the
        tags of its address, which name a port no registry answers at any
        more; nothing when docker is not installed. `-v` leaves a tree in
        place: a bind mount is not a volume docker removes."""
        try:
            subprocess.run(["docker", "rm", "-f", "-v", self.container], capture_output=True, text=True)
            if self.host is not None:
                subprocess.run(["docker", "rmi"] + [self.image(r) for r in REPOSITORIES], capture_output=True, text=True)
        except OSError:
            pass
