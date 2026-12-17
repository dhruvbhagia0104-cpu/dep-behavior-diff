"""Sandbox backends: where the runner executes.

* LocalBackend  - Linux network + mount namespaces (`unshare`). Fast, no Docker
                  needed; good for development and CI runners you own. The host
                  filesystem is remounted read-only inside the namespace, but
                  this is NOT as strong as a container. Don't use it for
                  packages you already believe are malicious.
* DockerBackend - Disposable container with `--network none`, memory/pid
                  limits and dropped capabilities. Recommended default.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

RUNNER = Path(__file__).parent / "sandbox" / "runner.py"
DOCKERFILE_DIR = Path(__file__).parent / "sandbox"
DEFAULT_IMAGE = "depdiff-sandbox:latest"


class BackendError(RuntimeError):
    pass


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise BackendError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stderr[-3000:]}")
    return p


class LocalBackend:
    name = "local"

    def __init__(self) -> None:
        for tool in ("unshare", "strace", "mount"):
            if not shutil.which(tool):
                raise BackendError(f"local backend needs `{tool}` on PATH (Linux only)")

    def pip_download(self, args: list[str], dest: Path) -> None:
        """Only ever called with --only-binary=:all: so no package code runs."""
        dest.mkdir(parents=True, exist_ok=True)
        _run([sys.executable, "-m", "pip", "download", "--disable-pip-version-check",
              "-q", "-d", str(dest), *args])

    def run(self, workdir: Path) -> None:
        prefix = ["unshare", "--net", "--mount", "--fork"]
        if os.geteuid() != 0:
            prefix[1:1] = ["--user", "--map-root-user"]
        _run([*prefix, "--", sys.executable, "-I", str(RUNNER), str(workdir / "config.json")],
             timeout=900)


class DockerBackend:
    name = "docker"

    def __init__(self, image: str = DEFAULT_IMAGE, build: bool = True) -> None:
        if not shutil.which("docker"):
            raise BackendError("docker backend needs the `docker` CLI")
        self.image = image
        probe = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
        if probe.returncode != 0:
            if not build:
                raise BackendError(f"image {image} not found")
            _run(["docker", "build", "-t", image, str(DOCKERFILE_DIR)], timeout=900)

    @staticmethod
    def _mounts_for(args: list[str]) -> tuple[list[str], list[str]]:
        """Rewrite host paths (find-links dirs, requirement files) into container mounts."""
        mounts, out = [], []
        for a in args:
            p = Path(a)
            if a.startswith("/") and p.exists():
                cpath = f"/hostpath/{len(mounts) // 2}/{p.name}"
                mounts += ["-v", f"{p.resolve()}:{cpath}:ro"]
                out.append(cpath)
            else:
                out.append(a)
        return mounts, out

    def pip_download(self, args: list[str], dest: Path) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        mounts, cargs = self._mounts_for(args)
        _run(["docker", "run", "--rm", "-v", f"{dest.resolve()}:/out", *mounts, self.image,
              "python", "-m", "pip", "download", "--disable-pip-version-check", "-q",
              "-d", "/out", *cargs], timeout=900)

    def run(self, workdir: Path) -> None:
        _run([
            "docker", "run", "--rm",
            "--network", "none",
            "--cap-drop", "ALL",
            "--cap-add", "SYS_PTRACE", "--cap-add", "NET_ADMIN",
            "--cap-add", "NET_BIND_SERVICE", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
            "--cap-add", "FOWNER", "--cap-add", "SETUID", "--cap-add", "SETGID",
            "--security-opt", "no-new-privileges",
            "--memory", "1g", "--pids-limit", "512", "--cpus", "2",
            "-v", f"{workdir.resolve()}:/work",
            "-v", f"{RUNNER}:/opt/depdiff/runner.py:ro",
            self.image, "python", "/opt/depdiff/runner.py", "/work/config.json",
        ], timeout=900)


def get_backend(name: str):
    if name == "local":
        return LocalBackend()
    if name == "docker":
        return DockerBackend()
    if name == "auto":
        try:
            if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
                return DockerBackend()
        except BackendError:
            pass
        return LocalBackend()
    raise BackendError(f"unknown backend {name!r}")
