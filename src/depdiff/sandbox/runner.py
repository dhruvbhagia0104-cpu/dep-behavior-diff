"""In-sandbox runner.

This script runs *inside* the isolated environment (a Linux network+mount
namespace, or a Docker container started with --network none). It must only
use the standard library, because it runs on whatever Python the sandbox has.

What it does:
  1. Locks the environment down (local mode: read-only filesystem, decoy home).
  2. Brings up loopback and starts a *sinkhole*: a fake DNS server that answers
     every lookup with a unique 127.66.x.y address, plus TCP listeners that
     record whatever the package tries to send (HTTP bodies, TLS SNI).
  3. Creates a fresh venv and runs `pip install` under strace.
  4. Imports the package's top-level modules under strace.
  5. Writes results.json and sinkhole.json next to the config file.

Usage: python runner.py /path/to/config.json
"""

from __future__ import annotations

import base64
import fcntl
import json
import os
import pwd
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

STRACE_SYSCALLS = ",".join(
    [
        "execve", "execveat",
        "open", "openat", "openat2", "creat",
        "connect", "sendto",
        "unlink", "unlinkat", "rename", "renameat", "renameat2",
        "chmod", "fchmodat", "mkdir", "mkdirat",
        "symlink", "symlinkat", "link", "linkat",
        "ptrace", "setuid", "setgid",
    ]
)

DNS_ADDR = ("127.0.0.53", 53)
SINKHOLE_NET = "127.66"


# ---------------------------------------------------------------------------
# Environment lockdown
# ---------------------------------------------------------------------------

def _mount(*args: str) -> None:
    subprocess.run(["mount", *args], check=True, capture_output=True)


def harden_local(base: Path, honey_home: Path, notes: list[str]) -> None:
    """Local (namespace) mode: make the host filesystem read-only for us.

    We are in a private mount namespace, so none of this leaks to the host.
    """
    try:
        _mount("--make-rprivate", "/")
    except subprocess.CalledProcessError as e:  # pragma: no cover
        notes.append(f"make-rprivate failed: {e.stderr!r}")

    # Fake DNS config pointing at our sinkhole resolver.
    resolv = base / "resolv.conf"
    resolv.write_text("nameserver 127.0.0.53\noptions timeout:1 attempts:1\n")
    _mount("--bind", str(resolv), "/etc/resolv.conf")

    # Hide the real home directory behind the decoy one, so malware that
    # looks up the home dir via pwd (not $HOME) still only sees honeytokens.
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if real_home.exists() and real_home.resolve() != honey_home.resolve():
        try:
            _mount("--bind", str(honey_home), str(real_home))
        except subprocess.CalledProcessError as e:
            notes.append(f"could not mask real home: {e.stderr!r}")

    # Keep the working directory writable, then remount everything else RO.
    _mount("--bind", str(base), str(base))
    skip = ("/proc", "/sys", "/dev")
    mounts = []
    with open("/proc/self/mounts") as fh:
        for line in fh:
            target = line.split()[1].replace("\\040", " ")
            mounts.append(target)
    for target in mounts:
        if target.startswith(skip) or target == str(base):
            continue
        if target.startswith(str(base) + "/"):
            continue
        try:
            _mount("-o", "remount,bind,ro", target)
        except subprocess.CalledProcessError:
            pass  # some special mounts refuse; they are not writable targets anyway
    # Fresh, private /tmp.
    try:
        _mount("-t", "tmpfs", "-o", "size=256m", "tmpfs", "/tmp")
    except subprocess.CalledProcessError as e:
        notes.append(f"tmpfs /tmp failed: {e.stderr!r}")


def harden_docker(base: Path, honey_home: Path, notes: list[str]) -> None:
    """Docker mode: the container is already disposable and offline."""
    try:
        Path("/etc/resolv.conf").write_text(
            "nameserver 127.0.0.53\noptions timeout:1 attempts:1\n"
        )
    except OSError as e:
        notes.append(f"could not write resolv.conf: {e}")
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if real_home.resolve() != honey_home.resolve():
        shutil.copytree(honey_home, real_home, dirs_exist_ok=True)


def loopback_up() -> None:
    SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifr = struct.pack("16sH", b"lo", 0)
        flags = struct.unpack("16sH", fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
        if not flags & IFF_UP:
            fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH", b"lo", flags | IFF_UP))
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Sinkhole: fake DNS + TCP catchers
# ---------------------------------------------------------------------------

class Sinkhole:
    def __init__(self, ports: list[int], capture_bytes: int = 4096):
        self.ports = ports
        self.capture_bytes = capture_bytes
        self.lock = threading.Lock()
        self.domain_to_ip: dict[str, str] = {}
        self.ip_to_domain: dict[str, str] = {}
        self.dns: list[dict] = []
        self.connections: list[dict] = []
        self._stop = threading.Event()
        self._socks: list[socket.socket] = []

    # -- DNS ---------------------------------------------------------------
    def _alloc(self, name: str) -> str:
        with self.lock:
            if name not in self.domain_to_ip:
                n = len(self.domain_to_ip)
                ip = f"{SINKHOLE_NET}.{n // 250}.{n % 250 + 1}"
                self.domain_to_ip[name] = ip
                self.ip_to_domain[ip] = name
            return self.domain_to_ip[name]

    @staticmethod
    def _parse_qname(data: bytes) -> tuple[str, int, int]:
        i, labels = 12, []
        while i < len(data):
            ln = data[i]
            if ln == 0:
                i += 1
                break
            labels.append(data[i + 1 : i + 1 + ln].decode("ascii", "replace"))
            i += 1 + ln
        qtype = struct.unpack("!H", data[i : i + 2])[0] if i + 2 <= len(data) else 0
        return ".".join(labels).lower(), qtype, i + 4

    def _dns_loop(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                name, qtype, qend = self._parse_qname(data)
            except Exception:
                continue
            qtypes = {1: "A", 28: "AAAA", 5: "CNAME", 16: "TXT", 15: "MX"}
            entry = {"t": time.time(), "name": name, "qtype": qtypes.get(qtype, str(qtype))}
            header = data[:2] + b"\x81\x80" + data[4:6]
            question = data[12:qend]
            if qtype == 1:
                ip = self._alloc(name)
                entry["answer"] = ip
                answer = (
                    b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
                )
                resp = header + b"\x00\x01\x00\x00\x00\x00" + question + answer
            else:
                resp = header + b"\x00\x00\x00\x00\x00\x00" + question
            with self.lock:
                self.dns.append(entry)
            try:
                sock.sendto(resp, addr)
            except OSError:
                pass

    # -- TCP ---------------------------------------------------------------
    @staticmethod
    def _tls_sni(data: bytes) -> str | None:
        try:
            if data[0] != 0x16 or data[5] != 0x01:
                return None
            p = 9 + 2 + 32  # record hdr(5) + hs hdr(4) + version + random
            p += 1 + data[p]  # session id
            p += 2 + struct.unpack("!H", data[p : p + 2])[0]  # cipher suites
            p += 1 + data[p]  # compression
            end = p + 2 + struct.unpack("!H", data[p : p + 2])[0]
            p += 2
            while p + 4 <= end:
                etype, elen = struct.unpack("!HH", data[p : p + 4])
                if etype == 0:
                    nlen = struct.unpack("!H", data[p + 7 : p + 9])[0]
                    return data[p + 9 : p + 9 + nlen].decode("ascii", "replace")
                p += 4 + elen
        except (IndexError, struct.error):
            return None
        return None

    def _handle(self, conn: socket.socket, port: int) -> None:
        conn.settimeout(2.0)
        dst_ip = conn.getsockname()[0]
        buf = b""
        try:
            while len(buf) < self.capture_bytes:
                chunk = conn.recv(self.capture_bytes - len(buf))
                if not chunk:
                    break
                buf += chunk
                if buf[:1] != b"\x16" and buf.split(b"\r\n\r\n", 1)[0].upper().startswith(
                    (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"PATCH ", b"DELETE ")
                ):
                    head, _, body = buf.partition(b"\r\n\r\n")
                    if _:
                        clen = 0
                        for line in head.split(b"\r\n"):
                            if line.lower().startswith(b"content-length:"):
                                clen = int(line.split(b":", 1)[1].strip() or 0)
                        if len(body) >= clen:
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            break
        except (socket.timeout, OSError, ValueError):
            pass
        finally:
            conn.close()
        rec = {
            "t": time.time(),
            "dst_ip": dst_ip,
            "port": port,
            "domain": self.ip_to_domain.get(dst_ip),
            "bytes": len(buf),
            "payload_b64": base64.b64encode(buf[:2048]).decode(),
            "sni": self._tls_sni(buf) if buf[:1] == b"\x16" else None,
        }
        with self.lock:
            self.connections.append(rec)

    def _tcp_loop(self, sock: socket.socket, port: int) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn, port), daemon=True).start()

    # -- lifecycle -------------------------------------------------------------
    def start(self) -> None:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(DNS_ADDR)
        u.settimeout(0.3)
        self._socks.append(u)
        threading.Thread(target=self._dns_loop, args=(u,), daemon=True).start()
        for port in self.ports:
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                t.bind(("0.0.0.0", port))
            except OSError:
                continue
            t.listen(16)
            t.settimeout(0.3)
            self._socks.append(t)
            threading.Thread(target=self._tcp_loop, args=(t, port), daemon=True).start()

    def stop(self) -> dict:
        time.sleep(0.5)  # let in-flight handlers finish
        self._stop.set()
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        with self.lock:
            return {
                "dns": list(self.dns),
                "connections": list(self.connections),
                "allocations": dict(self.domain_to_ip),
            }


# ---------------------------------------------------------------------------
# Phases
# ---------------------------------------------------------------------------

def run_traced(cmd: list[str], trace_file: Path, env: dict, cwd: Path, timeout: int) -> dict:
    full = [
        "strace", "-f", "-ttt", "-qq", "-s", "1024", "-e", "signal=none",
        "-e", f"trace={STRACE_SYSCALLS}", "-o", str(trace_file), "--", *cmd,
    ]
    t0 = time.time()
    try:
        p = subprocess.run(full, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = -9, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "TIMEOUT"
    return {
        "cmd": cmd,
        "returncode": rc,
        "start": t0,
        "end": time.time(),
        "stdout_tail": out[-4000:],
        "stderr_tail": err[-4000:],
    }


IMPORT_SCRIPT = r"""
import importlib, json, sys
results = {}
for name in sys.argv[1:]:
    try:
        importlib.import_module(name)
        results[name] = "ok"
    except BaseException as e:  # noqa: BLE001 - we want SystemExit too
        results[name] = f"{type(e).__name__}: {e}"[:300]
print("__DEPDIFF_IMPORTS__" + json.dumps(results))
"""


def find_import_names(site: Path, dist: str, version: str) -> list[str]:
    norm = dist.lower().replace("-", "_").replace(".", "_")
    names: list[str] = []
    for info in site.glob("*.dist-info"):
        stem = info.name[: -len(".dist-info")]
        name_part = stem.rsplit("-", 1)[0].lower().replace("-", "_").replace(".", "_")
        if name_part != norm:
            continue
        top = info / "top_level.txt"
        if top.exists():
            names = [l.strip() for l in top.read_text().splitlines() if l.strip()]
        else:
            rec = info / "RECORD"
            seen = []
            if rec.exists():
                for line in rec.read_text().splitlines():
                    path = line.split(",", 1)[0]
                    first = path.split("/", 1)[0]
                    if first.endswith((".dist-info", ".data")) or first in ("..", "__pycache__"):
                        continue
                    if first.endswith(".py"):
                        first = first[:-3]
                    elif "/" not in path and not first.endswith((".so", ".pyd")):
                        continue
                    if first.endswith(".pth"):
                        continue
                    first = first.split(".", 1)[0]
                    if first and first not in seen and first.isidentifier():
                        seen.append(first)
            names = seen
        break
    return [n.replace("/", ".") for n in names if n and not n.startswith("_") or n in ("_cffi_backend",)]


def main(config_path: str) -> int:
    cfg_file = Path(config_path).resolve()
    base = cfg_file.parent
    cfg = json.loads(cfg_file.read_text())
    notes: list[str] = []

    honey_home = (base / cfg["honey_home"]).resolve()
    tmpdir = base / "tmp"
    tmpdir.mkdir(exist_ok=True)

    if cfg["isolation"] == "local":
        harden_local(base, honey_home, notes)
    else:
        harden_docker(base, honey_home, notes)

    try:
        loopback_up()
    except OSError as e:
        notes.append(f"loopback: {e}")

    sink = Sinkhole(cfg.get("sinkhole_ports", [80, 443, 8080, 8443, 4444]))
    sink.start()

    venv = base / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, capture_output=True)
    vpy = venv / "bin" / "python"

    env = {
        "HOME": str(honey_home),
        "USER": "dev",
        "LOGNAME": "dev",
        "PATH": f"{venv}/bin:/usr/local/bin:/usr/bin:/bin",
        "TMPDIR": str(tmpdir),
        "LANG": "C.UTF-8",
        "VIRTUAL_ENV": str(venv),
        "PIP_NO_INPUT": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        **cfg.get("env", {}),
    }

    find_links: list[str] = []
    for d in cfg["find_links"]:
        find_links += ["--find-links", str((base / d).resolve())]

    phases = {}
    phases["install"] = run_traced(
        [str(vpy), "-m", "pip", "install", "--no-index", "--no-cache-dir",
         "--disable-pip-version-check", *find_links,
         f"{cfg['package']}=={cfg['version']}"],
        base / "install.trace", env, base, cfg.get("timeout", 300),
    )

    site = next((venv / "lib").glob("python*/site-packages"))
    import_names = cfg.get("import_names") or find_import_names(site, cfg["package"], cfg["version"])
    script = base / "_import_probe.py"
    script.write_text(IMPORT_SCRIPT)
    phases["import"] = run_traced(
        [str(vpy), str(script), *import_names],
        base / "import.trace", env, honey_home, cfg.get("timeout", 300),
    )
    imports = {}
    for line in phases["import"]["stdout_tail"].splitlines():
        if line.startswith("__DEPDIFF_IMPORTS__"):
            imports = json.loads(line[len("__DEPDIFF_IMPORTS__"):])

    sink_data = sink.stop()
    (base / "sinkhole.json").write_text(json.dumps(sink_data, indent=1))
    (base / "results.json").write_text(
        json.dumps(
            {
                "phases": phases,
                "import_names": import_names,
                "imports": imports,
                "notes": notes,
                "paths": {
                    "base": str(base),
                    "venv": str(venv),
                    "site": str(site),
                    "home": str(honey_home),
                    "tmp": str(tmpdir),
                    "pylib": str(Path(sys.base_prefix) / "lib"),
                    "python": sys.executable,
                },
                "python_version": sys.version.split()[0],
            },
            indent=1,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
