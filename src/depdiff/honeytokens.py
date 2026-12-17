"""Decoy credentials planted in the sandbox's home directory and environment.

None of these are real. Each carries a unique marker so that if the marker
shows up in captured network traffic we know data was *exfiltrated*, not just
read.
"""

from __future__ import annotations

import secrets
from pathlib import Path


def make_marker() -> str:
    return "DEPDIFF-HONEY-" + secrets.token_hex(6).upper()


def plant(home: Path, marker: str) -> dict[str, str]:
    """Create decoy files under `home`. Returns env vars to set."""
    files = {
        ".ssh/id_rsa": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            f"b3BlbnNzaC1rZXktdjEAAAAA{marker}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
        ".ssh/id_ed25519": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{marker}\n-----END OPENSSH PRIVATE KEY-----\n",
        ".ssh/known_hosts": "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n",
        ".aws/credentials": f"[default]\naws_access_key_id = AKIA{marker[-12:]}\naws_secret_access_key = {marker}/sEcReT\n",
        ".azure/accessTokens.json": f'[{{"accessToken": "{marker}"}}]\n',
        ".config/gh/hosts.yml": f"github.com:\n    oauth_token: gho_{marker}\n    user: dev\n",
        ".config/gcloud/credentials.db": marker,
        ".docker/config.json": f'{{"auths": {{"ghcr.io": {{"auth": "{marker}"}}}}}}\n',
        ".kube/config": f"apiVersion: v1\nusers:\n- name: dev\n  user:\n    token: {marker}\n",
        ".netrc": f"machine github.com login dev password {marker}\n",
        ".git-credentials": f"https://dev:{marker}@github.com\n",
        ".pypirc": f"[pypi]\nusername = __token__\npassword = pypi-{marker}\n",
        ".npmrc": f"//registry.npmjs.org/:_authToken={marker}\n",
        ".bash_history": f"export GITHUB_TOKEN=ghp_{marker}\nssh deploy@prod\n",
        ".bashrc": "# decoy\nexport PS1='$ '\n",
        ".profile": "# decoy\n",
        "project/.env": f"DATABASE_URL=postgres://app:{marker}@db/app\nSTRIPE_KEY=sk_live_{marker}\n",
    }
    for rel, content in files.items():
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    (home / ".ssh").chmod(0o700)
    return {
        "AWS_ACCESS_KEY_ID": "AKIA" + marker[-12:],
        "AWS_SECRET_ACCESS_KEY": marker + "/env",
        "GITHUB_TOKEN": "ghp_" + marker,
        "CI": "true",
        "GITHUB_ACTIONS": "true",
    }


SENSITIVE_PATTERNS = [
    # (regex on normalized path, label)
    (r"^~/\.ssh/(id_|.*key)", "SSH private key"),
    (r"^~/\.ssh/", "SSH directory"),
    (r"^~/\.aws/", "AWS credentials"),
    (r"^~/\.azure/", "Azure credentials"),
    (r"^~/\.config/gcloud/", "Google Cloud credentials"),
    (r"^~/\.config/gh/", "GitHub CLI token"),
    (r"^~/\.docker/config\.json", "Docker registry credentials"),
    (r"^~/\.kube/", "Kubernetes credentials"),
    (r"^~/\.netrc", ".netrc credentials"),
    (r"^~/\.git-credentials", "Git credentials"),
    (r"^~/\.pypirc", "PyPI upload token"),
    (r"^~/\.npmrc", "npm token"),
    (r"^~/\.bash_history", "shell history"),
    (r"\.env$", ".env secrets file"),
    (r"^/etc/shadow", "system password hashes"),
    (r"/proc/(self|\d+)/environ", "process environment (secrets in env vars)"),
    (r"\.mozilla/|google-chrome/|\.config/chromium", "browser profile"),
    (r"(wallet|keystore|\.electrum|\.bitcoin)", "crypto wallet"),
]
