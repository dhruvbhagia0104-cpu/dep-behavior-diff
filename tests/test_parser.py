from depdiff.events import Normalizer, syscalls_to_events
from depdiff.trace_parser import parse_sockaddr, parse_trace, split_args, unquote

TRACE = r'''
101 1700000000.100000 execve("/usr/bin/sh", ["sh", "-c", "uname -a"], 0x7ffd /* 5 vars */) = 0
101 1700000000.200000 openat(AT_FDCWD, "/home/dev/.ssh/id_rsa", O_RDONLY|O_CLOEXEC) = 3
101 1700000000.300000 openat(AT_FDCWD, "/sb/venv/lib/python3.12/site-packages/pkg/__pycache__/x.cpython-312.pyc", O_RDONLY) = 4
102 1700000000.400000 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("127.66.0.1")}, 16 <unfinished ...>
101 1700000000.410000 openat(AT_FDCWD, "/home/dev/.bashrc", O_WRONLY|O_CREAT|O_APPEND, 0666) = 6
102 1700000000.500000 <... connect resumed>) = -1 ECONNREFUSED (Connection refused)
101 1700000000.600000 openat(AT_FDCWD, "/usr/lib/python3.12/socket.py", O_RDONLY|O_CLOEXEC) = 7
101 1700000000.700000 openat(AT_FDCWD, "/home/dev/.aws/credentials", O_RDONLY) = -1 ENOENT (No such file or directory)
101 1700000000.800000 +++ exited with 0 +++
'''

PATHS = {"site": "/sb/venv/lib/python3.12/site-packages", "venv": "/sb/venv",
         "home": "/home/dev", "tmp": "/sb/tmp", "base": "/sb", "pylib": "/usr/lib"}


def test_split_args_respects_nesting_and_quotes():
    assert split_args('3, "a,b", [1, 2], {x=1, y=2}') == ["3", '"a,b"', "[1, 2]", "{x=1, y=2}"]


def test_unquote_escapes():
    assert unquote(r'"a\nb\x41\"c"') == 'a\nbA"c'
    assert unquote('"truncated"...') == "truncated"


def test_sockaddr():
    sa = parse_sockaddr('{sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.2.3.4")}')
    assert sa == {"family": "inet", "ip": "1.2.3.4", "port": 80}


def test_parse_joins_unfinished_and_resumed():
    calls = parse_trace(TRACE)
    assert [c.name for c in calls].count("connect") == 1
    conn = next(c for c in calls if c.name == "connect")
    assert conn.error == "ECONNREFUSED" and conn.ts == 1700000000.4


def test_events_are_normalized_and_noise_dropped():
    ev = syscalls_to_events(parse_trace(TRACE), "import", Normalizer(PATHS, "pkg", "1.0"))
    kinds = {(e.kind, e.target) for e in ev}
    assert ("exec", "sh -c uname -a") in kinds
    assert ("file_read", "~/.ssh/id_rsa") in kinds
    assert ("file_write", "~/.bashrc") in kinds
    assert ("module_load", "socket") in kinds
    assert ("net_connect", "127.66.0.1:443") in kinds
    # a failed probe of a sensitive path is kept; bytecode-cache noise is not
    assert any(e.target == "~/.aws/credentials" and not e.ok for e in ev)
    assert not any("__pycache__" in e.target for e in ev)


def test_version_and_tmp_normalization():
    n = Normalizer(PATHS, "pkg", "2.31.0")
    assert n.path("/sb/venv/lib/python3.12/site-packages/pkg-2.31.0.dist-info/RECORDab12cd34.tmp") == \
        "<SITE>/pkg-<VER>.dist-info/RECORD*"
    assert n.path("build/lib/x.py") == "<REL>/build/lib/x.py"
