"""The Proxy imports no other component, uses only the standard library, and opens connections only to the configured loopback
upstreams (the request path and the `config check` health calls)."""
import ast
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "finnproxy"
FORBIDDEN = {"datafeeder", "newsfeeder", "eventhub", "analysts", "registrar", "predictor", "trading", "finn", "screener", "desk",
             "psycopg", "requests", "httpx", "h11", "aiohttp", "urllib3", "cryptography"}
CLIENT_MODULES = {"urllib.request", "http.client", "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "xmlrpc.client"}


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module


def test_no_forbidden_or_third_party_imports():
    bad = []
    for f in SRC.rglob("*.py"):
        for n in imports(ast.parse(f.read_text())):
            top = n.split(".")[0]
            if top in FORBIDDEN or (top not in sys.stdlib_module_names and top != "finnproxy"):
                bad.append((f.name, n))
    assert not bad, bad


def test_no_http_client_libraries_at_all():
    for f in SRC.rglob("*.py"):
        for n in imports(ast.parse(f.read_text())):
            assert n not in CLIENT_MODULES, (f.name, n)


def test_outbound_connections_only_in_the_two_expected_places():
    where = {}
    for f in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("create_connection", "connect", "connect_ex"):
                where.setdefault(f.name, []).append(node.func.attr)
    assert set(where) == {"server.py", "cli.py"}, where


def test_no_dependency_declared():
    text = (SRC.parent.parent / "pyproject.toml").read_text()
    assert "dependencies = []" in text


def test_lock_file_has_exact_pins_only():
    for ln in (SRC.parent.parent / "requirements.lock").read_text().splitlines():
        if ln and not ln.startswith("#"):
            assert "==" in ln, ln
