"""R6 — cache TTL del cliente de registro.

Sin cache, cada PR repetia las mismas consultas y una rafaga multiplicaba el
coste y el riesgo de rate limit contra PyPI/npm. TTL corto a proposito: la
web promete comprobaciones point-in-time. Los UNRESOLVED (5xx, timeout) no se
cachean para no fijar un fallo transitorio.
"""

import pytest
import requests

from src.github_app import supply_chain as sc


class _Resp:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body or {}

    def json(self):
        return self._body


@pytest.fixture
def red(monkeypatch):
    """Sustituye requests.get; devuelve el contador de llamadas."""
    llamadas = []
    respuestas = {}

    def fake_get(url, timeout=None):
        llamadas.append(url)
        r = respuestas.get(url)
        if isinstance(r, Exception):
            raise r
        return r if r is not None else _Resp(404)

    monkeypatch.setattr(requests, "get", fake_get)
    return llamadas, respuestas


PYPI = "https://pypi.org/pypi/{}/json"


def test_segunda_consulta_no_toca_la_red(red):
    llamadas, resp = red
    resp[PYPI.format("requests")] = _Resp(200, {"releases": {"1.0": [{"upload_time_iso_8601": "2015-01-01T00:00:00Z"}]}})
    fetch = sc.http_registry()
    a = fetch("pypi", "requests"); b = fetch("pypi", "requests")
    assert a.exists and b.exists
    assert len(llamadas) == 1


def test_404_tambien_se_cachea(red):
    llamadas, _ = red
    fetch = sc.http_registry()
    fetch("pypi", "no-existe"); fetch("pypi", "no-existe")
    assert len(llamadas) == 1


def test_unresolved_no_se_cachea(red):
    llamadas, resp = red
    resp[PYPI.format("caido")] = _Resp(503)
    fetch = sc.http_registry()
    fetch("pypi", "caido"); fetch("pypi", "caido")
    assert len(llamadas) == 2


def test_timeout_es_unresolved_y_no_se_cachea(red):
    llamadas, resp = red
    resp[PYPI.format("lento")] = requests.Timeout("x")
    fetch = sc.http_registry()
    f = fetch("pypi", "lento")
    assert f.exists is None and f.http_status == 0
    fetch("pypi", "lento")
    assert len(llamadas) == 2


def test_ttl_expira(red, monkeypatch):
    llamadas, _ = red
    fetch = sc.http_registry(cache_ttl=10)
    fetch("pypi", "x")
    import time as _t
    base = _t.monotonic()
    monkeypatch.setattr(_t, "monotonic", lambda: base + 11)
    fetch("pypi", "x")
    assert len(llamadas) == 2


def test_cache_acotada(red, monkeypatch):
    llamadas, _ = red
    monkeypatch.setattr(sc, "REGISTRY_CACHE_MAX", 2)
    fetch = sc.http_registry()
    for n in ("a", "b", "c"):
        fetch("pypi", n)
    fetch("pypi", "a")            # 'a' fue expulsado (FIFO): vuelve a la red
    assert len(llamadas) == 4
