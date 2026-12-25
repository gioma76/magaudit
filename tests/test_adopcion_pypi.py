"""Adopción en PyPI: la mitad de la regla que en Python no existía.

El problema
-----------
La API pública de PyPI **no publica descargas**: devuelve `-1` en `last_day`,
`last_week` y `last_month`. Sin ese dato, la mitad de «poca adopción» de la
regla de frescura no existe en Python y el producto juzga solo por edad.

Eso ya costó un fallo real (lección §19 del corpus): el sugeridor recomendó
`urlprase` como corrección de `urlparse` porque era antiguo, cuando tiene 19
descargas al mes. Un nombre okupado es viejo precisamente porque nadie lo toca.

El coste de arreglarlo
----------------------
pypistats limita el ritmo con dureza. Pedirlo para todas las dependencias lo
agota en el primer pull request grande y devuelve nada justo cuando importa.
Solo se pregunta donde puede cambiar la decisión: en el tramo joven.
"""

import pytest

from src.github_app import supply_chain as sc


class _R:
    def __init__(self, codigo=200, datos=None):
        self.status_code, self._d = codigo, (datos or {})

    def json(self):
        return self._d


class TestSoloPreguntaCuandoImporta:
    def _fetch(self, monkeypatch, edad_dias, llamadas):
        """Simula PyPI con un paquete de la edad dada y cuenta las llamadas
        a pypistats."""
        import datetime as dt
        import requests
        subida = (dt.datetime.now(dt.timezone.utc)
                  - dt.timedelta(days=edad_dias)).isoformat()

        def _get(url, headers=None, timeout=None):
            if "pypistats.org" in url:
                llamadas.append(url)
                return _R(200, {"data": {"last_week": 7}})
            return _R(200, {"releases": {"1.0": [{"upload_time_iso_8601": subida}]}})

        monkeypatch.setattr(requests, "get", _get)
        monkeypatch.setattr(requests, "RequestException", Exception, raising=False)
        return sc.http_registry(cache_ttl=0)("pypi", "cualquiera")

    def test_un_paquete_joven_si_consulta_la_adopcion(self, monkeypatch):
        llamadas = []
        f = self._fetch(monkeypatch, 5, llamadas)
        assert len(llamadas) == 1
        assert f.downloads == 7

    def test_un_paquete_asentado_no_gasta_cuota(self, monkeypatch):
        """Para algo de años, las descargas no cambian ninguna decisión."""
        llamadas = []
        f = self._fetch(monkeypatch, 2000, llamadas)
        assert llamadas == [], "no se puede quemar el límite en paquetes obvios"
        assert f.downloads is None


class TestNuncaInventaUnNumero:
    @pytest.mark.parametrize("codigo", [429, 404, 500])
    def test_si_pypistats_falla_devuelve_none(self, codigo, monkeypatch):
        import requests
        monkeypatch.setattr(requests, "get",
                            lambda url, headers=None, timeout=None: _R(codigo))
        monkeypatch.setattr(requests, "RequestException", Exception, raising=False)
        assert sc._descargas_pypi("x", 5) is None

    def test_si_la_red_falla_devuelve_none(self, monkeypatch):
        import requests

        class _Err(Exception):
            pass

        def _revienta(url, headers=None, timeout=None):
            raise _Err("sin red")
        monkeypatch.setattr(requests, "RequestException", _Err, raising=False)
        monkeypatch.setattr(requests, "get", _revienta)
        assert sc._descargas_pypi("x", 5) is None

    def test_se_identifica_ante_pypistats(self, monkeypatch):
        """pypistats pide un User-Agent que diga quién llama. Ir de anónimo es
        la forma de que te bloqueen y de que la culpa sea tuya."""
        cap = {}
        import requests

        def _get(url, headers=None, timeout=None):
            cap.update(headers or {})
            return _R(200, {"data": {"last_week": 1}})
        monkeypatch.setattr(requests, "get", _get)
        monkeypatch.setattr(requests, "RequestException", Exception, raising=False)
        sc._descargas_pypi("x", 5)
        assert "magaudit" in cap.get("User-Agent", "")


class TestLoQueYaFuncionabaSigueFuncionando:
    def test_un_nombre_okupado_no_se_sugiere_ni_sin_descargas(self):
        """Defensa en profundidad: aunque pypistats no conteste, una sola
        versión sigue delatando al okupa."""
        f = sc.RegistryFact(exists=True, age_days=3418, releases=1,
                            last_upload_days=3400, downloads=None,
                            endpoint="x", checked_at="hoy")
        assert sc._esta_mantenido(f) is False

    def test_y_con_descargas_bajas_tampoco(self):
        f = sc.RegistryFact(exists=True, age_days=3418, releases=8,
                            last_upload_days=30, downloads=4,
                            endpoint="x", checked_at="hoy")
        assert sc._esta_mantenido(f) is False
