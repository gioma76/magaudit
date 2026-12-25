"""Vulnerabilidades publicadas en las dependencias que anade un pull request.

Por que existe
--------------
Era el hueco mayor frente a Snyk y Semgrep -- literalmente el negocio entero de
Snyk. Se cierra el 2026-09-17.

Lo que estas pruebas protegen no es que detecte, es que **NO se invente**. Un
falso "tu dependencia es vulnerable" dirige a alguien a actuar sobre codigo que
esta bien, y la §19 del corpus ya establecio que sugerir mal es peor que no
sugerir. Por eso la mayoria de las pruebas de aqui comprueban SILENCIOS.
"""

import pytest

from src.github_app import advisories as A
from src.github_app.supply_chain import scan_supply_chain


class _R:
    def __init__(self, datos, codigo=200):
        self._d, self.status_code = datos, codigo

    def json(self):
        return self._d


_AVISO = {
    "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
    "cve_id": "CVE-2026-0001",
    "severity": "critical",
    "summary": "Something bad in flask",
    "html_url": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
    "vulnerabilities": [{
        "package": {"name": "flask", "ecosystem": "pip"},
        "vulnerable_version_range": "< 3.1.3",
        "first_patched_version": {"identifier": "3.1.3"},
    }],
}


def _dep(name, eco, raw):
    class D:
        pass
    d = D()
    d.name, d.ecosystem, d.file, d.line, d.raw = name, eco, "requirements.txt", 3, raw
    return d


@pytest.fixture(autouse=True)
def _sin_cache():
    A.olvidar_cache()
    yield
    A.olvidar_cache()


class TestLeerLaVersionSoloCuandoEsInequivoca:
    """Un rango no dice que se va a instalar. Afirmar algo sobre `>=2.0`
    exigiria resolver el arbol de dependencias, que es trabajo de un gestor de
    paquetes y no nuestro."""

    @pytest.mark.parametrize("linea,eco,esperada", [
        ("flask==2.0.1", "pypi", "2.0.1"),
        ("flask == 2.0.1", "pypi", "2.0.1"),
        ("flask===2.0.1", "pypi", "2.0.1"),
        ("flask==2.0.1  # un comentario", "pypi", "2.0.1"),
        ('    "lodash": "4.17.20",', "npm", "4.17.20"),
        ('    "lodash": "^4.17.20",', "npm", "4.17.20"),
        ('    "lodash": "~4.17.20"', "npm", "4.17.20"),
        ('flask = "^2.0.1"', "pypi", "2.0.1"),
        ('    "flask==2.0.1",', "pypi", "2.0.1"),
    ])
    def test_lee_la_version_fijada(self, linea, eco, esperada):
        assert A.version_de(linea, eco) == esperada

    @pytest.mark.parametrize("linea,eco", [
        ("flask>=2.0", "pypi"),
        ("flask", "pypi"),
        ("flask<3", "pypi"),
        ('    "lodash": "*",', "npm"),
        ('    "lodash": ">=4.0.0",', "npm"),
        ('    "lodash": "workspace:*",', "npm"),
        ("", "pypi"),
    ])
    def test_ante_un_rango_se_calla(self, linea, eco):
        assert A.version_de(linea, eco) is None


class TestCompararVersionesSinAdivinar:

    @pytest.mark.parametrize("version,rango,esperado", [
        ("2.0.1", "< 3.1.3", True),
        ("3.2.0", "< 3.1.3", False),
        ("3.1.3", "< 3.1.3", False),          # la version parcheada NO es vulnerable
        ("2.3.0", ">= 2.0, < 2.5", True),
        ("2.6.0", ">= 2.0, < 2.5", False),
        ("1.9.0", ">= 2.0, < 2.5", False),
        ("1.0", "<= 1.0", True),
        ("1.0.0", "<= 1.0", True),            # 1.0 y 1.0.0 son la misma version
        ("2", "< 3", True),
    ])
    def test_compara_bien_lo_que_sabe_comparar(self, version, rango, esperado):
        assert A.en_rango(version, rango) is esperado

    @pytest.mark.parametrize("version,rango", [
        ("2.0.0-rc1", "< 3.0"),               # pre-release
        ("1.0.0+build7", "< 2.0"),            # metadatos de build
        ("1!2.0", "< 3.0"),                   # epoch de PEP 440
        ("2.0.1", "< 3.0.0-beta"),            # el RANGO trae pre-release
        ("2.0.1", ""),
        ("2.0.1", "cualquier cosa"),
        ("", "< 3.0"),
    ])
    def test_ante_la_duda_devuelve_None_y_no_False(self, version, rango):
        """None y False significan cosas distintas: «no lo se» no puede
        colapsar en «no es vulnerable», porque lo segundo se publica."""
        assert A.en_rango(version, rango) is None

    def test_si_una_clausula_no_se_puede_comparar_cae_el_rango_entero(self):
        assert A.en_rango("2.1.0", ">= 2.0, < 3.0.0-beta") is None


class TestNoConsultaNiPublicaLoQueNoDebe:

    def test_sin_version_fijada_ni_se_pregunta(self, monkeypatch):
        llamadas = []
        monkeypatch.setattr(A.requests, "get",
                            lambda *a, **k: (llamadas.append(1), _R([]))[1])
        A.buscar([_dep("flask", "pypi", "flask>=2.0")])
        assert llamadas == [], "preguntar por algo que no podremos afirmar es gastar cuota"

    def test_un_ecosistema_que_no_manejamos_no_se_consulta(self, monkeypatch):
        llamadas = []
        monkeypatch.setattr(A.requests, "get",
                            lambda *a, **k: (llamadas.append(1), _R([]))[1])
        A.buscar([_dep("serde", "cargo", "serde==1.0.1")])
        assert llamadas == []

    def test_si_la_api_falla_no_se_afirma_nada(self, monkeypatch):
        def _explota(*a, **k):
            raise ConnectionError("sin red")
        monkeypatch.setattr(A.requests, "get", _explota)
        assert A.buscar([_dep("flask", "pypi", "flask==2.0.1")]) == []

    def test_un_fallo_de_red_no_se_cachea(self, monkeypatch):
        """Cachear un «no hay vulnerabilidades» que en realidad era «no pude
        preguntar» convierte una caida de red en un falso negativo de una hora."""
        def _explota(*a, **k):
            raise ConnectionError("sin red")
        monkeypatch.setattr(A.requests, "get", _explota)
        A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert not A._CACHE

    def test_respeta_un_tope_de_consultas_por_pr(self, monkeypatch):
        llamadas = []
        monkeypatch.setattr(A.requests, "get",
                            lambda *a, **k: (llamadas.append(1), _R([]))[1])
        deps = [_dep(f"paquete{i}", "pypi", f"paquete{i}==1.0.{i}") for i in range(200)]
        A.buscar(deps)
        assert len(llamadas) <= A._MAX_CONSULTAS_POR_PR

    def test_una_version_fuera_del_rango_no_se_reporta(self, monkeypatch):
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([_AVISO]))
        assert A.buscar([_dep("flask", "pypi", "flask==9.9.9")]) == []

    def test_un_aviso_de_OTRO_paquete_no_se_atribuye(self, monkeypatch):
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([_AVISO]))
        assert A.buscar([_dep("django", "pypi", "django==2.0.1")]) == []

    def test_dentro_del_rango_si_se_reporta_con_el_parche(self, monkeypatch):
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([_AVISO]))
        f = A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert len(f) == 1
        assert f[0]["rule_id"] == "SUPPLY-CVE"
        assert f[0]["severity"] == "CRITICAL"
        assert "3.1.3" in f[0]["remediation"]
        assert f[0]["evidence"]["endpoint"].startswith("GET /advisories")

    def test_acepta_first_patched_version_en_sus_dos_formas(self, monkeypatch):
        """La API la devuelve unas veces como objeto y otras como cadena.
        Asumir una sola reventaba con AttributeError dentro del camino que
        publica el comentario de un cliente."""
        aviso = {**_AVISO, "vulnerabilities": [
            {**_AVISO["vulnerabilities"][0], "first_patched_version": "3.1.3"}]}
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([aviso]))
        f = A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert "3.1.3" in f[0]["remediation"]

    def test_sin_parche_publicado_lo_dice_en_vez_de_inventarselo(self, monkeypatch):
        aviso = {**_AVISO, "vulnerabilities": [
            {**_AVISO["vulnerabilities"][0], "first_patched_version": None}]}
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([aviso]))
        f = A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert "No patched version" in f[0]["remediation"]

    def test_con_varios_avisos_manda_el_mas_grave_no_el_primero(self, monkeypatch):
        """La API ordena por fecha. Hasta el 2026-09-30 se tomaba el primero:
        sobre PyJWT 2.13.0 el informe decia MEDIUM con un CRITICAL abierto, y el
        check salia neutral en vez de rojo."""
        reciente = {**_AVISO, "severity": "moderate", "ghsa_id": "GHSA-medio",
                    "cve_id": None, "vulnerabilities": [
                        {**_AVISO["vulnerabilities"][0], "vulnerable_version_range": "<= 2.0.1",
                         "first_patched_version": {"identifier": "2.0.2"}}]}
        grave = {**_AVISO, "severity": "critical", "ghsa_id": "GHSA-grave", "cve_id": None,
                 "vulnerabilities": [{**_AVISO["vulnerabilities"][0],
                                      "vulnerable_version_range": "< 2.5.0",
                                      "first_patched_version": {"identifier": "2.5.0"}}]}
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([reciente, grave]))
        f = A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert len(f) == 1, "un hallazgo por dependencia"
        assert f[0]["severity"] == "CRITICAL" and "GHSA-grave" in f[0]["title"]
        assert "1 more published advisory" in f[0]["why"]
        assert f[0]["evidence"]["advisories_affecting"] == 2

    def test_recomienda_la_version_que_los_cierra_todos(self, monkeypatch):
        """Subir al parche del mas grave puede dejar otro abierto."""
        grave = {**_AVISO, "vulnerabilities": [{**_AVISO["vulnerabilities"][0],
                 "vulnerable_version_range": "< 2.1.0",
                 "first_patched_version": {"identifier": "2.1.0"}}]}
        leve = {**_AVISO, "severity": "low", "vulnerabilities": [
                {**_AVISO["vulnerabilities"][0], "vulnerable_version_range": "< 2.3.0",
                 "first_patched_version": "2.3.0"}]}
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([grave, leve]))
        f = A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert "to 2.3.0 or later" in f[0]["remediation"]

    def test_declara_los_rangos_que_no_pudo_comparar(self, monkeypatch):
        """PyJWT 2.13.0: un aviso con rango `>= 2.0.0a1, <= 2.14.0` no se sabe
        comparar sin PEP 440 entero. No se afirma, pero se dice que existe:
        el parche recomendado podria no cerrarlo."""
        raro = {**_AVISO, "vulnerabilities": [{**_AVISO["vulnerabilities"][0],
                "vulnerable_version_range": ">= 2.0.0a1, <= 2.14.0"}]}
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([_AVISO, raro]))
        f = A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert "1 other advisory for flask uses a version range we cannot compare" in f[0]["why"]

    def test_si_uno_no_tiene_parche_no_promete_una_version(self, monkeypatch):
        sin = {**_AVISO, "severity": "low", "vulnerabilities": [
               {**_AVISO["vulnerabilities"][0], "first_patched_version": None}]}
        monkeypatch.setattr(A.requests, "get", lambda *a, **k: _R([_AVISO, sin]))
        f = A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert "Upgrade" not in f[0]["remediation"]
        assert "No patched version is published yet" not in f[0]["remediation"]

    def test_una_respuesta_que_no_es_una_lista_no_revienta(self, monkeypatch):
        monkeypatch.setattr(A.requests, "get",
                            lambda *a, **k: _R({"message": "rate limited"}))
        assert A.buscar([_dep("flask", "pypi", "flask==2.0.1")]) == []

    def test_solo_habla_con_api_github_com(self, monkeypatch):
        """La promesa comprobable del producto es que nunca contacta con nada
        que no sea GitHub o un registro de paquetes -- es lo que hace
        verificable que jamas prueba si una credencial funciona (art. 197 bis
        CP). Anadir una base de datos de terceros habria roto esa propiedad."""
        urls = []
        monkeypatch.setattr(A.requests, "get",
                            lambda url, **k: (urls.append(url), _R([]))[1])
        A.buscar([_dep("flask", "pypi", "flask==2.0.1")])
        assert urls and all(u.startswith("https://api.github.com/") for u in urls)


class TestUnCambioDeVersionSiSeMira:
    """`deps` descarta los cambios de version con razon -- un paquete que ya
    estaba no puede ser una alucinacion. Pero bajar (o subir) a una version con
    CVE es exactamente lo que hay que avisar, asi que esta busqueda usa otra
    lista con otro criterio."""

    def test_un_downgrade_a_otra_version_se_recoge(self):
        d = ("diff --git a/requirements.txt b/requirements.txt\n"
             "--- a/requirements.txt\n+++ b/requirements.txt\n"
             "@@ -1,2 +1,2 @@\n requests\n-flask==3.0.0\n+flask==2.0.1\n")
        r = scan_supply_chain(d, None)
        assert "flask" in [x.name for x in r["deps_con_version"]]

    def test_la_linea_cruda_viaja_con_la_dependencia(self):
        d = ("diff --git a/requirements.txt b/requirements.txt\n"
             "--- a/requirements.txt\n+++ b/requirements.txt\n"
             "@@ -1,1 +1,2 @@\n requests\n+pyyaml==5.3.1\n")
        dep = [x for x in scan_supply_chain(d, None)["deps_con_version"]
               if x.name == "pyyaml"][0]
        assert "5.3.1" in dep.raw
