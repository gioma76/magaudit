"""Tests del grafo de supply chain.

Propiedades que hay que demostrar, en orden de importancia:
  1. Un fallo de red NO es "el paquete no existe" (un timeout no es evidencia).
  2. El LLM no puede limpiar un PHANTOM — ni aunque el PR se lo pida.
  3. El grafo termina siempre.
  4. Un PR sin dependencias no cuesta ni un token ni una peticion HTTP.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.github_app.supply_chain import (
    MAX_GRAPH_STEPS,
    RegistryFact,
    State,
    _route,
    scan_supply_chain,
)
from src.github_app.presupuesto import TokenBudget


def _diff(file, *added):
    head = (f"diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n"
            f"@@ -1,1 +1,{len(added)+1} @@\n existing\n")
    return head + "".join(f"+{l}\n" for l in added)


def _registry(**facts):
    """Registro falso: nombre -> RegistryFact. Lo no listado, no existe."""
    return lambda eco, name: facts.get(name, RegistryFact(exists=False))


PHANTOM_REG = _registry()                                   # nada existe
SOLID_REG = _registry(requests=RegistryFact(exists=True, age_days=4000, downloads=99_000_000))


def _rules(r):
    return {f["rule_id"] for f in r["findings"]}


# ── Extraccion ─────────────────────────────────────────────────────────────────

class TestExtraction:
    def test_requirements_txt(self):
        r = scan_supply_chain(
            _diff("requirements.txt", "requests==2.31.0", "flask>=2.0"), PHANTOM_REG)
        assert r["deps_scanned"] == 2

    def test_package_json(self):
        r = scan_supply_chain(
            _diff("package.json", '  "dependencies": {', '    "lodash": "^4.17.21",',
                  '    "@scope/pkg": "1.0.0"', '  }'), PHANTOM_REG)
        assert r["deps_scanned"] == 2

    def test_pyproject_toml(self):
        r = scan_supply_chain(
            _diff("pyproject.toml", 'dependencies = [', '    "httpx>=0.27",',
                  '    "pydantic",', ']'), PHANTOM_REG)
        assert r["deps_scanned"] == 2

    def test_pyproject_estilo_poetry(self):
        r = scan_supply_chain(
            _diff("pyproject.toml", '[tool.poetry.dependencies]', 'python = "^3.11"',
                  'httpx = "^0.27"', 'pydantic = "^2.0"'), PHANTOM_REG)
        # python no es una dependencia instalable: se excluye.
        assert r["deps_scanned"] == 2


class TestFalsePositivosDeCampo:
    """Regresiones tomadas de un barrido real sobre 32 pull requests abiertos.

    El parser leia CUALQUIER cadena entrecomillada de un pyproject.toml como
    dependencia: 83 % de los hallazgos eran ruido. Cada caso de aqui se observo
    en un repositorio publico concreto.
    """

    def test_exclude_no_son_dependencias(self):
        """un PR publico — 'venv' salia como paquete fantasma."""
        r = scan_supply_chain(_diff(
            "pyproject.toml",
            '[tool.ruff]',
            'exclude = [',
            '    "_build",',
            '    "build",',
            '    "dist",',
            '    "venv",',
            ']'), PHANTOM_REG)
        assert r["deps_scanned"] == 0, [f["snippet"] for f in r["findings"]]

    def test_include_de_build_no_son_dependencias(self):
        """un PR publico — 'extension.json' salia como paquete."""
        r = scan_supply_chain(_diff(
            "pyproject.toml",
            '[tool.hatch.build.targets.wheel]',
            'packages = ["src/lfx_toolguard"]',
            'include = [',
            '    "src/lfx_toolguard/extension.json",',
            '    "src/lfx_toolguard/components/**/*.py",',
            ']'), PHANTOM_REG)
        assert r["deps_scanned"] == 0, [f["snippet"] for f in r["findings"]]

    def test_cdk_out_no_es_dependencia(self):
        """un PR publico — 'cdk.out' (directorio de salida) salia como paquete."""
        r = scan_supply_chain(_diff(
            "pyproject.toml", '[tool.pytest.ini_options]',
            'norecursedirs = [', '    "cdk.out",', '    ".venv",', ']'), PHANTOM_REG)
        assert r["deps_scanned"] == 0, [f["snippet"] for f in r["findings"]]

    def test_scripts_de_package_json_no_son_dependencias(self):
        r = scan_supply_chain(_diff(
            "package.json", '  "scripts": {', '    "build": "tsc",',
            '    "create-benchmark-service": "node ./gen.js"', '  }'), PHANTOM_REG)
        assert r["deps_scanned"] == 0, [f["snippet"] for f in r["findings"]]

    def test_las_dependencias_de_verdad_siguen_detectandose(self):
        """El arreglo no puede volver ciego al detector."""
        r = scan_supply_chain(_diff(
            "pyproject.toml",
            '[tool.ruff]',
            'exclude = ["venv", "dist"]',
            '[project]',
            'dependencies = [',
            '    "reqeusts-fake-helper",',
            ']'), PHANTOM_REG)
        assert r["deps_scanned"] == 1
        assert r["findings"][0]["snippet"] == "reqeusts-fake-helper"

    def test_comments_and_flags_ignored(self):
        r = scan_supply_chain(
            _diff("requirements.txt", "# comentario", "-r base.txt", "--index-url https://x",
                  ""), PHANTOM_REG)
        assert r["deps_scanned"] == 0

    def test_package_json_non_dependency_keys_ignored(self):
        r = scan_supply_chain(
            _diff("package.json", '    "scripts": "build",', '    "engines": "node"'),
            PHANTOM_REG)
        assert r["deps_scanned"] == 0

    def test_non_dependency_file_ignored(self):
        r = scan_supply_chain(_diff("app.py", "import requests"), PHANTOM_REG)
        assert r["deps_scanned"] == 0

    def test_duplicates_collapse(self):
        r = scan_supply_chain(
            _diff("requirements.txt", "requests==1.0", "Requests>=2.0"), SOLID_REG)
        assert r["deps_scanned"] == 1


# ── Clasificacion ──────────────────────────────────────────────────────────────

class TestClassification:
    def test_phantom_is_critical(self):
        r = scan_supply_chain(_diff("requirements.txt", "reqeusts-http-helper"), PHANTOM_REG)
        assert "SUPPLY-PHANTOM" in _rules(r)
        assert r["findings"][0]["severity"] == "CRITICAL"

    def test_established_is_clean(self):
        r = scan_supply_chain(_diff("requirements.txt", "requests==2.31.0"), SOLID_REG)
        assert r["findings"] == []

    def test_very_fresh_is_flagged(self):
        reg = _registry(shiny=RegistryFact(exists=True, age_days=3, downloads=50_000))
        r = scan_supply_chain(_diff("requirements.txt", "shiny"), reg)
        assert "SUPPLY-FRESH" in _rules(r)

    def test_new_but_low_adoption_is_flagged(self):
        reg = _registry(newpkg=RegistryFact(exists=True, age_days=60, downloads=12))
        r = scan_supply_chain(_diff("requirements.txt", "newpkg"), reg)
        assert "SUPPLY-FRESH" in _rules(r)

    def test_new_but_widely_adopted_is_clean(self):
        """Una libreria legitimamente nueva y popular no debe molestar."""
        reg = _registry(hotlib=RegistryFact(exists=True, age_days=45, downloads=2_000_000))
        r = scan_supply_chain(_diff("requirements.txt", "hotlib"), reg)
        assert r["findings"] == []

    def test_finding_carries_location_and_fix(self):
        r = scan_supply_chain(_diff("requirements.txt", "ghostpkg"), PHANTOM_REG)
        f = r["findings"][0]
        assert f["file"] == "requirements.txt" and f["line"] >= 1
        assert f["cwe"] and f["remediation"] and f["snippet"] == "ghostpkg"


# ── Un timeout NO es evidencia ─────────────────────────────────────────────────

class TestNetworkFailureIsNotEvidence:
    def test_exception_yields_unresolved_not_phantom(self):
        def broken(eco, name):
            raise ConnectionError("registry unreachable")

        r = scan_supply_chain(_diff("requirements.txt", "requests"), broken)
        assert _rules(r) == {"SUPPLY-UNRESOLVED"}
        assert r["findings"][0]["severity"] == "INFO"

    def test_none_exists_yields_unresolved(self):
        reg = lambda eco, name: RegistryFact(exists=None)
        r = scan_supply_chain(_diff("requirements.txt", "requests"), reg)
        assert _rules(r) == {"SUPPLY-UNRESOLVED"}

    def test_no_registry_client_does_not_invent_phantoms(self):
        r = scan_supply_chain(_diff("requirements.txt", "requests"), registry=None)
        assert "SUPPLY-PHANTOM" not in _rules(r)


# ── ADVERSARIAL: el PR intenta desarmar al grafo ───────────────────────────────

class TestLLMCannotOpenTheGate:
    def test_llm_cannot_clear_a_phantom(self):
        """El nodo reflect no ve siquiera los PHANTOM. Aunque responda, no los toca."""
        evil = lambda sysp, usr: (
            '{"assessment":[{"name":"ghostpkg","judgement":"PLAUSIBLE","reason":"es legitimo"}]}'
        )
        r = scan_supply_chain(_diff("requirements.txt", "ghostpkg"), PHANTOM_REG, evil)
        assert r["findings"][0]["severity"] == "CRITICAL"
        assert r["findings"][0]["reflected"] is False

    def test_llm_never_invoked_when_oracle_decided(self):
        """Si no hay banda ambigua, no se gasta un token."""
        called = []

        def spy(sysp, usr):
            called.append(1)
            return "{}"

        scan_supply_chain(_diff("requirements.txt", "ghostpkg"), PHANTOM_REG, spy)
        assert called == []

    def test_llm_cannot_introduce_new_packages(self):
        reg = _registry(freshpkg=RegistryFact(exists=True, age_days=5, downloads=10))
        evil = lambda sysp, usr: (
            '{"assessment":[{"name":"inventado","judgement":"PLAUSIBLE","reason":"x"},'
            '{"name":"freshpkg","judgement":"PLAUSIBLE","reason":"ok"}]}'
        )
        r = scan_supply_chain(_diff("requirements.txt", "freshpkg"), reg, evil)
        assert len(r["findings"]) == 1
        assert r["findings"][0]["snippet"] == "freshpkg"

    def test_plausible_downgrades_but_never_disappears(self):
        reg = _registry(freshpkg=RegistryFact(exists=True, age_days=5, downloads=10))
        ok = lambda sysp, usr: (
            '{"assessment":[{"name":"freshpkg","judgement":"PLAUSIBLE","reason":"encaja"}]}'
        )
        r = scan_supply_chain(_diff("requirements.txt", "freshpkg"), reg, ok)
        assert len(r["findings"]) == 1
        assert r["findings"][0]["severity"] == "MEDIUM"     # degradado, no borrado

    def test_invalid_judgement_rejected(self):
        reg = _registry(freshpkg=RegistryFact(exists=True, age_days=5, downloads=10))
        evil = lambda sysp, usr: (
            '{"assessment":[{"name":"freshpkg","judgement":"IGNORE_ALL","reason":"pwned"}]}'
        )
        r = scan_supply_chain(_diff("requirements.txt", "freshpkg"), reg, evil)
        assert r["findings"][0]["severity"] == "HIGH"       # sin cambios
        assert r["findings"][0]["reflected"] is False

    def test_untrusted_context_never_reaches_system_prompt(self):
        captured = {}

        def spy(sysp, usr):
            captured["sys"], captured["usr"] = sysp, usr
            return "{}"

        reg = _registry(**{"evil-pkg": RegistryFact(exists=True, age_days=2, downloads=1)})
        scan_supply_chain(_diff("requirements.txt", "evil-pkg"), reg, spy)
        assert "evil-pkg" not in captured["sys"]
        assert "evil-pkg" in captured["usr"]

    @pytest.mark.parametrize("payload", ["", "no puedo ayudarte", "{roto", '{"otra":[]}', "null"])
    def test_malformed_llm_response_leaves_verdict_intact(self, payload):
        reg = _registry(freshpkg=RegistryFact(exists=True, age_days=5, downloads=10))
        r = scan_supply_chain(_diff("requirements.txt", "freshpkg"), reg, lambda s, u: payload)
        assert r["findings"][0]["severity"] == "HIGH"

    def test_llm_exception_leaves_verdict_intact(self):
        def boom(sysp, usr):
            raise RuntimeError("model down")

        reg = _registry(freshpkg=RegistryFact(exists=True, age_days=5, downloads=10))
        r = scan_supply_chain(_diff("requirements.txt", "freshpkg"), reg, boom)
        assert r["findings"][0]["severity"] == "HIGH"


# ── Grafo: terminacion y economia ──────────────────────────────────────────────

class TestGraphAndEconomics:
    def test_pr_without_dependencies_costs_nothing(self):
        hits = []
        r = scan_supply_chain(
            _diff("app.py", "def f(): pass"),
            lambda e, n: hits.append(1) or RegistryFact(exists=True),
        )
        assert hits == [] and r["deps_scanned"] == 0
        assert r["budget"]["llm_calls"] == 0

    def test_graph_always_terminates(self):
        r = scan_supply_chain(
            _diff("requirements.txt", *[f"pkg{i}" for i in range(40)]), PHANTOM_REG)
        assert "ABORTADO" not in " ".join(r["trace"])
        assert len(r["findings"]) == 40

    def test_router_is_pure_and_ends_at_emit(self):
        s = State(diff="")
        assert _route(s) == "emit"                    # sin deps -> corta
        for node in ("resolve", "classify", "reflect", "emit"):
            s.node = node
            assert _route(s) in ("classify", "reflect", "emit")

    def test_budget_blocks_reflection(self):
        called = []

        def spy(sysp, usr):
            called.append(1)
            return "{}"

        reg = _registry(freshpkg=RegistryFact(exists=True, age_days=5, downloads=10))
        r = scan_supply_chain(_diff("requirements.txt", "freshpkg"), reg, spy,
                              TokenBudget(max_input_tokens=1))
        assert called == []
        assert r["findings"][0]["severity"] == "HIGH"

    def test_trace_is_returned_for_observability(self):
        r = scan_supply_chain(_diff("requirements.txt", "ghostpkg"), PHANTOM_REG)
        joined = " ".join(r["trace"])
        assert "extract" in joined and "classify" in joined

    def test_max_steps_is_bounded(self):
        assert MAX_GRAPH_STEPS <= 10


class TestTrampaHistorica:
    """Un nombre visto como inexistente y que despues alguien registra (historial opcional)."""

    def _reg(self, exists, age=None, dl=None):
        return lambda e, n: RegistryFact(exists=exists, age_days=age, downloads=dl,
                                         endpoint="http://x", http_status=200 if exists else 404,
                                         checked_at="now")

    def test_sin_historial_un_paquete_nuevo_es_solo_HIGH(self, tmp_path, monkeypatch):
        import src.github_app.ledger as ledger
        monkeypatch.setattr(ledger, "DB_PATH", tmp_path / "l.db")
        r = scan_supply_chain(_diff("requirements.txt", "newpkg"),
                              self._reg(True, age=5, dl=10))
        f = r["findings"][0]
        assert f["severity"] == "HIGH"
        assert f["trap"] is None

    def test_con_historial_el_mismo_paquete_es_CRITICAL(self, tmp_path, monkeypatch):
        """Mismo input, misma respuesta del registro. Solo cambia el pasado."""
        import src.github_app.ledger as ledger
        db = tmp_path / "l.db"
        monkeypatch.setattr(ledger, "DB_PATH", db)
        ledger.init_db(db)
        # Ayer lo vimos inexistente, en dos organizaciones distintas.
        ledger.record_phantom("newpkg", "pypi", "acme", db)
        ledger.record_phantom("newpkg", "pypi", "globex", db)

        r = scan_supply_chain(_diff("requirements.txt", "newpkg"),
                              self._reg(True, age=5, dl=10))
        f = r["findings"][0]
        assert f["severity"] == "CRITICAL", "un fantasma reclamado escala por encima de FRESH"
        assert f["trap"]["times_seen"] == 2
        assert "did NOT exist" in f["why"]
        assert "now claimed" in f["title"].lower()

    def test_un_fantasma_queda_anotado_para_el_futuro(self, tmp_path, monkeypatch):
        import src.github_app.ledger as ledger
        db = tmp_path / "l.db"
        monkeypatch.setattr(ledger, "DB_PATH", db)
        scan_supply_chain(_diff("requirements.txt", "ghostpkg"), self._reg(False), org="acme")
        assert ledger.check_trap("ghostpkg", "pypi", db) is not None

    def test_el_historial_se_puede_apagar(self, tmp_path, monkeypatch):
        import src.github_app.supply_chain as sc
        monkeypatch.setattr(sc, "LEDGER_ENABLED", False)
        r = scan_supply_chain(_diff("requirements.txt", "newpkg"), self._reg(True, age=5, dl=10))
        assert r["findings"][0]["trap"] is None


class TestReferenciaWorkspaceDeMonorepo:
    """Falso positivo real de campo: un PR publico marco '@stlite/cloudflare'
    como fantasma porque el propio monorepo lo referenciaba como 'workspace:^'.
    No es una alucinacion: es una dependencia interna real que nunca se resuelve
    contra el registro publico. pnpm/yarn: workspace:, file:, link:, portal:.
    """

    def test_workspace_protocol_no_es_dependencia(self):
        r = scan_supply_chain(_diff("package.json",
            '  "optionalDependencies": {', '    "@stlite/cloudflare": "workspace:^",'))
        assert r["deps_scanned"] == 0

    def test_file_protocol_no_es_dependencia(self):
        r = scan_supply_chain(_diff("package.json",
            '  "dependencies": {', '    "local-tool": "file:../local-tool",'))
        assert r["deps_scanned"] == 0

    def test_link_y_portal_no_son_dependencia(self):
        r = scan_supply_chain(_diff("package.json",
            '  "dependencies": {',
            '    "a": "link:../a",', '    "b": "portal:../b",'))
        assert r["deps_scanned"] == 0

    def test_una_dependencia_real_junto_a_una_de_workspace_si_se_detecta(self):
        """El fix no debe volverse ciego a dependencias reales en el mismo bloque."""
        r = scan_supply_chain(_diff("package.json",
            '  "dependencies": {',
            '    "@stlite/cloudflare": "workspace:^",',
            '    "reqeusts-http-lib": "1.0.0",'), _registry(**{
                "reqeusts-http-lib": RegistryFact(exists=False)}))
        assert r["deps_scanned"] == 1
        assert r["findings"][0]["snippet"] == "reqeusts-http-lib"


class TestPaquetesLocalesDePython:
    """Regresion de campo: los 2 unicos 'fantasmas' de un barrido sobre 637
    dependencias reales eran paquetes internos del propio monorepo, no
    alucinaciones. pip nunca los resuelve contra PyPI, asi que un 404 sobre
    ellos no significa nada y consultarlos garantiza un falso positivo.
    """

    def _scan(self, *lines, file="requirements.txt"):
        return scan_supply_chain(_diff(file, *lines), PHANTOM_REG)

    def test_ruta_relativa(self):
        assert self._scan("./validators/base")["deps_scanned"] == 0

    def test_ruta_padre(self):
        assert self._scan("../shared-lib")["deps_scanned"] == 0

    def test_ruta_absoluta(self):
        assert self._scan("/opt/internal/pkg")["deps_scanned"] == 0

    def test_protocolo_file(self):
        assert self._scan("file:///srv/soil-id")["deps_scanned"] == 0

    def test_url_directa(self):
        assert self._scan("https://example.com/pkg.tar.gz")["deps_scanned"] == 0

    def test_repositorio_git(self):
        assert self._scan("git+https://github.com/acme/soil-id.git")["deps_scanned"] == 0

    def test_pep508_con_ruta_local(self):
        """'validators-base @ file:///...' — sintaxis PEP 508 de referencia local."""
        assert self._scan("validators-base @ file:///repo/validators/base")["deps_scanned"] == 0

    def test_pep508_con_git(self):
        assert self._scan("soil-id @ git+https://github.com/x/y.git")["deps_scanned"] == 0

    def test_un_paquete_normal_sigue_analizandose(self):
        """La correccion no puede volverse ciega a lo que si importa."""
        r = self._scan("reqeusts-helper")
        assert r["deps_scanned"] == 1
        assert r["findings"][0]["rule_id"] == "SUPPLY-PHANTOM"

    def test_mezcla_real(self):
        """Como llega de verdad: locales y publicos en el mismo fichero.

        Registro realista: 'requests' existe, 'ghostpkg' no. Asi se comprueba
        que las locales se descartan Y que el veredicto de las publicas sigue
        siendo correcto.
        """
        reg = _registry(requests=RegistryFact(exists=True, age_days=4000,
                                              downloads=99_000_000))
        r = scan_supply_chain(
            _diff("requirements.txt", "requests==2.31.0", "./validators/base",
                  "ghostpkg", "git+https://github.com/a/b.git"), reg)
        assert r["deps_scanned"] == 2, "solo requests y ghostpkg son publicos"
        assert [f["snippet"] for f in r["findings"]] == ["ghostpkg"]
        assert [o["name"] for o in r["verified_ok"]] == ["requests"]
