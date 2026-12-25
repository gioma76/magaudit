"""El CLI: el mismo detector, en tu maquina, antes de hacer push.

Por que existe
--------------
Hueco frente a Snyk y Semgrep, cerrado el 2026-09-17. El argumento no es de
funcionalidad sino de MOMENTO: enterarte de que escribiste una credencial
cuando el commit ya esta en GitHub llega tarde -- una credencial que llego a un
remoto sigue en el historial aunque borres la linea, asi que hay que revocarla
igual.

Lo que estas pruebas fijan por encima de todo es que **sea el mismo detector**.
Un escaner local que no coincide con el de CI genera desconfianza en los dos.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from src.github_app.detector import audit_diff
from tools import magaudit


DIFF = (
    "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    "@@ -1,1 +1,3 @@\n import os\n"
    '+AWS_KEY = "AKIAZ9Y8X7W6V5U4T3S2"\n'
    "+eval(entrada)\n"
)


@pytest.fixture
def repo(tmp_path):
    """Un repositorio de verdad: `git diff` no se puede simular con confianza."""
    def _git(*a):
        return subprocess.run(["git", *a], cwd=tmp_path, capture_output=True,
                              text=True, encoding="utf-8", errors="replace")
    if _git("init", "-q").returncode != 0:
        pytest.skip("no hay git en este entorno")
    _git("config", "user.email", "t@t.t")
    _git("config", "user.name", "t")
    (tmp_path / "app.py").write_text("import os\n", encoding="utf-8")
    _git("add", "-A")
    _git("commit", "-qm", "base")
    return tmp_path, _git


class TestEsElMismoDetector:
    """Si el CLI y el pull request no coinciden, el equipo deja de creerse a
    los dos. No se permite que diverjan."""

    def test_los_mismos_hallazgos_sobre_el_mismo_diff(self):
        del_cli = magaudit.audit_diff(DIFF)
        del_pr = audit_diff(DIFF)
        assert [f["rule_id"] for f in del_cli["findings"]] == \
               [f["rule_id"] for f in del_pr["findings"]]

    def test_no_reimplementa_nada(self):
        assert magaudit.audit_diff is audit_diff


class TestCodigosDeSalidaParaUnHookODeCI:
    """El codigo de salida es toda la interfaz cuando esto corre en un hook de
    pre-commit: tiene que distinguir «grave» de «hay algo» de «limpio»."""

    def _correr(self, ruta, *args):
        return subprocess.run(
            [sys.executable, str(Path("tools/magaudit.py").resolve()), *args],
            cwd=ruta, capture_output=True, text=True, encoding="utf-8",
            errors="replace")

    def test_sin_cambios_devuelve_0(self, repo):
        ruta, _ = repo
        r = self._correr(ruta, "--sin-red", "--sin-color")
        assert r.returncode == 0

    def test_un_hallazgo_grave_devuelve_1(self, repo):
        ruta, git = repo
        (ruta / "app.py").write_text(
            'import os\nAWS_KEY = "AKIAZ9Y8X7W6V5U4T3S2"\n', encoding="utf-8")
        git("add", "-A")
        r = self._correr(ruta, "--staged", "--sin-red", "--sin-color")
        assert r.returncode == 1
        assert "AWS" in r.stdout

    def test_json_es_json_valido(self, repo):
        ruta, git = repo
        (ruta / "app.py").write_text(
            'import os\nAWS_KEY = "AKIAZ9Y8X7W6V5U4T3S2"\n', encoding="utf-8")
        git("add", "-A")
        r = self._correr(ruta, "--staged", "--sin-red", "--json")
        d = json.loads(r.stdout)
        assert d["findings_count"] >= 1

    def test_limpio_lo_dice_en_vez_de_callarse(self, repo):
        ruta, git = repo
        (ruta / "app.py").write_text("import os\nx = 1\n", encoding="utf-8")
        git("add", "-A")
        r = self._correr(ruta, "--staged", "--sin-red", "--sin-color")
        assert r.returncode == 0
        assert "Limpio" in r.stdout


class TestQueDiffSeAudita:

    def test_contra_una_rama_usa_tres_puntos(self, monkeypatch):
        """Con dos puntos, lo que otra persona haya subido a `main` aparece
        como cambio tuyo. Es la diferencia entre auditar tu trabajo y auditar
        el de tu companero."""
        llamadas = []
        monkeypatch.setattr(magaudit, "_git",
                            lambda *a: (llamadas.append(a), "")[1])
        magaudit.diff_de(staged=False, contra="main")
        assert llamadas == [("diff", "main...HEAD")]

    def test_sin_argumentos_mira_lo_no_confirmado(self, monkeypatch):
        monkeypatch.setattr(magaudit, "_git",
                            lambda *a: "algo" if a == ("diff",) else "")
        assert magaudit.diff_de(staged=False, contra="") == "algo"

    def test_si_no_hay_nada_sin_confirmar_cae_al_indice(self, monkeypatch):
        """Quien ya hizo `git add` espera que le miremos eso, no que le
        digamos que no hay nada."""
        monkeypatch.setattr(magaudit, "_git",
                            lambda *a: "del indice" if a == ("diff", "--cached") else "")
        assert magaudit.diff_de(staged=False, contra="") == "del indice"


class TestLaRedNuncaEsObligatoria:

    def test_sin_red_no_consulta_advisories(self, repo, monkeypatch):
        ruta, git = repo
        (ruta / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
        git("add", "-A")
        r = subprocess.run(
            [sys.executable, str(Path("tools/magaudit.py").resolve()),
             "--staged", "--sin-red", "--json"],
            cwd=ruta, capture_output=True, text=True, encoding="utf-8",
            errors="replace")
        d = json.loads(r.stdout)
        assert not [f for f in d["findings"] if f["rule_id"] == "SUPPLY-CVE"]

    def test_una_api_caida_no_impide_la_auditoria_local(self, monkeypatch):
        """La deteccion determinista no depende de nadie y tiene que valer
        igual cuando la red no esta."""
        import src.github_app.advisories as A

        def _explota(*a, **k):
            raise ConnectionError("sin red")
        monkeypatch.setattr(A.requests, "get", _explota)
        assert magaudit.audit_diff(DIFF)["findings_count"] >= 2
