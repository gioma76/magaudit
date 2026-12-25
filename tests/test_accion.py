"""La accion de GitHub: diff real de git, anotaciones y codigo de salida."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.github_app.supply_chain import RegistryFact

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import revisar as R  # noqa: E402


def _git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True,
                          check=True).stdout.strip()


def _escribe(repo: Path, ficheros: dict):
    for ruta, texto in ficheros.items():
        f = repo / ruta
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(texto, encoding="utf-8")


def _repo_con_pr(tmp_path, base: dict, cambios: dict):
    """Un repositorio real con dos commits: la rama base y el PR encima."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@t")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "core.autocrlf", "false")
    _escribe(repo, base)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")
    _escribe(repo, cambios)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "pr")
    head_sha = _git(repo, "rev-parse", "HEAD")
    evento = tmp_path / "evento.json"
    evento.write_text(json.dumps({"pull_request": {"base": {"sha": base_sha},
                                                   "head": {"sha": head_sha}}}))
    return repo, evento


def _entorno(repo, evento, tmp_path, fail_on="high"):
    return {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(evento),
            "GITHUB_WORKSPACE": str(repo), "GITHUB_STEP_SUMMARY": str(tmp_path / "resumen.md"),
            "MAGAUDIT_FAIL_ON": fail_on}


def _nada_existe(eco, name):
    """Registro falso: todo 404. Cualquier linea que se cuele como dependencia
    saltaria como paquete inexistente."""
    return RegistryFact(exists=False, endpoint=f"https://registry/{name}", http_status=404)


# Relleno para que la cabecera de seccion quede fuera de las tres lineas de
# contexto del hunk, como en los PRs reales donde se equivoco la App.
_RELLENO = "".join(f'k{i} = "v"\n' for i in range(8))


class TestLasLineasQueYaEngañaronALaAppNoEngañanALaAccion:
    BASE = {
        # un PR publico: una subida de version no es un alta
        "web/package.json": '{\n  "name": "web",\n  "dependencies": {\n'
                            '    "@roar-platform/assessment-sdk": "^0.1.0",\n'
                            '    "react": "^18.2.0"\n  }\n}\n',
        # un PR publico y un PR publico
        "pyproject.toml": ('[project]\nname = "app"\n\n[project.scripts]\n' + _RELLENO
                           + 'fin = "x"\n\n[tool.bumpversion]\n' + _RELLENO + 'ultimo = "y"\n'),
        "requirements.txt": "requests==2.33.0\n",
        # un PR publico: el paquete lo define otro
        # pyproject.toml del repositorio, que el PR no toca
        "validators/base/pyproject.toml": '[project]\nname = "validators-base"\n',
        # un PR publico: se instala desde git, y eso lo dice
        # una seccion que no cae dentro del trozo del diff
        "svc/pyproject.toml": ('[project]\nname = "svc"\ndependencies = [\n    "rules==3.5",\n]\n\n'
                               + _RELLENO + '[tool.uv.sources]\nsoil-id = { git = "https://x" }\n'),
    }
    CAMBIOS = {
        "web/package.json": '{\n  "name": "web",\n  "dependencies": {\n'
                            '    "@roar-platform/assessment-sdk": "^1.0.0",\n'
                            # un PR publico: protocolo de workspace
                            '    "@stlite/cloudflare": "workspace:^",\n'
                            '    "react": "^18.2.0"\n  },\n'
                            # un PR publico: metadato con cara de version
                            '  "openclawVersion": "2026.9.2"\n}\n',
        # un PR publico: hermano de monorepo
        "ui/packages/chat/package.json": '{\n  "name": "@nv-metropolis-bp-vss-ui/chat",\n'
                                         '  "version": "0.1.0"\n}\n',
        "ui/apps/main/package.json": '{\n  "name": "main",\n  "dependencies": {\n'
                                     '    "@nv-metropolis-bp-vss-ui/chat": "*"\n  }\n}\n',
        # un PR publico: paquete que el propio repo define
        "packages/eval-contract/pyproject.toml": '[project]\nname = "logion-eval-contract"\n',
        "packages/runner/pyproject.toml": '[tool.uv.sources]\n'
                                          'logion-eval-contract = { workspace = true }\n',
        "pyproject.toml": ('[project]\nname = "app"\n\n[project.scripts]\n' + _RELLENO
                           + 'fin = "x"\ne3sm-comms-exported-xml-reviewer = "e3sm_comms.xml:main"\n'
                           + '\n[tool.bumpversion]\n' + _RELLENO + 'ultimo = "y"\n'
                           + 'current_version = "0.0.0"\n'),
        "validators/ingress_auth/pyproject.toml": ('[tool.poetry.dependencies]\n'
                                                   'python = "^3.10"\nvalidators-base = "*"\n'),
        "svc/pyproject.toml": ('[project]\nname = "svc"\ndependencies = [\n    "rules==3.5",\n'
                               '    "soil-id",\n]\n\n' + _RELLENO
                               + '[tool.uv.sources]\nsoil-id = { git = "https://x" }\n'),
        # Referencias locales en requirements: pip nunca las busca en PyPI
        "requirements.txt": ("requests==2.33.0\n-e ./validators/base\n./soil-id\n"
                             "totally-new-pkg==0.1.0\n"),
    }

    def test_solo_salta_la_dependencia_nueva_de_verdad(self, tmp_path):
        repo, evento = _repo_con_pr(tmp_path, self.BASE, self.CAMBIOS)
        salida = []
        codigo = R.main(_entorno(repo, evento, tmp_path), _nada_existe, salida.append)
        errores = [s for s in salida if s.startswith("::error")]
        assert len(errores) == 1, salida
        assert "totally-new-pkg" in errores[0]
        assert "file=requirements.txt,line=4" in errores[0]
        assert codigo == 1

    def test_el_resumen_lo_cuenta(self, tmp_path):
        repo, evento = _repo_con_pr(tmp_path, self.BASE, self.CAMBIOS)
        R.main(_entorno(repo, evento, tmp_path), _nada_existe, lambda s: None)
        texto = (tmp_path / "resumen.md").read_text(encoding="utf-8")
        assert "`totally-new-pkg`" in texto and "Your code did not" in texto


class TestComoFalla:
    def _pr_con_fantasma(self, tmp_path):
        return _repo_con_pr(tmp_path, {"requirements.txt": "requests==2.33.0\n"},
                            {"requirements.txt": "requests==2.33.0\nnope-pkg==1.0\n"})

    def test_fail_on_none_anota_pero_no_falla(self, tmp_path):
        repo, evento = self._pr_con_fantasma(tmp_path)
        salida = []
        assert R.main(_entorno(repo, evento, tmp_path, "none"), _nada_existe, salida.append) == 0
        assert any("nope-pkg" in s for s in salida)

    def test_un_valor_de_fail_on_invalido_se_rechaza(self, tmp_path):
        repo, evento = self._pr_con_fantasma(tmp_path)
        assert R.main(_entorno(repo, evento, tmp_path, "siempre"), _nada_existe,
                      lambda s: None) == 2

    def test_fuera_de_un_pull_request_no_hace_nada(self, tmp_path):
        assert R.main({"GITHUB_EVENT_NAME": "push"}, _nada_existe, lambda s: None) == 0

    def test_sin_diff_calculable_lo_dice_y_no_da_por_bueno(self, tmp_path):
        repo, _ = self._pr_con_fantasma(tmp_path)
        evento = tmp_path / "malo.json"
        evento.write_text(json.dumps({"pull_request": {"base": {"sha": "0" * 40},
                                                       "head": {"sha": "1" * 40}}}))
        salida = []
        assert R.main(_entorno(repo, evento, tmp_path), _nada_existe, salida.append) == 2
        assert any("fetch-depth: 0" in s for s in salida)


class TestNadaDelPRPuedeDarOrdenesAGitHub:
    def test_se_escapan_los_comandos_de_flujo(self):
        assert R._dato("a%b\nc\rd") == "a%25b%0Ac%0Dd"
        assert R._propiedad("f:1,2") == "f%3A1%2C2"

    def test_los_inputs_no_se_interpolan_dentro_de_un_script(self):
        import re
        yml = (RAIZ / "action.yml").read_text(encoding="utf-8")
        for bloque in re.findall(r"run:\s*(.+)", yml):
            assert "${{" not in bloque, bloque
