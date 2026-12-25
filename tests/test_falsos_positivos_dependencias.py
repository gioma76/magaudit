"""Candidatos del indice que eran errores nuestros, revisados el 2026-09-29.

POR QUE EXISTE ESTE FICHERO
---------------------------
Catorce nombres esperaban dictamen humano. Ninguno era una alucinacion de IA:
trece eran errores de lectura nuestros y uno un paquete sembrado a proposito
en un PR de demostracion. Cada prueba se construye con la linea REAL del pull
request citado, y lleva al lado un control: la misma estructura con una
dependencia de verdad tiene que seguir saltando. Una correccion que silencia de
mas es otro fallo, solo que mas dificil de ver.

El registro usado dice que NADA existe: cualquier linea que se colara como
dependencia saltaria como paquete inexistente.
"""

from src.github_app.supply_chain import RegistryFact, scan_supply_chain


def _nada_existe(eco, name):
    return RegistryFact(exists=False, endpoint="x", http_status=404)


def _marcados(diff: str) -> list:
    return [f["snippet"] for f in scan_supply_chain(diff, _nada_existe)["findings"]]


def _diff(fichero: str, cabecera: str, *lineas: str) -> str:
    return (f"diff --git a/{fichero} b/{fichero}\n--- a/{fichero}\n+++ b/{fichero}\n"
            f"{cabecera}\n" + "\n".join(lineas) + "\n")


class TestUnaSeccionTomlConocidaQueNoEsDeDependencias:
    def test_exclude_newer_de_uv(self):
        # un PR publico
        d = _diff("hawk/services/modules/usage_rollup_push/pyproject.toml", "@@ -0,0 +1,6 @@",
                  '+[tool.ruff.lint.isort]', '+known-first-party = ["hawk"]', "+",
                  "+[tool.uv]", '+exclude-newer = "1 week"')
        assert _marcados(d) == []

    def test_exclude_newer_package_de_uv(self):
        # un PR publico
        d = _diff("products/ml_inference/packages/kev-vllm/pyproject.toml", "@@ -0,0 +1,4 @@",
                  "+[tool.uv]", '+exclude-newer = "7 days"',
                  "+exclude-newer-package = { peft = false }")
        assert _marcados(d) == []

    def test_package_dir_de_setuptools(self):
        # un PR publico
        d = _diff("cli/pyproject.toml", "@@ -0,0 +1,5 @@",
                  "+[project.scripts]", '+otari = "otari_agent.cli:main"', "+",
                  "+[tool.setuptools]", '+package-dir = {"" = "src"}')
        assert _marcados(d) == []

    def test_una_descripcion_que_empieza_por_un_digito(self):
        # un PR publico
        d = _diff("services/05_retrieval_knowledge/pyproject.toml", "@@ -0,0 +1,4 @@",
                  "+[project]", '+name = "football-assistant-retrieval"', '+version = "0.1.0"',
                  '+description = "05 Retrieval / Knowledge of the Football Assistant"')
        assert _marcados(d) == []

    def test_control_una_dependencia_de_poetry_sigue_saltando(self):
        d = _diff("pyproject.toml", "@@ -0,0 +1,3 @@",
                  "+[tool.poetry.dependencies]", '+python = "^3.11"', '+paquete-nuevo = "^1.0"')
        assert _marcados(d) == ["paquete-nuevo"]

    def test_control_sin_cabecera_visible_sigue_decidiendo_el_valor(self):
        """El respaldo por valor sigue vivo cuando la seccion no se ve."""
        d = _diff("pyproject.toml", "@@ -40,3 +40,4 @@", ' requests = "^2.32"',
                  '+paquete-nuevo = "^1.0"')
        assert _marcados(d) == ["paquete-nuevo"]


class TestLosManifiestosDePruebaNoSonDependencias:
    def test_fixture_con_node_modules_de_eslint(self):
        # un PR publico
        d = (_diff("tests/fixtures/no-extraneous/pnpm-workspace/node_modules/root-dep/package.json",
                   "@@ -0,0 +1,4 @@", "+{", '+    "name": "root-dep",', '+    "version": "0.0.0"', "+}")
             + _diff("tests/fixtures/no-extraneous/pnpm-workspace/package.json", "@@ -0,0 +1,7 @@",
                     "+{", '+    "name": "pnpm-workspace-root",', '+    "version": "0.0.0",',
                     '+    "private": true,', '+    "dependencies": {', '+        "root-dep": "0.0.0"',
                     "+    }"))
        assert _marcados(d) == []

    def test_node_modules_de_un_caso_de_prueba_de_webpack(self):
        # un PR publico
        d = _diff("packages/enhanced/test/configCases/sharing/consume-distinct-ranges/"
                  "node_modules/pkg-a/package.json", "@@ -0,0 +1,6 @@",
                  "+{", '+  "name": "pkg-a",', '+  "version": "1.0.0",', '+  "dependencies": {',
                  '+    "shared-dep": "^1.0.0"', "+  }")
        assert _marcados(d) == []

    def test_control_un_package_json_normal_sigue_saltando(self):
        d = _diff("packages/web/package.json", "@@ -0,0 +1,4 @@",
                  "+{", '+  "dependencies": {', '+    "shared-dep": "^1.0.0"', "+  }")
        assert _marcados(d) == ["shared-dep"]


class TestUnaFuenteLocalEnElMismoDiff:
    def test_uv_sources_con_path(self):
        # un PR publico
        d = _diff("src/base_simulators/ondemand/pyproject.toml", "@@ -0,0 +1,11 @@",
                  "+[project]", '+requires-python = ">=3.11"', "+dependencies = [",
                  '+    "aiohttp~=3.13.5",', '+    "mblib",', "+]", "+", "+[tool.uv]",
                  "+package = false", "+", "+[tool.uv.sources]",
                  '+mblib = { path = "../../../libs/mblib" }')
        assert _marcados(d) == ["aiohttp"]

    def test_control_sin_fuente_local_si_salta(self):
        d = _diff("pyproject.toml", "@@ -0,0 +1,4 @@", "+[project]", "+dependencies = [",
                  '+    "mblib",', "+]")
        assert _marcados(d) == ["mblib"]


class TestUnAliasDeNpmInstalaOtroPaquete:
    def test_el_alias_se_resuelve_a_su_destino(self):
        # un PR publico y un PR publico
        d = _diff("package.json", "@@ -10,4 +10,5 @@", '   "devDependencies": {',
                  '     "@types/react": "^19",', '+    "@typescript/native": "npm:typescript@^7.0.2",',
                  '+    "typescript-7": "npm:typescript@7.0.2",')
        assert _marcados(d) == ["typescript"], "se comprueba typescript, no los alias"

    def test_control_un_alias_a_un_paquete_que_no_existe_salta(self):
        d = _diff("package.json", "@@ -10,3 +10,4 @@", '   "dependencies": {',
                  '+    "cliente": "npm:@acme/cliente-inventado@1.0.0",')
        assert _marcados(d) == ["@acme/cliente-inventado"]


class TestUnPaqueteQueElMismoDiffDefine:
    def test_hermano_de_monorepo_con_version_exacta(self):
        # un PR publico
        d = (_diff("packages/runtime/package.json", "@@ -0,0 +1,4 @@",
                   "+{", '+  "name": "@kumi/runtime",', '+  "version": "1.0.0"', "+}")
             + _diff("apps/kumi/package.json", "@@ -0,0 +1,6 @@",
                     "+{", '+  "name": "@kumi/app",', '+  "dependencies": {',
                     '+    "@kumi/runtime": "1.0.0",', '+    "left-pad-nuevo": "1.0.0"', "+  }"))
        assert _marcados(d) == ["left-pad-nuevo"]

    def test_control_sin_la_definicion_si_salta(self):
        d = _diff("apps/kumi/package.json", "@@ -0,0 +1,5 @@",
                  "+{", '+  "dependencies": {', '+    "@kumi/runtime": "1.0.0"', "+  }", "+}")
        assert _marcados(d) == ["@kumi/runtime"]
