"""Lo que el repositorio entero dice de si mismo quita falsos positivos.

Dos que la App seguia cometiendo el 2026-09-28, con sus lineas reales:
  un PR publico  `validators-base = "*"`; el paquete
      lo define otro pyproject.toml del mismo repositorio.
  un PR publico  `"soil-id"`; se instala desde git segun
      [tool.uv.sources], fuera del trozo del diff.
"""

from src.github_app.supply_chain import (RegistryFact, nombres_internos_del_repo,
                                         scan_supply_chain)


def _nada_existe(eco, name):
    return RegistryFact(exists=False, endpoint="x", http_status=404)


def _escribe(raiz, ficheros):
    for ruta, texto in ficheros.items():
        f = raiz / ruta
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(texto, encoding="utf-8")


DIFF_CANONICAL = """diff --git a/validators/ingress_auth/pyproject.toml b/validators/ingress_auth/pyproject.toml
--- /dev/null
+++ b/validators/ingress_auth/pyproject.toml
@@ -0,0 +1,4 @@
+[tool.poetry.dependencies]
+python = "^3.10"
+validators-base = "*"
+requests = "^2.32"
"""

DIFF_TERRASO = """diff --git a/pyproject.toml b/pyproject.toml
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -9,4 +9,5 @@
 dependencies = [
     "rules==3.5",
     "shapely==2.1.2",
+    "soil-id",
 ]
"""


class TestLeeLoQueElRepoDeclara:
    def test_el_name_de_cada_pyproject_y_package_json(self, tmp_path):
        _escribe(tmp_path, {
            "validators/base/pyproject.toml": '[project]\nname = "Validators_Base"\n',
            "web/package.json": '{"name": "@acme/ui"}',
            "legacy/pyproject.toml": '[tool.poetry]\nname = "viejo"\n'})
        assert {"validators-base", "@acme/ui", "viejo"} <= nombres_internos_del_repo(tmp_path)

    def test_las_fuentes_locales_y_de_git(self, tmp_path):
        _escribe(tmp_path, {"pyproject.toml": (
            '[tool.uv.sources]\n'
            'soil-id = { git = "https://github.com/techmatters/soil-id-algorithm" }\n'
            'hermano = { workspace = true }\n'
            'requests = { index = "pytorch" }\n'
            '[tool.poetry.dependencies]\n'
            'local = { path = "../local", develop = true }\n'
            'numpy = "^2.0"\n')})
        internos = nombres_internos_del_repo(tmp_path)
        assert {"soil-id", "hermano", "local"} <= internos
        assert "requests" not in internos, "un indice alternativo sigue siendo un registro"
        assert "numpy" not in internos

    def test_no_entra_en_dependencias_instaladas(self, tmp_path):
        _escribe(tmp_path, {"node_modules/react/package.json": '{"name": "react"}',
                            ".venv/lib/x/pyproject.toml": '[project]\nname = "x"\n'})
        assert nombres_internos_del_repo(tmp_path) == set()

    def test_un_manifiesto_roto_no_tumba_nada(self, tmp_path):
        _escribe(tmp_path, {"a/package.json": "{ no es json", "b/pyproject.toml": "[[[",
                            "c/package.json": '{"name": "bueno"}'})
        assert nombres_internos_del_repo(tmp_path) == {"bueno"}


class TestYConEsoLosFalsosPositivosDesaparecen:
    def test_canonical_869(self, tmp_path):
        antes = scan_supply_chain(DIFF_CANONICAL, _nada_existe)
        assert [f["snippet"] for f in antes["findings"]] == ["validators-base", "requests"]
        _escribe(tmp_path, {"validators/base/pyproject.toml": '[project]\nname = "validators-base"\n'})
        despues = scan_supply_chain(DIFF_CANONICAL, _nada_existe,
                                    internos=nombres_internos_del_repo(tmp_path))
        assert [f["snippet"] for f in despues["findings"]] == ["requests"]

    def test_terraso_2075(self, tmp_path):
        assert scan_supply_chain(DIFF_TERRASO, _nada_existe)["findings"]
        _escribe(tmp_path, {"pyproject.toml": '[tool.uv.sources]\nsoil-id = { git = "https://x" }\n'})
        despues = scan_supply_chain(DIFF_TERRASO, _nada_existe,
                                    internos=nombres_internos_del_repo(tmp_path))
        assert despues["findings"] == []

    def test_sin_contexto_la_app_se_comporta_igual_que_antes(self):
        """La App no pasa `internos`: su resultado no cambia."""
        assert scan_supply_chain(DIFF_TERRASO, _nada_existe) == \
            scan_supply_chain(DIFF_TERRASO, _nada_existe, internos=())
