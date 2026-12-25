"""Paquetes internos de un monorepo no son alucinaciones.

Procedencia
-----------
El primer barrido automatico (2026-09-04, servidor) reporto como dependencia
fantasma `@nv-metropolis-bp-vss-ui/chat`, vista en
un PR publico. No era una invencion
de una IA: es un paquete hermano dentro del mismo monorepo, declarado con la
version comodin `"*"` de npm workspaces, que por diseño no esta en el registro
publico.

Por que esta prueba es critica
------------------------------
Ese nombre iba camino del Hallucination Index, que es una pagina PUBLICA cuyo
argumento entero es que no inventa sus cifras. Publicar como alucinacion algo
que es una dependencia interna legitima seria cometer, a la vista de todos,
exactamente el error que el producto dice detectar.
"""

from src.github_app.supply_chain import RegistryFact, scan_supply_chain


def _no_existe(_eco, _name):
    """Oraculo que dice 404 a todo: aisla la decision de QUE se consulta."""
    return RegistryFact(exists=False, http_status=404, endpoint="x", checked_at="hoy")


def _diff(*ficheros) -> str:
    out = []
    for path, lineas in ficheros:
        cuerpo = "".join(f"{l}\n" for l in lineas)
        out.append(f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
                   f"@@ -1,0 +1,{len(lineas)} @@\n{cuerpo}")
    return "".join(out)


def _fantasmas(diff: str) -> set:
    r = scan_supply_chain(diff, _no_existe, org="repo/prueba")
    return {f["snippet"] for f in r["findings"] if f["rule_id"] == "SUPPLY-PHANTOM"}


class TestPaquetesHermanosDelMonorepo:
    def test_el_caso_real_de_nvidia_no_se_marca(self):
        d = _diff((
            "services/ui/apps/nv-metropolis-bp-vss-ui/package.json",
            ['   "dependencies": {',
             '+    "@nv-metropolis-bp-vss-ui/chat": "*",',
             '     "react": "^18.0.0"',
             '   }'],
        ))
        assert "@nv-metropolis-bp-vss-ui/chat" not in _fantasmas(d)

    def test_tambien_desde_un_paquete_hermano_con_otra_ruta(self):
        """La segunda aparicion estaba en vss-chat/package.json, cuya ruta NO
        contiene el ambito. Se resuelve porque el ambito se recoge de todo el
        diff, no de cada fichero por separado."""
        d = _diff(
            ("services/ui/apps/nv-metropolis-bp-vss-ui/package.json",
             ['   "dependencies": {', '     "react": "^18.0.0"', '   }']),
            ("services/ui/apps/vss-chat/package.json",
             ['   "dependencies": {',
              '+    "@nv-metropolis-bp-vss-ui/chat": "*",',
              '   }']),
        )
        assert "@nv-metropolis-bp-vss-ui/chat" not in _fantasmas(d)

    def test_el_ambito_tambien_se_aprende_del_campo_name(self):
        d = _diff((
            "libs/core/package.json",
            ['   "name": "@miempresa/core",',
             '   "dependencies": {',
             '+    "@miempresa/utils": "*",',
             '   }'],
        ))
        assert "@miempresa/utils" not in _fantasmas(d)

    def test_protocolo_workspace_explicito_sigue_ignorandose(self):
        d = _diff((
            "packages/app/package.json",
            ['   "dependencies": {', '+    "@otro/cosa": "workspace:^",', '   }'],
        ))
        assert "@otro/cosa" not in _fantasmas(d)


class TestElEstadoNoSeArrastraEntreFicheros:
    """Detectado al reconstruir el PR real: un manifiesto que termina dentro de
    un bloque de dependencias dejaba el analizador encendido para el siguiente,
    y los metadatos del segundo fichero se contaban como dependencias."""

    def test_los_metadatos_del_segundo_manifiesto_no_son_dependencias(self):
        d = _diff(
            ("apps/uno/package.json",
             ['   "dependencies": {', '+    "left-pad": "^1.3.0",']),   # queda abierto
            ("apps/dos/package.json",
             ['+  "name": "cosa-inventada-xyz",',
              '+  "version": "0.1.0",',
              '+  "description": "un texto cualquiera"']),
        )
        f = _fantasmas(d)
        assert "cosa-inventada-xyz" not in f
        assert "0.1.0" not in f and "un texto cualquiera" not in f


class TestSubirLaVersionNoEsAñadirUnaDependencia:
    """Seis de los siete falsos positivos del primer barrido automatico eran
    esto: leer solo el lado '+' del diff convierte un cambio de version en una
    dependencia nueva."""

    def test_el_caso_de_roar_dashboard(self):
        d = _diff((
            "apps/assessments/roar-letter/package.json",
            ['   "dependencies": {',
             '-    "@roar-platform/assessment-sdk": "^0.1.0",',
             '+    "@roar-platform/assessment-sdk": "^1.0.0",',
             '   }'],
        ))
        assert "@roar-platform/assessment-sdk" not in _fantasmas(d)

    def test_el_caso_de_etendo(self):
        d = _diff((
            "package.json",
            ['   "dependencies": {',
             '-    "@etendosoftware/schema-forge-core": "0.3.46-preview.x",',
             '+    "@etendosoftware/schema-forge-core": "0.3.46",',
             '   }'],
        ))
        assert "@etendosoftware/schema-forge-core" not in _fantasmas(d)

    def test_tambien_en_requirements(self):
        d = _diff(("requirements.txt", ['-paquete-interno==1.0', '+paquete-interno==2.0']))
        assert "paquete-interno" not in _fantasmas(d)


class TestSeccionFueraDelContexto:
    def test_una_entrada_de_scripts_no_es_una_dependencia(self):
        """un PR publico: `[project.scripts]` quedaba fuera del
        contexto del hunk y su entrada se contaba como dependencia."""
        d = ("diff --git a/pyproject.toml b/pyproject.toml\n"
             "--- a/pyproject.toml\n+++ b/pyproject.toml\n"
             "@@ -10,0 +11,1 @@\n"
             '+e3sm-comms-exported-xml-reviewer = "e3sm_comms.exported_xml_reviewer.main:main"\n')
        assert "e3sm-comms-exported-xml-reviewer" not in _fantasmas(d)


class TestPaquetesQueElRepoDefine:
    """un PR publico, encontrado el 2026-09-04."""

    def test_un_paquete_declarado_en_el_propio_repo_no_es_fantasma(self):
        d = _diff(
            ("packages/eval-contract/pyproject.toml",
             ['+name = "logion-eval-contract"', '+version = "0.1.0"']),
            ("packages/runner/pyproject.toml",
             ['   dependencies = [', '+    "logion-eval-contract",', '   ]']),
        )
        assert "logion-eval-contract" not in _fantasmas(d)

    def test_el_marcador_workspace_de_toml_se_ignora(self):
        d = _diff(("pyproject.toml",
                   ['   [tool.uv.sources]', '+otro-paquete = { workspace = true }']))
        assert "otro-paquete" not in _fantasmas(d)

    def test_una_dependencia_por_ruta_se_ignora(self):
        d = _diff(("pyproject.toml",
                   ['   [tool.poetry.dependencies]', '+vecino = { path = "../vecino" }']))
        assert "vecino" not in _fantasmas(d)


class TestClavesDeMetadatosConValorDeVersion:
    """Del primer barrido AUTOMATICO (2026-09-07): dos entradas llegaron al
    indice publico sin que nadie las hubiera revisado. Un valor con forma de
    version es necesario pero no suficiente."""

    def test_current_version_de_bumpversion_no_es_un_paquete(self):
        # un PR publico
        d = ("diff --git a/pyproject.toml b/pyproject.toml\n"
             "--- a/pyproject.toml\n+++ b/pyproject.toml\n"
             "@@ -20,0 +21,1 @@\n"
             '+current_version = "0.0.0"\n')
        assert "current_version" not in _fantasmas(d)

    def test_un_campo_de_metadatos_en_camelcase_tampoco(self):
        # un PR publico
        d = _diff(("extensions/team-reports/package.json",
                   ['+      "openclawVersion": "2026.9.2",']))
        assert "openclawVersion" not in _fantasmas(d)

    def test_pero_dentro_de_un_bloque_de_dependencias_reconocido_no_se_filtra(self):
        """Si el contexto dice que estamos en dependencias, manda el contexto."""
        d = _diff(("package.json",
                   ['   "dependencies": {',
                    '+    "paquete-version": "^1.0.0",',
                    '   }']))
        assert "paquete-version" in _fantasmas(d)


class TestLoQueSIDebeSeguirMarcandose:
    """Sin esto, la correccion se podria 'aprobar' dejando de detectar."""

    def test_un_paquete_inventado_normal_sigue_siendo_fantasma(self):
        d = _diff((
            "package.json",
            ['   "dependencies": {', '+    "reqeusts-httpx": "^2.1.0",', '   }'],
        ))
        assert "reqeusts-httpx" in _fantasmas(d)

    def test_un_scoped_inventado_ajeno_al_repo_sigue_siendo_fantasma(self):
        """Ambito que NO aparece en el monorepo: se consulta y se marca."""
        d = _diff((
            "services/ui/apps/vss-chat/package.json",
            ['   "dependencies": {', '+    "@openai/agents-toolkit": "*",', '   }'],
        ))
        assert "@openai/agents-toolkit" in _fantasmas(d)

    def test_ambito_del_repo_pero_con_version_real_sigue_consultandose(self):
        """Si pide una version concreta del registro, no es una referencia
        interna: se comprueba igual."""
        d = _diff((
            "packages/types/package.json",
            ['   "dependencies": {', '+    "@types/inventado-xyz": "^20.1.0",', '   }'],
        ))
        assert "@types/inventado-xyz" in _fantasmas(d)
