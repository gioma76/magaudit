"""Dos clases de ataque a GitHub Actions tomadas del skill de auditoria de
Cloudflare (github.com/cloudflare/security-audit-skill, MIT,
SUPPLY-CHAIN-AND-RELEASE.md: «Cache, artifact, and workspace trust mixing»).

POR QUE EXISTE
--------------
El motor cubria las tres clases principales de esa lista (pull_request_target
con checkout del PR, inyeccion en `run:`, acciones sin fijar) y no estas dos,
que se pueden comprobar sin IA:

1. Un workflow `workflow_run` corre con los secretos del repositorio y descarga
   los artefactos de la ejecucion que lo disparo, que puede ser la de un pull
   request de un desconocido. Lo que haga con ese contenido corre con permisos.
2. En un workflow `pull_request_target` que hace checkout del codigo del pull
   request, ese codigo puede escribir en la cache que luego restaura un
   workflow con permisos (envenenamiento de cache).

Lo que NO debe saltar importa tanto como lo que si: una descarga de artefactos
del propio workflow, una cache en un workflow normal de pull_request, o una
cache detras de una aprobacion (`environment:`).
"""
from tests.test_iac import _reglas

ARTEFACTO = "IAC-ACTIONS-WORKFLOW-RUN-ARTIFACT"
CACHE = "IAC-ACTIONS-CACHE-POISONING"
WF = ".github/workflows/publicar.yml"


class TestArtefactosDeLaEjecucionQueDisparo:
    PELIGROSO = (
        "on:",
        "  workflow_run:",
        "    workflows: [CI]",
        "    types: [completed]",
        "jobs:",
        "  comentar:",
        "    steps:",
        "      - uses: actions/download-artifact@v4",
        "        with:",
        "          run-id: ${{ github.event.workflow_run.id }}",
        "          github-token: ${{ secrets.GITHUB_TOKEN }}",
    )

    def test_salta_con_workflow_run_y_descarga_de_la_ejecucion_que_disparo(self):
        assert ARTEFACTO in _reglas(WF, *self.PELIGROSO)

    def test_tambien_con_la_accion_de_terceros_mas_usada(self):
        lineas = self.PELIGROSO[:7] + (
            "      - uses: dawidd6/action-download-artifact@v6",
            "        with:",
            "          run_id: ${{ github.event.workflow_run.id }}",
        )
        assert ARTEFACTO in _reglas(WF, *lineas)

    def test_no_salta_sin_el_disparador_workflow_run(self):
        """Descargar artefactos del propio workflow es lo normal."""
        lineas = ("on:", "  push:") + self.PELIGROSO[4:]
        assert ARTEFACTO not in _reglas(WF, *lineas)

    def test_no_salta_fuera_de_un_workflow(self):
        assert ARTEFACTO not in _reglas("docs/ejemplo.yml", *self.PELIGROSO)


class TestCacheEnvenenableDesdeUnPullRequest:
    PELIGROSO = (
        "on:",
        "  pull_request_target:",
        "jobs:",
        "  build:",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "        with:",
        "          ref: ${{ github.event.pull_request.head.sha }}",
        "      - uses: actions/cache@v4",
        "        with:",
        "          path: ~/.npm",
        "          key: npm-${{ hashFiles('package-lock.json') }}",
    )

    def test_salta_con_pr_target_checkout_del_pr_y_cache(self):
        assert CACHE in _reglas(WF, *self.PELIGROSO)

    def test_tambien_con_la_cache_de_setup_node(self):
        lineas = self.PELIGROSO[:8] + (
            "      - uses: actions/setup-node@v4",
            "        with:",
            "          cache: npm",
        )
        assert CACHE in _reglas(WF, *lineas)

    def test_no_salta_con_el_disparador_normal_pull_request(self):
        lineas = ("on:", "  pull_request:") + self.PELIGROSO[2:]
        assert CACHE not in _reglas(WF, *lineas)

    def test_no_salta_si_no_se_ejecuta_codigo_del_pull_request(self):
        """Sin checkout de la rama del PR, el desconocido no escribe en la cache."""
        lineas = self.PELIGROSO[:6] + self.PELIGROSO[8:]
        assert CACHE not in _reglas(WF, *lineas)

    def test_no_salta_detras_de_una_aprobacion(self):
        lineas = self.PELIGROSO[:4] + ("    environment: external-prs",) + self.PELIGROSO[4:]
        assert CACHE not in _reglas(WF, *lineas)
