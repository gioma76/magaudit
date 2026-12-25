"""Infraestructura como codigo: Dockerfile, workflows, Terraform, Kubernetes.

Por que existe
--------------
Hueco frente a Snyk y Semgrep, cerrado el 2026-09-17. El sesgo que corrige es
conocido: un fallo en un Dockerfile o en un workflow no parece "codigo", asi que
lo revisa menos gente y con menos cuidado -- y es donde vive el fallo que
expone el clúster entero.

Igual que en `test_advisories`, la mitad de las pruebas comprueban SILENCIOS.
Estrenar cobertura nueva justo despues de una auditoria dedicada a cerrar
falsos positivos seria la peor forma de volver a abrir la puerta al ruido.
"""

import pytest

from src.github_app.detector import audit_diff
from src.github_app.iac import clase_de_fichero


def _diff(path, *lineas):
    cuerpo = "".join(f"+{l}\n" for l in lineas)
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,0 +1,{len(lineas)} @@\n{cuerpo}")


def _reglas(path, *lineas):
    return {f["rule_id"] for f in audit_diff(_diff(path, *lineas))["findings"]}


class TestSaberQueFicheroEsCual:

    @pytest.mark.parametrize("ruta,clase", [
        (".github/workflows/ci.yml", "workflow"),
        (".github/workflows/deploy.yaml", "workflow"),
        ("Dockerfile", "dockerfile"),
        ("docker/Dockerfile.prod", "dockerfile"),
        ("docker-compose.yml", "compose"),
        ("docker-compose.override.yaml", "compose"),
        ("infra/main.tf", "terraform"),
        ("k8s/deployment.yaml", "k8s"),
        ("src/app.py", None),
        ("README.md", None),
    ])
    def test_clasifica(self, ruta, clase):
        assert clase_de_fichero(ruta) == clase

    def test_un_workflow_gana_a_ser_un_yaml_cualquiera(self):
        """`.github/workflows/x.yml` tambien casa con la regla generica de k8s.
        Tiene que ganar la clasificacion mas especifica o se aplicarian las
        reglas equivocadas."""
        assert clase_de_fichero(".github/workflows/x.yml") == "workflow"


class TestElFalloMasCaroDeGitHub:
    """`pull_request_target` + checkout de la rama del PR ejecuta codigo de un
    desconocido con TUS secretos y permisos de escritura. Cualquiera que pueda
    abrir un pull request se los lleva."""

    PELIGROSO = (
        "on:",
        "  pull_request_target:",
        "jobs:",
        "  build:",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "        with:",
        "          ref: ${{ github.event.pull_request.head.sha }}",
    )

    def test_dispara_con_la_combinacion_peligrosa(self):
        assert "IAC-ACTIONS-PR-TARGET" in _reglas(".github/workflows/ci.yml", *self.PELIGROSO)

    def test_es_CRITICAL_porque_entrega_los_secretos(self):
        hall = audit_diff(_diff(".github/workflows/ci.yml", *self.PELIGROSO))["findings"]
        f = [x for x in hall if x["rule_id"] == "IAC-ACTIONS-PR-TARGET"][0]
        assert f["severity"] == "CRITICAL"

    def test_con_el_disparador_normal_NO_dispara(self):
        """Hacer checkout de la rama del PR con `pull_request` es correcto y lo
        hace todo el mundo. Avisar ahi seria ruido sobre la practica estandar."""
        seguro = tuple(l.replace("pull_request_target", "pull_request") for l in self.PELIGROSO)
        assert "IAC-ACTIONS-PR-TARGET" not in _reglas(".github/workflows/ci.yml", *seguro)

    def test_pull_request_target_sin_checkout_del_PR_no_dispara(self):
        assert "IAC-ACTIONS-PR-TARGET" not in _reglas(
            ".github/workflows/ci.yml",
            "on:", "  pull_request_target:", "jobs:", "  build:",
            "    steps:", "      - uses: actions/checkout@v4")


class TestInyeccionDePlantillaEnUnScript:
    """`${{ github.event.issue.title }}` se sustituye ANTES de que exista el
    shell: un titulo con comillas y un `;` ejecuta lo que quiera."""

    @pytest.mark.parametrize("linea", [
        '      - run: echo "${{ github.event.issue.title }}"',
        '      - run: echo "${{ github.event.pull_request.title }}"',
        '      - run: git checkout ${{ github.event.pull_request.head.ref }}',
        '      - run: echo "${{ github.event.comment.body }}"',
        '      - run: echo "${{ github.event.head_commit.message }}"',
    ])
    def test_dispara_con_lo_que_controla_un_desconocido(self, linea):
        assert "IAC-ACTIONS-INJECTION" in _reglas(".github/workflows/ci.yml", linea)

    @pytest.mark.parametrize("linea", [
        '      - run: echo "${{ github.repository }}"',
        '      - run: echo "${{ github.sha }}"',
        '      - run: echo "${{ secrets.TOKEN }}"',
        '      - run: echo "${{ github.event.pull_request.number }}"',
        '      - run: echo "$TITULO"',
    ])
    def test_no_dispara_con_lo_que_controla_GitHub(self, linea):
        """El numero de un PR o el nombre del repositorio no los escribe un
        atacante. Marcar toda interpolacion seria ruido en cada workflow."""
        assert "IAC-ACTIONS-INJECTION" not in _reglas(".github/workflows/ci.yml", linea)


class TestAccionesSinFijar:

    @pytest.mark.parametrize("linea", [
        "      - uses: tercero/accion@main",
        "      - uses: tercero/accion@master",
        "      - uses: alguien/deploy@v3",
    ])
    def test_una_referencia_movil_dispara(self, linea):
        assert "IAC-ACTIONS-UNPINNED" in _reglas(".github/workflows/ci.yml", linea)

    @pytest.mark.parametrize("linea", [
        "      - uses: tercero/accion@8f4b7c2e1a9d6f3b5c8e2a7d4f1b9c6e3a8d5f2b",
        "      - uses: actions/checkout@v4",
        "      - uses: docker/build-push-action@v5",
    ])
    def test_un_sha_o_una_accion_oficial_no_disparan(self, linea):
        """Las de `actions/` y `docker/` las publica quien ya controla la
        plataforma: exigir SHA ahi es ceremonia sin riesgo evitado."""
        assert "IAC-ACTIONS-UNPINNED" not in _reglas(".github/workflows/ci.yml", linea)


class TestDockerYContenedores:

    def test_privilegiado(self):
        assert "IAC-DOCKER-PRIVILEGED" in _reglas("docker-compose.yml", "    privileged: true")

    def test_red_del_anfitrion(self):
        assert "IAC-DOCKER-HOSTNET" in _reglas("docker-compose.yml", "    network_mode: host")
        assert "IAC-DOCKER-HOSTNET" in _reglas("k8s/pod.yaml", "  hostNetwork: true")

    def test_script_remoto_directo_al_shell(self):
        assert "IAC-DOCKER-CURL-PIPE" in _reglas(
            "Dockerfile", "RUN curl -sSL https://ejemplo.com/install.sh | sh")

    def test_descargar_sin_ejecutar_no_dispara(self):
        assert "IAC-DOCKER-CURL-PIPE" not in _reglas(
            "Dockerfile", "RUN curl -sSL -o /tmp/install.sh https://ejemplo.com/install.sh")

    def test_credencial_horneada_en_la_imagen(self):
        """Un aviso, no dos: `SECRET-GENERIC` describe la misma debilidad
        (CWE-798) sobre la misma linea y la deduplicacion los une. Sobrevive el
        de Dockerfile porque su consejo es el util: las capas de la imagen las
        lee cualquiera que pueda hacer pull, y la solucion es un secret mount."""
        reglas = _reglas("Dockerfile", 'ENV API_KEY="hQ7bZp2LxV9nR4mKdT8wYcF3gJ6sA1eU"')
        assert "IAC-DOCKER-SECRET-ARG" in reglas
        assert "SECRET-GENERIC" not in reglas

    @pytest.mark.parametrize("linea", [
        "ARG API_KEY",                      # declarada sin valor: es lo correcto
        "ENV API_KEY=$API_KEY_BUILD",       # referencia, no literal
        "ENV NODE_ENV=production",          # no es una credencial
    ])
    def test_lo_correcto_no_dispara(self, linea):
        assert "IAC-DOCKER-SECRET-ARG" not in _reglas("Dockerfile", linea)

    def test_correr_como_root_en_kubernetes(self):
        assert "IAC-K8S-ROOT" in _reglas("k8s/deploy.yaml", "    runAsUser: 0")
        assert "IAC-K8S-ROOT" not in _reglas("k8s/deploy.yaml", "    runAsUser: 1000")


class TestRedAbiertaAInternet:

    def test_ingress_abierto(self):
        assert "IAC-OPEN-INGRESS" in _reglas(
            "infra/main.tf", '  cidr_blocks = ["0.0.0.0/0"]')

    def test_un_rango_acotado_no_dispara(self):
        assert "IAC-OPEN-INGRESS" not in _reglas(
            "infra/main.tf", '  cidr_blocks = ["10.0.0.0/16"]')


class TestLaCoberturaNuevaNoRompeLaVieja:

    def test_el_codigo_de_aplicacion_no_pasa_por_las_reglas_de_iac(self):
        assert not [r for r in _reglas("src/app.py", "privileged: true")
                    if r.startswith("IAC-")]

    def test_una_linea_ya_marcada_por_el_equipo_se_respeta_tambien_aqui(self):
        """El acuerdo de los marcadores de supresion vale para TODA regla, no
        solo para las que existian cuando se escribio."""
        assert _reglas("docker-compose.yml", "    privileged: true  # nosec") == set()

    def test_un_fichero_de_configuracion_sin_nada_raro_sale_limpio(self):
        assert _reglas(".github/workflows/ci.yml",
                       "name: ci", "on:", "  push:", "jobs:", "  test:",
                       "    runs-on: ubuntu-latest", "    steps:",
                       "      - uses: actions/checkout@v4",
                       "      - run: pytest") == set()


class TestQuienYaPusoLaMitigacionNoRecibeUnaAcusacion:
    """Medido el 2026-09-18 sobre 15 workflows publicos que esta regla marcaba
    como CRITICAL: **7 usaban `environment:`**, la mitigacion que documenta
    GitHub. Un 47 % de acusaciones falsas, varias en proyectos conocidos.

    Se descubrio midiendo si habia canal para abrir pull requests de
    contribucion, ANTES de abrir ninguno. Haberlos abierto habria sido decirle
    a siete proyectos conocidos que tienen un fallo critico que no tienen —
    exactamente el «sugerir mal es peor que no sugerir» de la §19, en publico y
    contra terceros.
    """

    # Reproducido del flujo de CI de un proyecto publico
    MITIGADO = (
        "on:",
        "    pull_request_target:",
        "jobs:",
        "    core-tests:",
        "        with:",
        "            environment: >-",
        "                ${{ github.event_name == 'pull_request_target'",
        "                    && github.event.pull_request.head.repo.full_name != github.repository",
        "                    && 'cloud-tests' || '' }}",
        "            ref: ${{ github.event.pull_request.head.sha || '' }}",
    )

    def test_con_environment_no_dispara(self):
        assert "IAC-ACTIONS-PR-TARGET" not in _reglas(
            ".github/workflows/ci.yml", *self.MITIGADO)

    def test_sin_environment_sigue_disparando(self):
        sin = tuple(l for l in self.MITIGADO if "environment" not in l
                    and "cloud-tests" not in l and "head.repo.full_name" not in l
                    and "github.event_name" not in l)
        assert "IAC-ACTIONS-PR-TARGET" in _reglas(".github/workflows/ci.yml", *sin)

    def test_el_arreglo_propuesto_menciona_la_mitigacion(self):
        sin = tuple(l for l in self.MITIGADO if "environment" not in l
                    and "cloud-tests" not in l and "head.repo.full_name" not in l
                    and "github.event_name" not in l)
        hall = audit_diff(_diff(".github/workflows/ci.yml", *sin))["findings"]
        f = [x for x in hall if x["rule_id"] == "IAC-ACTIONS-PR-TARGET"][0]
        assert "environment:" in f["remediation"], \
            "si existe una mitigacion documentada, hay que nombrarla"

    # Patron de un workflow publico medido el 2026-10-02 (no se nombra: es
    # explotable). Declara el riesgo y ejecuta el codigo del PR con un token que
    # puede escribir en el repositorio.
    DECLARA_Y_EJECUTA = (
        "on:", "  pull_request_target:", "    types: [opened, synchronize, reopened]",
        "permissions:", "  contents: write", "  pull-requests: write",
        "jobs:", "  tests:", "    steps:",
        "      - uses: actions/checkout@v7",
        "        with:",
        "          repository: ${{ github.event.pull_request.head.repo.full_name || github.repository }}",
        "          ref: ${{ github.event.pull_request.head.sha || github.ref }}",
        "          allow-unsafe-pr-checkout: true",
        "      - name: Build",
        "        run: dotnet build Lab2/Lab2.sln")

    def test_declarar_el_riesgo_y_ejecutar_el_codigo_del_pr_salta(self):
        assert "IAC-ACTIONS-PR-TARGET" in _reglas(".github/workflows/ci.yml", *self.DECLARA_Y_EJECUTA)

    def test_declarar_y_ejecutar_desde_un_checkout_de_confianza_no_salta(self):
        """El patron de cpprefjp/site (check.yml): el codigo del PR se lee como
        dato y lo que se ejecuta sale de `.trusted`, un checkout de master."""
        assert "IAC-ACTIONS-PR-TARGET" not in _reglas(
            ".github/workflows/check.yml",
            "on: [push, pull_request_target, workflow_dispatch]", "jobs:", "  check:", "    steps:",
            "    - uses: actions/checkout@v7",
            "      with:",
            "        repository: ${{ github.event.pull_request.head.repo.full_name }}",
            "        ref: ${{ github.event_name == 'pull_request_target' && github.event.pull_request.head.ref || github.ref }}",
            "        allow-unsafe-pr-checkout: true",
            "    - uses: actions/checkout@v7",
            "      with:",
            "        ref: ${{ github.event_name == 'pull_request_target' && 'master' || github.ref }}",
            "        path: .trusted",
            "    - name: check",
            "      run: python3 .trusted/.github/workflows/script/check.py")

    def test_una_declaracion_explicita_tambien_se_respeta(self):
        """cpprefjp/site pone `allow-unsafe-pr-checkout: true` y ejecuta los
        scripts desde un segundo checkout de confianza llamado `.trusted`.
        Nuestra regla no sabe distinguir «corre codigo ajeno» de «lee datos
        ajenos y corre codigo propio», y esa distincion es la vulnerabilidad
        entera. Ante alguien que lo declara, callamos."""
        assert "IAC-ACTIONS-PR-TARGET" not in _reglas(
            ".github/workflows/check.yml",
            "on:", "  pull_request_target:", "jobs:", "  b:", "    steps:",
            "    - uses: actions/checkout@v7",
            "      with:",
            "        ref: ${{ github.event.pull_request.head.sha }}",
            "        allow-unsafe-pr-checkout: true")
