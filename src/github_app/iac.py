"""iac — la configuración también es código, y es donde pasan las cosas caras.

Por qué existe
--------------
Hueco frente a Snyk y a Semgrep, que llevan años mirando IaC mientras nosotros
solo mirábamos el código de aplicación. Añadido el 2026-09-17.

El sesgo que corrige es conocido: un fallo en un Dockerfile o en un workflow no
parece «código», así que lo revisa menos gente y con menos cuidado — y sin
embargo es donde vive el fallo que expone el clúster entero.

La regla que más nos importa
-----------------------------
`pull_request_target` combinado con hacer checkout del código del pull request.

Es el fallo más caro que puede tener un repositorio en GitHub y casi nadie lo
mira: ese disparador ejecuta el workflow **con los secretos del repositorio y
permisos de escritura**, y si además haces checkout de la rama de quien abrió
el PR, estás ejecutando código de un desconocido con tus credenciales dentro.
Cualquiera que pueda abrir un pull request se lleva tus secretos.

Y la segunda: la inyección de plantilla en `run:`. `${{ github.event.issue.title }}`
dentro de un `run:` se sustituye **antes** de que exista el shell, así que un
título de issue que contenga comillas y un `;` ejecuta lo que quiera. Es una
clase de fallo que GitHub documenta y que aparece constantemente.

Disciplina heredada de las 29 lecciones
----------------------------------------
Cada regla exige una señal estructural, no una palabra suelta. Después de pasar
una auditoría entera cerrando falsos positivos, la peor forma de estrenar
cobertura nueva sería volver a abrir la puerta al ruido.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

# ── Qué fichero es qué ───────────────────────────────────────────────────

_ES_DOCKERFILE = re.compile(r"(^|/)(Dockerfile|Containerfile)([.\w-]*)$", re.I)
_ES_COMPOSE = re.compile(r"(^|/)docker-compose[\w.-]*\.ya?ml$", re.I)
_ES_WORKFLOW = re.compile(r"(^|/)\.github/workflows/[\w.-]+\.ya?ml$", re.I)
_ES_TERRAFORM = re.compile(r"\.tf$", re.I)
_ES_K8S = re.compile(r"\.ya?ml$", re.I)


def clase_de_fichero(ruta: str) -> Optional[str]:
    if _ES_WORKFLOW.search(ruta):
        return "workflow"
    if _ES_DOCKERFILE.search(ruta):
        return "dockerfile"
    if _ES_COMPOSE.search(ruta):
        return "compose"
    if _ES_TERRAFORM.search(ruta):
        return "terraform"
    if _ES_K8S.search(ruta):
        return "k8s"
    return None


@dataclass
class ReglaIaC:
    rule_id: str
    title: str
    severity: str
    cwe: str
    patron: re.Pattern
    why: str
    fix: str
    clases: tuple


# Una variable de entorno cuyo valor es la expresión entera, y nada más:
# `TITLE: ${{ github.event.pull_request.title }}` bajo `env:`. Es el arreglo
# que la regla de inyección recomienda; avisar ahí era decirle a quien lo hizo
# bien que lo hizo mal (benchmark del 2026-11-11).
_ES_VARIABLE_DE_ENTORNO = re.compile(r"^\s*[A-Z_][A-Z0-9_]*\s*:\s*\$\{\{[^}]*\}\}\s*$")

REGLAS = [
    # ── GitHub Actions ───────────────────────────────────────────────────
    ReglaIaC(
        "IAC-ACTIONS-PR-TARGET",
        "pull_request_target with checkout of untrusted code",
        "CRITICAL", "CWE-94",
        re.compile(r"^\s*ref:\s*\$\{\{\s*github\.event\.pull_request\.head"),
        "This workflow checks out the pull request's own branch. Combined with the "
        "pull_request_target trigger, it runs a stranger's code with your repository "
        "secrets and write permissions: anyone who opens a pull request can take them.",
        "Use the `pull_request` trigger instead; or keep `pull_request_target` and gate the "
        "job behind an `environment:` that requires approval for forks, which is what "
        "GitHub documents; or check out the base branch and never run build scripts, "
        "install steps or tests from the contributor's code.",
        ("workflow",)),

    ReglaIaC(
        "IAC-ACTIONS-INJECTION",
        "Untrusted input interpolated into a shell command",
        "HIGH", "CWE-94",
        re.compile(r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|"
                   r"pull_request\.title|pull_request\.body|comment\.body|"
                   r"review\.body|head_commit\.message|"
                   r"pull_request\.head\.ref)\s*\}\}"),
        "GitHub substitutes this value into the script before a shell exists, so a title "
        "or branch name containing quotes and a semicolon runs as a command on your runner.",
        "Pass it through `env:` and reference it as \"$VARNAME\" inside the script. The "
        "shell then treats it as data, never as code.",
        ("workflow",)),

    ReglaIaC(
        "IAC-ACTIONS-UNPINNED",
        "Third-party action pinned to a moving reference",
        "MEDIUM", "CWE-829",
        re.compile(r"^\s*(?:-\s*)?uses:\s*(?!actions/|github/|docker/)"
                   r"[\w.-]+/[\w.-]+@(?:main|master|v?\d+(?:\.\d+)*)\s*$"),
        "This action is pinned to a tag or branch, which the author can move at any time. "
        "Whoever controls that repository controls what runs in your pipeline, with your "
        "secrets, retroactively.",
        "Pin it to a full commit SHA: `uses: owner/action@<40-char sha>`. Dependabot can "
        "still keep it up to date.",
        ("workflow",)),

    # Las dos siguientes vienen del skill de auditoria de Cloudflare
    # (github.com/cloudflare/security-audit-skill, MIT, «Cache, artifact, and
    # workspace trust mixing»). Solo saltan con su disparador en el diff: ver
    # `escanear` y tests/test_iac_cloudflare.py.
    ReglaIaC(
        "IAC-ACTIONS-WORKFLOW-RUN-ARTIFACT",
        "workflow_run downloads artifacts from the run that triggered it",
        "MEDIUM", "CWE-829",
        re.compile(r"^\s*run[-_]id:\s*\$\{\{\s*github\.event\.workflow_run\.id\s*\}\}"),
        "A `workflow_run` workflow runs with your repository's secrets, and the run that "
        "triggered it can be a stranger's pull request. Whatever this step downloads was "
        "written by that pull request: if a later step executes it, or trusts a value in it "
        "(a PR number, a path, a command), the stranger acts with your permissions.",
        "Treat the artifact as untrusted data: unpack it outside the workspace, never run "
        "anything from it, and validate every value you read (a PR number must be digits). "
        "If you only need test results, keep that job free of secrets and write permissions.",
        ("workflow",)),

    ReglaIaC(
        "IAC-ACTIONS-CACHE-POISONING",
        "Cache written by pull request code in a pull_request_target workflow",
        "MEDIUM", "CWE-349",
        re.compile(r"^\s*(?:-\s*)?(?:uses:\s*actions/cache(?:/save)?@|cache:\s*[\"']?"
                   r"(?:npm|yarn|pnpm|pip|pipenv|poetry|gradle|maven|sbt)\b)"),
        "This workflow runs the pull request's own code under pull_request_target and uses "
        "a cache. That code can write the cache, and a later workflow with secrets on your "
        "default branch can restore it: a stranger's files end up in your trusted build.",
        "Do not save caches from jobs that run pull request code. Run untrusted code under "
        "the `pull_request` trigger, or restore-only (`actions/cache/restore`) here, and gate "
        "the job behind an `environment:` that requires approval for forks.",
        ("workflow",)),

    # ── Docker ───────────────────────────────────────────────────────────
    ReglaIaC(
        "IAC-DOCKER-PRIVILEGED",
        "Container runs privileged",
        "HIGH", "CWE-250",
        re.compile(r"^\s*(?:-\s*)?privileged:\s*[\"']?true", re.I),
        "A privileged container can access every device on the host and escape to it. "
        "It removes the isolation that is the reason for running a container at all.",
        "Remove `privileged: true` and grant only the specific capabilities you need "
        "with `cap_add`.",
        ("compose", "k8s")),

    ReglaIaC(
        "IAC-DOCKER-HOSTNET",
        "Container shares the host network",
        "MEDIUM", "CWE-668",
        re.compile(r"^\s*(?:-\s*)?(?:hostNetwork:\s*[\"']?true|network_mode:\s*[\"']?host)", re.I),
        "The container sees and can bind every interface of the host, including services "
        "that were only meant to listen on localhost.",
        "Publish the specific ports you need instead of sharing the host network.",
        ("compose", "k8s")),

    ReglaIaC(
        "IAC-DOCKER-CURL-PIPE",
        "Remote script piped straight into a shell",
        "HIGH", "CWE-494",
        re.compile(r"(?:curl|wget)\s[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b"),
        "Whatever that URL returns at build time is executed with no signature check and "
        "no pinned version, so the build is only as trustworthy as that server is today.",
        "Download to a file, verify a checksum you pinned, and only then run it.",
        ("dockerfile", "compose", "workflow")),

    ReglaIaC(
        "IAC-DOCKER-SECRET-ARG",
        "Credential baked into the image",
        "HIGH", "CWE-798",
        re.compile(r"^\s*(?:ENV|ARG)\s+\w*(?:SECRET|TOKEN|PASSWORD|API_?KEY|"
                   r"ACCESS_KEY)\w*\s*[= ]\s*[\"']?(?![\s\"']*$)"
                   r"(?!\$)[^\s\"']{8,}", re.I),
        "Every layer of an image is readable by anyone who can pull it, and the value "
        "stays in the history even if a later layer removes it.",
        "Pass it at run time as an environment variable, or use BuildKit secret mounts "
        "(`RUN --mount=type=secret`).",
        ("dockerfile",)),

    # ── Red abierta ──────────────────────────────────────────────────────
    ReglaIaC(
        "IAC-OPEN-INGRESS",
        "Port open to the entire internet",
        "HIGH", "CWE-284",
        re.compile(r"cidr_blocks\s*=\s*\[[^\]]*[\"']0\.0\.0\.0/0[\"']"),
        "This security group rule accepts connections from any address on the internet. "
        "For an administrative port that is the whole attack surface in one line.",
        "Restrict the range to your VPC, your VPN or a bastion host. If it genuinely has "
        "to be public, say so in a comment so the next reader knows it was deliberate.",
        ("terraform",)),

    ReglaIaC(
        "IAC-K8S-ROOT",
        "Container asked to run as root",
        "MEDIUM", "CWE-250",
        re.compile(r"^\s*runAsUser:\s*0\s*$|^\s*runAsNonRoot:\s*false\s*$"),
        "If the process is compromised it already holds root inside the container, which "
        "is the starting point of most container escapes.",
        "Run as an unprivileged user: `runAsNonRoot: true` and a `runAsUser` above 0.",
        ("k8s",)),
]


# ── Contexto: `pull_request_target` manda sobre todo lo demas ────────────

# Se busca sobre el diff CRUDO, donde cada linea lleva su `+`/`-`/espacio
# delante, y con MULTILINE: sin las dos cosas el ancla `^` solo casaba con el
# principio del texto entero, y la regla mas grave de todas no disparaba nunca.
# Encontrado probandola contra un workflow de verdad, no leyendo el codigo.
_PR_TARGET = re.compile(
    r"^[+ ]?\s*(?:-\s*)?pull_request_target\s*:?\s*$"
    r"|^[+ ]?\s*on:.*pull_request_target",
    re.MULTILINE)


# `environment:` es la mitigacion que documenta GitHub para `pull_request_target`:
# un job con environment exige aprobacion humana antes de ejecutarse, asi que el
# codigo de quien abrio el pull request no corre solo. Medido el 2026-09-18
# sobre 15 workflows publicos que la regla marcaba como CRITICAL, **7 la usaban**
# — un 47 % de acusaciones falsas, varias en proyectos conocidos.
#
# Se busca en el diff entero, igual que `pull_request_target`, porque el
# environment vive en la cabecera del job y el checkout varias lineas mas abajo.
_ENVIRONMENT = re.compile(r"^[+ ]?\s*environment:", re.MULTILINE)

# Disparador `workflow_run`, como clave del bloque `on:` o en la misma linea.
_WORKFLOW_RUN = re.compile(r"^[+ ]?\s*workflow_run\s*:|^[+ ]?\s*on:.*\bworkflow_run\b",
                           re.MULTILINE)
# Checkout de la rama del pull request (el mismo patron que la regla PR-TARGET).
_CHECKOUT_DEL_PR = re.compile(r"^[+ ]?\s*ref:\s*\$\{\{\s*github\.event\.pull_request\.head",
                              re.MULTILINE)

# `allow-unsafe-pr-checkout: true` es una declaracion explicita: quien la
# escribe sabe exactamente lo que hace y lo ha decidido. Observado el
# 2026-09-18 en cpprefjp/site, que ademas hace el checkout ajeno como DATO y
# ejecuta los scripts desde un segundo checkout de confianza que llaman
# `.trusted`. Es el patron correcto, y nuestra regla no sabe distinguir «corre
# codigo ajeno» de «lee datos ajenos y corre codigo propio»: esa distincion es
# la vulnerabilidad entera. Ante una declaracion explicita, callamos.
#
# Corregido el 2026-10-02: declarar no es mitigar. `actions/checkout` v7 obliga
# a escribir esa linea precisamente para reconocer el riesgo, y en una muestra
# de 30 workflows publicos aparecio uno que la declaraba y ejecutaba
# `dotnet build` sobre el codigo del PR con `contents: write`: cualquiera que
# abra un PR puede escribir en el repositorio, y la regla callaba. Ahora la
# declaracion solo silencia si no se ejecuta nada, o si lo que se ejecuta sale
# de un checkout de confianza (cuyo `ref` no es la rama del PR) en su propia
# carpeta, como el `.trusted` de cpprefjp.
_SABE_LO_QUE_HACE = re.compile(r"allow-unsafe-pr-checkout", re.IGNORECASE)
# `(?:-\s*)?` y no `-?\s*`: dos `\s*` seguidos con un opcional en medio son
# cuadraticos con una linea de espacios (revision finecomb, 2026-11-14).
_EJECUTA = re.compile(r"^[+ ]?\s*(?:-\s*)?run:", re.MULTILINE)


def _checkouts(texto: str) -> list:
    """[(ref, path)] de cada paso `actions/checkout` del workflow."""
    lineas = [re.sub(r"^[+ ]", "", l) for l in texto.splitlines()]
    pasos = []
    for i, l in enumerate(lineas):
        if "actions/checkout" not in l:
            continue
        ref = path = ""
        for siguiente in lineas[i + 1:i + 15]:
            if re.match(r"^\s*-\s", siguiente):
                break                         # empieza el paso siguiente
            m = re.match(r"^\s*(ref|path):\s*(.+?)\s*$", siguiente)
            if m:
                if m.group(1) == "ref":
                    ref = m.group(2)
                else:
                    path = m.group(2).strip("'\"").strip("/")
        pasos.append((ref, path))
    return pasos


def _declaracion_justificada(texto: str) -> bool:
    """`allow-unsafe-pr-checkout` y, ademas, nada del PR llega a ejecutarse."""
    if not _SABE_LO_QUE_HACE.search(texto or ""):
        return False
    if not _EJECUTA.search(texto):
        return True                           # el codigo ajeno solo se lee
    de_confianza = [p for ref, p in _checkouts(texto) if p and "head" not in ref.lower()]
    sin_checkouts = "\n".join(l for l in texto.splitlines() if "path:" not in l)
    return any(re.search(r"(?<![\w-])" + re.escape(p) + "/", sin_checkouts) for p in de_confianza)


def escanear(lineas_anadidas, diff_completo: str = "") -> list:
    """Hallazgos de configuración sobre las líneas añadidas del diff.

    `lineas_anadidas` son objetos con `.file`, `.line_no` y `.text`, los mismos
    que usa el detector: reusar su forma evita mantener dos ideas de qué es una
    línea añadida.
    """
    # `pull_request_target` casi siempre está fuera del hunk que toca el
    # checkout, así que se busca en el diff ENTERO. Es la única regla que mira
    # más allá de su línea, y lo hace porque sin ese contexto la más grave de
    # todas no se puede ver.
    hay_pr_target = bool(_PR_TARGET.search(diff_completo or ""))
    # Si el workflow exige aprobacion de un environment, el codigo del
    # desconocido no se ejecuta sin que una persona lo apruebe. Preferimos no
    # avisar a acusar en falso: quien ya puso la mitigacion no necesita que le
    # digamos que no la tiene.
    if (_ENVIRONMENT.search(diff_completo or "")
            or _declaracion_justificada(diff_completo or "")):
        hay_pr_target = False

    # Para las dos reglas tomadas de Cloudflare: su disparador, en el diff entero.
    hay_workflow_run = bool(_WORKFLOW_RUN.search(diff_completo or ""))
    # La cache solo es envenenable si ademas se ejecuta el codigo del PR.
    cache_envenenable = hay_pr_target and bool(_CHECKOUT_DEL_PR.search(diff_completo or ""))

    fuera = []
    for al in lineas_anadidas:
        clase = clase_de_fichero(al.file)
        if not clase:
            continue
        for r in REGLAS:
            if clase not in r.clases:
                continue
            if r.rule_id == "IAC-ACTIONS-PR-TARGET" and not hay_pr_target:
                # Hacer checkout de la rama del PR con el disparador normal
                # `pull_request` es lo correcto y lo hace todo el mundo. Sin el
                # disparador peligroso no hay nada que avisar.
                continue
            if r.rule_id == "IAC-ACTIONS-WORKFLOW-RUN-ARTIFACT" and not hay_workflow_run:
                continue
            if r.rule_id == "IAC-ACTIONS-CACHE-POISONING" and not cache_envenenable:
                continue
            if not r.patron.search(al.text):
                continue
            if r.rule_id == "IAC-ACTIONS-INJECTION" and _ES_VARIABLE_DE_ENTORNO.match(al.text):
                continue
            fuera.append({
                "rule_id": r.rule_id,
                "title": r.title,
                "severity": r.severity,
                "category": "config",
                "cwe": r.cwe,
                "file": al.file,
                "line": al.line_no,
                "snippet": al.text.strip()[:160],
                "why": r.why,
                "remediation": r.fix,
                "confidence": "high" if r.severity in ("CRITICAL", "HIGH") else "medium",
            })
            break        # una línea, un problema de configuración
    return fuera
