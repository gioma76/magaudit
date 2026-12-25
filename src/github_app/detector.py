"""Detector — motor de auditoria de PRs con precision de nivel producto.

Mejoras clave sobre el auditor regex ingenuo anterior:
  1. PARSEA el diff unificado: solo analiza lineas AÑADIDAS (+), con fichero y nº de linea.
  2. Supresion de FALSOS POSITIVOS: placeholders, tests, ejemplos, docs, anotaciones de tipo,
     lecturas de entorno (os.getenv) — no se marcan como secreto real.
  3. ENTROPIA (Shannon) para secretos genericos: solo alerta si el valor es de alta entropia.
  4. Vulnerabilidades de codigo REALES (eval/exec, shell=True, SQLi, deserializacion, TLS off,
     inyeccion de prompt en LLM) con CWE y remediacion especifica.
  5. Cada finding lleva: fichero, linea, snippet, severidad justificada, CWE, por-que, fix.

Sin dependencias externas (torch-free, sin binarios). Python puro.
"""

import re
import math
from dataclasses import dataclass, field, asdict
from typing import Optional


# ── Modelo de finding ────────────────────────────────────────────────────

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str           # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str           # secret | injection | crypto | deserialization | llm | config
    cwe: str                # p.ej. "CWE-798"
    file: str
    line: int
    snippet: str            # linea (redactada si contiene secreto)
    why: str                # por que es un riesgo (impacto)
    remediation: str        # como arreglarlo, concreto
    confidence: str = "high"  # high | medium (medium => candidato a revision humana)


# ── Utilidades ────────────────────────────────────────────────────────────

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_PLACEHOLDER_TOKENS = (
    "your_", "yourkey", "xxxx", "example", "changeme", "placeholder", "dummy",
    "redacted", "test", "sample", "<", "{{", "${", "os.getenv", "os.environ",
    "getenv(", "process.env", "***", "...", "todo", "fake", "n/a", "none",
)

# Ficheros donde un "secreto" es casi siempre un ejemplo (no un leak real).
_NONPROD_FILE_RE = re.compile(
    r"(^|/)(test|tests|spec|specs|examples?|fixtures?|docs?|mock|sample)s?(/|_|\.)"
    # Carpetas de prueba del mundo JS/TS, que la lista de arriba no cubria.
    r"|(^|/)(e2e|__tests__|__mocks__|cypress|playwright|testing)(/|_|\.)"
    # Y el SUFIJO, que es como se nombra una prueba en JS/TS: `algo.spec.ts`.
    # Observado el 2026-09-17 en un PR publico: un token de fixture dentro de
    # `apps/desktop/e2e/...-roster.spec.ts` se reportaba como HIGH, porque la
    # regla solo reconocia `spec` cuando era un segmento de ruta.
    r"|\.(spec|test|e2e|stories|fixture)\.[A-Za-z0-9]+$"
    r"|\.(md|rst|txt|example|sample|dist|tmpl|template)$"
    r"|\.env\.(example|sample|template|dist)$",
    re.IGNORECASE,
)


def _is_placeholder(value: str) -> bool:
    v = value.strip().strip('"\'').lower()
    if len(v) < 6:
        return True
    return any(tok in v for tok in _PLACEHOLDER_TOKENS)


# Marcadores INEQUIVOCOS de placeholder (para formatos de clave conocidos).
# A diferencia de _is_placeholder, NO descarta por substrings tipo "test"/"sample"
# que pueden aparecer dentro de una clave real de alta entropia.
_FAKE_MARKERS = ("your", "xxxx", "placeholder", "changeme", "<", "${", "...", "example_", "_example", "yourkey")


# Credenciales de ejemplo canonicas: las publican los propios proveedores en su
# documentacion, y de ahi acaban en tutoriales, fixtures y plantillas por todo
# GitHub. Marcarlas es garantia de falso positivo repetido en cada cliente.
#
# Detectado el 2026-09-09 en el primer escaneo real: nuestro propio repositorio
# devolvia dos SECRET-AWS, y las dos eran `AKIAIOSFODNN7EXAMPLE`, la clave que
# AWS usa en toda su documentacion.
#
# Se aplica incluso a las reglas `strict`, porque aqui no hay duda: no es que
# "parezca" un marcador, es que es literalmente el ejemplo del fabricante.
_EJEMPLOS_DE_DOCUMENTACION = {
    "akiaiosfodnn7example",                          # AWS, clave de acceso
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",      # AWS, clave secreta
    "akiai44qh8dhbexample",                          # AWS, segunda variante
    "aizasyd-example-key-not-real-000000000",        # Google, plantilla
}


def _es_ejemplo_de_documentacion(value: str) -> bool:
    v = value.strip().strip('"\'').lower()
    if v in _EJEMPLOS_DE_DOCUMENTACION:
        return True
    # Variantes de la clave de AWS: el formato es fijo (AKIA + 16), asi que las
    # inventadas para documentacion casi siempre meten EXAMPLE dentro.
    return v.startswith("akia") and "example" in v


def _looks_fake_secret(value: str) -> bool:
    """Para secretos de FORMATO conocido (sk-, etc.): placeholder solo si es obvio o baja entropia."""
    v = value.strip().strip('"\'')
    lv = v.lower()
    if any(m in lv for m in _FAKE_MARKERS):
        return True
    # Una clave real tiene alta entropia; un placeholder (sk-xxxxxxxx) no.
    return _shannon_entropy(v) < 3.0


def _redact(value: str) -> str:
    v = value.strip('"\'')
    if len(v) <= 8:
        return "****"
    return v[:4] + "…" + v[-2:] + f" ({len(v)} chars)"


# ── Diff parser: solo lineas AÑADIDAS, con fichero + nº de linea real ──────

@dataclass
class AddedLine:
    file: str
    line_no: int
    text: str


def parse_diff(diff: str) -> list:
    """Parsea un unified diff y devuelve solo las lineas AÑADIDAS con su ubicacion."""
    added = []
    cur_file = "?"
    new_ln = 0
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            cur_file = raw[4:].strip()
            if cur_file.startswith("b/"):
                cur_file = cur_file[2:]
            continue
        if raw.startswith("--- "):
            continue
        m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
        if m:
            new_ln = int(m.group(1))
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added.append(AddedLine(cur_file, new_ln, raw[1:]))
            new_ln += 1
        elif not raw.startswith("-"):
            new_ln += 1  # linea de contexto: avanza el contador de destino
    return added


# ── Reglas de SECRETOS (formato conocido) ──────────────────────────────────

# 5º campo `strict`: True = formato inequivoco (AWS/Stripe/privkey). El filtro de
# placeholder NO lo silencia — una AWS key con formato valido es un leak aunque diga "EXAMPLE".
_SECRET_RULES = [
    ("SECRET-AWS", "AWS Access Key ID", r"AKIA[0-9A-Z]{16}", "CWE-798", True),
    # El lookbehind es imprescindible: sin el, "sk-" casa DENTRO de palabras
    # corrientes. Medido en PRs publicos el 2026-09-04: la cadena "task-retail-..."
    # se marcaba como clave de OpenAI porque "ta|sk-|retail" contiene "sk-".
    ("SECRET-OPENAI", "OpenAI/DeepSeek API key",
     r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9\-]{20,}", "CWE-798", False),
    ("SECRET-GH-PAT", "GitHub fine-grained PAT", r"github_pat_[A-Za-z0-9_]{22,}", "CWE-798", True),
    ("SECRET-GH-CLASSIC", "GitHub classic token", r"gh[pousr]_[A-Za-z0-9]{36}", "CWE-798", True),
    ("SECRET-GOOGLE", "Google API key", r"AIza[0-9A-Za-z\-_]{35}", "CWE-798", True),
    # {10,} casaba con el marcador 'xoxb-your-token' de un README. Un token real
    # de Slack pasa de 40 caracteres. Observado en un PR publico.
    ("SECRET-SLACK", "Slack token", r"xox[baprs]-[0-9A-Za-z]{8,}-[0-9A-Za-z\-]{16,}", "CWE-798", True),
    ("SECRET-STRIPE", "Stripe secret key", r"sk_live_[0-9A-Za-z]{24,}", "CWE-798", True),
    ("SECRET-PRIVKEY", "Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "CWE-321", True),
]

# Asignacion generica: NOMBRE = "valor". Se evalua por entropia + placeholder.
_GENERIC_ASSIGN = re.compile(
    r"""(?P<key>\b\w*(?:secret|token|passwd|password|api[_-]?key|access[_-]?key|private[_-]?key)\w*)["']?\s*[:=]\s*(?P<q>["'])(?P<val>[^"']{8,})(?P=q)""",
    re.IGNORECASE,
)

# Desde el 2026-11-11 la clave puede ir entre comillas (`"client_secret": "..."`
# en un JSON no se veia). Eso alcanza tambien los mapas de validacion de
# formularios, donde el valor es una lista de reglas y no una credencial:
#   'password': 'required|min:8|confirmed'
_REGLAS_DE_VALIDACION = re.compile(r"^[a-z_]+(?::[\w,.\-]+)?(?:\|[a-z_]+(?::[\w,.\-]+)?)+$")

# Anotacion de tipo (NO es un secreto): password: str  /  api_key: Optional[str]
_TYPE_ANNOTATION = re.compile(r"^\s*\w+\s*:\s*(str|int|bytes|Optional|Any|dict|list)\b", re.IGNORECASE)

# El valor NO es un secreto, es un NOMBRE. Medido en PRs publicos el 2026-09-04:
#   RETRY_TOKEN_ENV = "PUSH_RESCUE_RETRY"
# La entropia por caracter de un nombre de variable de entorno supera el umbral,
# asi que hacia falta un filtro estructural, no estadistico.
# El "valor" no es una literal:
#   PGPASSWORD="$CENTAUR_DB_PASSWORD"   -> es una REFERENCIA a la credencial
#   token = cabecera.split("refresh_token=")[1]  -> la regex habia cruzado el
#   limite de la cadena y capturaba trozos de codigo como si fueran el secreto.
# Ambos observados en PRs publicos el 2026-09-04.
# La cabecera PEM aparece MUCHO en codigo legitimo que no contiene ninguna
# clave: documentacion del formato, y busquedas del marcador dentro de un
# fichero. Medido el 2026-09-17 sobre 6.000 ficheros de librerias publicadas,
# fueron los UNICOS 4 hallazgos del escaneo de instalacion, y los 4 falsos:
#
#   google/auth/transport/_mtls_helper.py:37   # "-----BEGIN CERTIFICATE-----",
#   ccxt/.../ecdsa/keys.py:200   string[string.index(b'-----BEGIN PRIVATE KEY-----'):]
#
# La senal que los separa de una clave de verdad es estructural y no depende
# de adivinar intencion: **una clave real nunca es una cadena cerrada que
# contiene solo la cabecera**, porque la cabecera sin cuerpo no es una clave.
# Si justo despues del marcador viene la comilla que cierra, es una referencia
# al formato. Si viene cualquier otra cosa -- el cuerpo base64, o el final de
# linea de una cadena multilinea -- se trata como clave.
# Lo que puede venir justo DESPUES de la cabecera sin que haya clave alguna:
#   ["'`]   la comilla que cierra  -> la cadena contenia solo la cabecera
#   ...     puntos suspensivos     -> se describe el formato, no se pega una clave
#   .+  .*  comodines de regex     -> se busca el marcador dentro de un fichero
#
# Una clave de verdad continua con su cuerpo base64, o con el final de linea
# de una cadena multilinea; ninguno de los dos casa aqui. Los 3 ultimos falsos
# positivos del escaneo de instalacion sobre 6.000 ficheros reales eran esto:
#     # "-----BEGIN PRIVATE KEY-----...",    (google-auth, _mtls_helper.py)
_NO_HAY_CLAVE_DETRAS = re.compile(r"""^[ \t]*(?:\\n)?(?:["'`]|\.\.\.|\.[+*])""")


def _es_solo_marcador_pem(linea: str, fin: int) -> bool:
    return bool(_NO_HAY_CLAVE_DETRAS.match(linea[fin:]))


_VALOR_NO_LITERAL = re.compile(r"^\$|\$\{|[()\[\]]")

# El valor tiene forma de OTRA COSA conocida. La entropia por caracter de una
# URL o de una URN supera cualquier umbral razonable, asi que hacia falta -- otra
# vez, como con _NAME_LIKE_VALUE -- un filtro estructural y no estadistico.
# Observado el 2026-09-17 en librerias publicadas y muy usadas:
#
#   _STS_REQUESTED_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
#   SERVICE_TOKEN_FILENAME = "/var/run/secrets/kubernetes.io/serviceaccount/token"
#   token_service_url = "https://login.microsoftonline.com/..."
#   input_tokens = "Rami Eid is studying at Stony Brook University in NY".split()
#
# Ninguna es un secreto y las cuatro llevan `token` en el nombre, que es
# exactamente lo que la regla busca. El coste de no filtrarlas lo paga el
# cliente en forma de ruido sobre codigo suyo perfectamente correcto.
_VALOR_ES_OTRA_COSA = re.compile(
    r"""^(?:
      [a-z][a-z0-9+.\-]*://          # https://  ftp://  redis://
    | urn:                           # urn:ietf:params:oauth:...
    | /[\w.\-]+(?:/[\w.\-]+)+/?      # /var/run/secrets/.../token
    | \.{1,2}/                        # ./ruta  ../ruta
    )""",
    re.IGNORECASE | re.VERBOSE)

# Prosa: un secreto no lleva espacios interiores. Una frase de ejemplo si.
_VALOR_ES_PROSA = re.compile(r"\S\s+\S.*\s+\S")

_NAME_LIKE_VALUE = re.compile(
    r"^(?:"
    r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"              # NOMBRE_DE_VARIABLE_DE_ENTORNO
    r"|[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+"     # modulo.submodulo.atributo
    # nombre-con-guiones, con un contador numerico opcional AL FINAL. Observado
    # el 2026-10-02 en un PR publico, en una prueba:
    #   const secret = "synthetic-local-webhook-relay-key-0001";
    # Solo el ultimo trozo puede ser numerico: `prod_k8f3j2l9x0q` mezcla letras
    # y cifras dentro del trozo y sigue siendo candidato a secreto.
    r"|[a-z]+(?:[-_][a-z]+)+(?:[-_][0-9]+)?"
    r")$"
)


def _es_periodico(v: str) -> bool:
    """El valor es un trozo corto repetido: `1234567890` tres veces y pico.

    Observado el 2026-10-02 en un PR publico:
        process.env.ENCRYPTION_SECRET = "12345678901234567890123456789012";
    Diez simbolos distintos dan 3,3 bits por caracter, por encima del umbral,
    asi que -- como con las URL y los nombres -- hacia falta un filtro
    estructural. Un secreto generado nunca se repite a si mismo.
    """
    n = len(v)
    return any(all(v[i] == v[i % p] for i in range(n)) for p in range(1, n // 2 + 1))


def _scan_secrets(al: AddedLine) -> list:
    out = []
    nonprod = bool(_NONPROD_FILE_RE.search(al.file))

    # 1) Formatos conocidos: alta confianza incluso fuera de prod (un sk- real es un sk- real)
    for rid, title, pat, cwe, strict in _SECRET_RULES:
        for m in re.finditer(pat, al.text):
            val = m.group(0)
            # strict=True (AWS/Stripe/privkey/GH): el formato es inequivoco -> no lo silencia
            # ningun filtro. strict=False (sk-): se filtra SOLO si parece placeholder obvio
            # o de baja entropia (no por substrings como "test" dentro de una clave real).
            if _es_ejemplo_de_documentacion(val):
                continue
            if rid == "SECRET-PRIVKEY" and _es_solo_marcador_pem(al.text, m.end()):
                continue
            if not strict and _looks_fake_secret(val):
                continue
            sev = "HIGH" if not nonprod else "MEDIUM"
            out.append(Finding(
                rule_id=rid, title=title + " hardcoded", severity=sev, category="secret",
                cwe=cwe, file=al.file, line=al.line_no, snippet=_redact_line(al.text, val),
                why="A credential committed to source control stays in the git history forever, even if "
                    "the line is later removed. Anyone with repository access can recover it.",
                remediation="Revoke this credential now, move it to an environment variable or a secret "
                            "manager, and purge the git history if it was already pushed.",
                confidence="high" if not nonprod else "medium",
            ))

    # 2) Asignacion generica: solo si alta entropia y no placeholder y no anotacion de tipo
    if not _TYPE_ANNOTATION.match(al.text):
        for m in _GENERIC_ASSIGN.finditer(al.text):
            val = m.group("val")
            if (_is_placeholder(val) or _NAME_LIKE_VALUE.match(val)
                    or _VALOR_NO_LITERAL.search(val)
                    or _VALOR_ES_OTRA_COSA.match(val)
                    or _VALOR_ES_PROSA.search(val)
                    or _REGLAS_DE_VALIDACION.match(val)
                    or _es_periodico(val)):
                continue
            ent = _shannon_entropy(val)
            if ent < 3.2:   # baja entropia => probablemente no es un secreto real
                continue
            sev = "HIGH" if not nonprod else "LOW"
            out.append(Finding(
                rule_id="SECRET-GENERIC", title=f"Possible secret in '{m.group('key')}'",
                severity=sev, category="secret", cwe="CWE-798", file=al.file, line=al.line_no,
                snippet=_redact_line(al.text, val),
                why=f"High-entropy value ({ent:.1f} bits/char) assigned to a sensitive field. "
                    "Likely a hardcoded credential.",
                remediation="If this is a real secret, revoke it and read it from an environment variable. "
                            "If it is an example, use an obvious placeholder such as YOUR_KEY_HERE.",
                confidence="medium",
            ))
    return out


def _redact_line(line: str, secret: str) -> str:
    return line.replace(secret, _redact(secret)).strip()[:160]


# ── Reglas de VULNERABILIDADES de codigo (precisas, con CWE) ───────────────

_INTERPOLACIONES = re.compile(r"\{([^{}]+)\}")
_SOLO_CONSTANTE = re.compile(r"^\s*[A-Z][A-Z0-9_]*\s*$")


def _solo_constantes_interpoladas(linea: str) -> bool:
    """Todo lo que se mete en la cadena es una CONSTANTE en mayusculas.

    Un nombre de tabla en una constante de modulo no lo controla un usuario, asi
    que no hay por donde inyectar. Es la diferencia entre `f"... {MARKER_TABLE}"`
    y `f"... {nombre_que_viene_del_formulario}"`, y marcar el primero castiga a
    quien parametriza bien el resto de la consulta -- que es exactamente lo que
    hacia el codigo donde se observo.
    """
    trozos = _INTERPOLACIONES.findall(linea)
    return bool(trozos) and all(_SOLO_CONSTANTE.match(x) for x in trozos)


# ── Anotaciones de supresion que ya existen en el codigo del cliente ──────
#
# Observado el 2026-09-17 en un PR publico:
#
#     PASSWORD = "Sup3rS3cr42"  # pragma: allowlist secret
#
# Ese `pragma` es el marcador estandar de detect-secrets. El equipo YA habia
# declarado, con la anotacion que usa el resto del ecosistema, que esa linea no
# es un secreto -- y nosotros pasabamos por encima y lo reportabamos igual.
#
# Respetarlas hace tres cosas a la vez, y por eso vale la pena:
#   1. Mata una familia entera de falsos positivos sin inventarnos heuristicas.
#   2. Un equipo que venga de otro escaner conserva su trabajo: no tiene que
#      volver a anotar nada para que dejemos de gritar.
#   3. Es una decision explicita de una persona, escrita en su repositorio y
#      revisada en un pull request. Mejor evidencia que cualquier inferencia
#      nuestra sobre si la cadena "parece" de prueba.
#
# El riesgo es real y esta acotado: quien ponga el marcador puede ocultar un
# secreto de verdad. Pero esa persona ya tiene acceso de escritura al
# repositorio, y el marcador queda en el diff para que su equipo lo vea. No
# obedecer a un marcador explicito por si acaso seria tratar al cliente como
# sospechoso en su propio codigo.
_SUPRESION_EN_LINEA = re.compile(
    r"""(?:
      pragma:\s*allowlist\s+secret     # detect-secrets
    | \bnosec\b                        # bandit
    | \bnosemgrep\b                    # semgrep
    | gitleaks:\s*allow                # gitleaks
    | trufflehog:\s*ignore             # trufflehog
    | \bNOSONAR\b                      # sonarqube
    | magaudit:\s*(?:ignore|ignorar)   # el nuestro
    )""",
    re.IGNORECASE | re.VERBOSE)


# Cuando dos reglas describen la misma debilidad sobre la misma linea,
# sobrevive la que mejor dice QUE ARREGLAR. En un Dockerfile, "las capas de
# la imagen las lee cualquiera que pueda hacer pull, usa un secret mount"
# es util; "esto parece una credencial" ya lo sabia el autor.
_MAS_ESPECIFICA = {"VULN-SQLI-FSTRING": 1, "IAC-DOCKER-SECRET-ARG": 1}

_RONDA_DE_PICKLE = re.compile(r"pickle\.loads?\s*\(\s*pickle\.dumps")

# Una cadena entre comillas de un tipo, con las del otro tipo dentro.
_CADENA = r"""(?:"[^"\n]*"|'[^'\n]*')"""


def _sql_en_fstring(q: str) -> str:
    """f-string abierta con la comilla `q` que interpola algo y tiene forma de SQL."""
    c = rf"[^{q}\n]"
    return (rf"f{q}(?={c}*\{{){c}*?(?:"
            rf"\bSELECT\b{c}*?\bFROM\b"
            r"|\bINSERT\s+INTO\b"
            rf"|\bUPDATE\b{c}*?\bSET\b"
            r"|\bDELETE\s+FROM\b"
            r"|\bDROP\s+(?:TABLE|SCHEMA|DATABASE|INDEX)\b"
            r"|\bCREATE\s+(?:TABLE|SCHEMA|INDEX)\b"
            r"|\bALTER\s+TABLE\b"
            r"|\bTRUNCATE\s+TABLE\b"
            r"|\bREINDEX\b"
            r")")

_VULN_RULES = [
    # `(?<![\w.])` separa el builtin eval()/exec() de una LLAMADA A METODO con el
    # mismo nombre. Medido en PRs publicos el 2026-09-04, `\b` marcaba como
    # CRITICO cosas como `/regex/.exec(color)` y `model.eval()`: 79 de 150
    # hallazgos venian de esta regla y practicamente ninguno era real.
    ("VULN-EVAL", "Dynamic code execution (eval/exec)", "CRITICAL", "injection", "CWE-95",
     re.compile(r"(?<![\w.])(eval|exec)\s*\(\s*(?!['\"]\s*\))"),
     "eval()/exec() on non-literal data allows arbitrary code execution when that input comes "
     "from a user.",
     "Remove eval/exec. Use ast.literal_eval for data, or an explicit function dispatch table."),

    ("VULN-SHELL", "Command injection (shell=True)", "HIGH", "injection", "CWE-78",
     # `os.system` y `os.popen` son siempre un shell. Solo se marcan cuando la
     # orden se construye: una orden fija no tiene por donde inyectarse.
     re.compile(r"subprocess\.(?:run|call|Popen|check_output)\s*\([^)]*shell\s*=\s*True"
                r"|\bos\.(?:system|popen)\s*\(\s*(?:f['\"]"
                r"|" + _CADENA + r"\s*(?:\+|%\s*[\w(]|\.\s*format\s*\()"
                r"|[A-Za-z_]\w*\s*\+)"),
     "shell=True with dynamically built arguments allows OS command injection.",
     "Use shell=False and pass arguments as a list. Never interpolate input into the command."),

    # La version anterior marcaba `execute("... %s ...", params)`, que es
    # EXACTAMENTE la forma correcta de parametrizar una consulta. Observado en
    # un PR publico el 2026-09-04. Decirle a alguien que
    # su codigo correcto es una inyeccion SQL es el peor fallo posible en un
    # producto de seguridad: ensena lo contrario de lo que debe.
    # Ahora solo se marca la construccion real de la cadena: f-string, operador
    # de formato `%`, `.format()` o concatenacion.
    ("VULN-SQLI", "Possible SQL injection (query built by concatenation)", "HIGH", "injection", "CWE-89",
     # La cadena se lee entera, con la otra comilla dentro. Hasta el 2026-11-11
     # se cortaba en la primera comilla de cualquier tipo, asi que la forma mas
     # corriente de la inyeccion --`"... name = '" + nombre + "'"`-- no se veia:
     # la comilla simple del literal SQL partia la cadena (tests/benchmark/corpus.py).
     re.compile(r"(?:execute|executemany)\s*\(\s*(?:"
                r"f['\"]"
                r"|" + _CADENA + r"\s*%\s*[\w({\[]"
                r"|" + _CADENA + r"\s*\+"
                r"|" + _CADENA + r"\s*\.\s*format\s*\("
                r"|\w+\s*\+\s*\w+"
                r")"),
     "Building SQL with f-strings or concatenation allows SQL injection.",
     "Use parameterised queries (? or %s placeholders) and pass values as parameters."),

    # Exige ESTRUCTURA de SQL, no una palabra suelta. Medido en PRs publicos el
    # 2026-09-04: `\b(UPDATE|DELETE|...)\b` marcaba como SQL injection frases en
    # ingles corriente dentro de mensajes de consola, p.ej.
    #   f"update - {perm} -> {collab.permission}"
    # El lookahead exige ademas que la cadena interpole algo, en cualquier orden.
    ("VULN-SQLI-FSTRING", "Possible SQL injection (f-string interpolation in query)", "HIGH", "injection", "CWE-89",
     # Una variante por tipo de comilla: dentro de `f"..."` puede haber comillas
     # simples, y son justo las del valor inyectado (`... c = '{valor}'`). Hasta
     # el 2026-11-11 cualquier comilla cortaba la cadena y esa forma no se veia.
     re.compile(_sql_en_fstring('"') + "|" + _sql_en_fstring("'"), re.IGNORECASE),
     "A SQL query built with an f-string and variable interpolation allows SQL injection, even "
     "when the execute() call sits on a different line.",
     "Use parameterised queries (? or %s placeholders) and pass values as parameters. Never "
     "interpolate variables inside the SQL text."),

    ("VULN-PICKLE", "Insecure deserialization (pickle/yaml.load)", "HIGH", "deserialization", "CWE-502",
     re.compile(r"\b(pickle\.loads?|yaml\.load\s*\((?![^)]*Loader))"),
     "Deserializing untrusted data with pickle or yaml.load can execute arbitrary code.",
     "Use yaml.safe_load for YAML. For untrusted data use JSON, never pickle."),

    ("VULN-TLS", "TLS verification disabled (verify=False)", "MEDIUM", "crypto", "CWE-295",
     re.compile(r"verify\s*=\s*False|ssl\._create_unverified_context"
                r"|\brejectUnauthorized\s*:\s*false\b"
                r"|\bNODE_TLS_REJECT_UNAUTHORIZED\b['\"\]]*\s*[=:]\s*['\"]?0\b"),
     "Disabling certificate verification exposes the connection to man-in-the-middle attacks.",
     "Do not disable verify. If there is a CA problem, install the correct certificate."),

    # Exige que lo interpolado PAREZCA entrada de usuario. Medido en PRs publicos
    # el 2026-09-04, la version anterior marcaba cualquier prompt construido con
    # f-string, p.ej. f"Approve the {repair_cost} repair?" — es decir, casi toda
    # aplicacion de LLM. Un aviso que salta siempre no aporta informacion.
    ("VULN-LLM-INJECT", "User input concatenated into an LLM prompt", "MEDIUM", "llm", "CWE-1427",
     re.compile(
         r"(?:prompt|messages|system_prompt|user_prompt|instructions)\s*[:=]\s*"
         r"(?:f['\"][^'\"]*\{[^}]*\b(?:user|input|request|query|body|param|message|comment|"
         r"user_text|user_content|raw)\w*\b"
         r"|.*\+\s*\w*(?:input|user|request|body|param)\w*)", re.IGNORECASE),
     "Concatenating user input directly into an LLM prompt enables prompt injection.",
     "Keep system instructions separate from user data. Validate and sanitise the input, and use "
     "guardrails before passing it to the model."),

    # ── Checks especificos de codigo-IA (diferenciador vs secret scanners genericos) ──
    # `.innerHTML` solo es un riesgo si lo asignado es DINAMICO. Medido en PRs
    # publicos el 2026-09-04: `document.body.innerHTML = ""` y
    # `panel.innerHTML = '<div>Waiting...</div>'` se marcaban como XSS HIGH.
    # Una constante literal no la controla nadie de fuera.
    ("VULN-LLM-XSS", "LLM or user output rendered as raw HTML", "HIGH", "llm", "CWE-79",
     re.compile(r"dangerouslySetInnerHTML|\bmark_safe\s*\(|\bv-html\s*="
                r"|\.innerHTML\s*=\s*(?:[A-Za-z_$][\w$.\[\]()]*"      # una variable
                r"|`(?:[^`]*\$\{|[^`]*$)"                              # plantilla interpolada
                r"|[^;\n]*\+\s*[A-Za-z_$])"                            # concatenacion
                r"|\|\s*safe\b"),
     "Rendering LLM output or user input as HTML without sanitising it allows XSS "
     "(OWASP LLM05: Improper Output Handling). Very common in AI-written applications.",
     "Sanitise the output before rendering it (DOMPurify in JS, escape/autoescape in templates). "
     "Never insert model or user output directly into the DOM."),

    # Medido el 2026-09-09 con la búsqueda de código de GitHub: ~41.000 ficheros
    # públicos con una credencial marcada con el prefijo que la mete en el
    # bundle del navegador. `VITE_OPENAI_API_KEY` solo: 27.776.
    #
    # Esto NO lo caza el secret scanning de GitHub, y es la diferencia que
    # justifica la regla: aquel busca **patrones de credencial** (`sk-…`,
    # `AKIA…`). Aquí el fallo es de **frontera**, no de patrón — el código lee
    # una variable que el framework publica al cliente, y es vulnerable aunque
    # la clave viva en un `.env` que nunca se sube.
    #
    # La lista de exclusión es tan importante como la de detección: `ANON_KEY`,
    # `PUBLISHABLE_KEY` y `CLIENT_ID` **deben** ser públicas. Marcarlas sería
    # enseñar al equipo a ignorar el aviso, que es el fallo que ya cometimos
    # con los CRÍTICOS falsos.
    ("VULN-CLIENT-SECRET", "Server-side secret exposed to the browser", "HIGH", "secret", "CWE-200",
     re.compile(
         r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_|GATSBY_|NUXT_PUBLIC_)"
         r"(?!\w*(?:ANON_KEY|PUBLISHABLE|PUBLIC_KEY|CLIENT_ID|PROJECT_ID|APP_ID|"
         r"MEASUREMENT_ID|SENDER_ID|DOMAIN|URL|ENV|VERSION|LOCALE)\b)"
         r"\w*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|API_?KEY|ACCESS_TOKEN|"
         r"AUTH_TOKEN|OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL|SENDGRID|TWILIO|"
         r"MAILGUN|ADMIN_KEY|MASTER_KEY)", re.IGNORECASE),
     "Variables prefixed NEXT_PUBLIC_/VITE_/REACT_APP_ are bundled into the browser build and are "
     "PUBLIC. A service_role key or secret placed there is exposed to every end user.",
     "Move the secret to the backend. In the client use only publishable keys (anon/publishable), "
     "never service_role or secrets."),

    ("VULN-DEBUG", "Debug mode enabled in production", "LOW", "config", "CWE-489",
     # `debug=True` como argumento de CUALQUIER llamada no es el modo depuracion
     # de un servidor web. Medido el 2026-09-17: las 11 apariciones sobre codigo
     # real eran `@cuda.jit(debug=True)` de numba, parametros por defecto
     # (`def hyp_extra(self, toktype, debug=True)`) y hasta texto dentro de una
     # cadena (`msg = ("debug=True with opt=True ...")`). Cero ciertas.
     #
     # Lo que si es la vulnerabilidad: la CONSTANTE de configuracion en mayusculas
     # al principio de una sentencia (Flask, Django), o arrancar el servidor con
     # el modo puesto. Anclar a inicio de linea excluye de paso las cadenas.
     re.compile(r"^\s*(?:[\w.]+\.)?DEBUG\s*=\s*True\b"
                r"|\.run\([^)]*\bdebug\s*=\s*True"
                r"|\bFLASK_DEBUG\s*[:=]\s*(?:True|1|\"1\")"),
     "Debug=True exposes stack traces and can allow code execution (e.g. the Werkzeug console).",
     "Disable debug in production. Control it through an environment variable."),

    # Candidata de la checklist security-review de ECC, medida el 2026-10-03:
    # 0 disparos en 298 PRs publicos recientes, y en 101 ficheros reales donde
    # aparece la configuracion es exactamente la descrita (2 FastAPI, el resto
    # Express/Fastify). Starlette 1.3.1 (cors.py:166-168) y el paquete `cors`
    # de Express devuelven el origen que pida la peticion: con credenciales,
    # cualquier web lee las respuestas como el usuario. Que sea explotable
    # depende de que la API use cookies, y el mensaje lo dice. Solo ve la forma
    # de una linea: `allow_origins` y `allow_credentials` en lineas distintas
    # no se marcan (falso negativo conocido). Descartadas en la misma medicion:
    # JWT sin verificar firma (casi todo eran lecturas legitimas de claims) y
    # cookies con httponly=False (sobre todo firmas de frameworks).
    ("VULN-CORS-CREDS", "CORS allows any origin with credentials", "MEDIUM", "config", "CWE-942",
     re.compile(r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\].*allow_credentials\s*=\s*True"
                r"|allow_credentials\s*=\s*True.*allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]"
                # Acotado a 400: `[^}]*` desde cada `{` recorria la linea entera
                # por cada llave abierta. Una linea de 20.000 `{` tardaba 6,8 s
                # (revision finecomb, 2026-11-14); un objeto de opciones real
                # cabe de sobra en 400 caracteres.
                r"|\{[^}]{0,400}\borigin\s*:\s*true\b[^}]{0,400}\bcredentials\s*:\s*true\b"
                r"|\{[^}]{0,400}\bcredentials\s*:\s*true\b[^}]{0,400}\borigin\s*:\s*true\b"),
     "With credentials allowed, a wildcard origin (FastAPI/Starlette) or `origin: true` (Express, "
     "Fastify) makes the server echo back whatever origin asks. If this API authenticates with "
     "cookies, any website can call it as the logged-in user and read the response.",
     "List the exact origins you trust. If the API authenticates only with an Authorization "
     "header, turn credentials off instead."),
]


# Codigo que el autor del PR no ha escrito: bundles, minificados, dependencias
# vendorizadas. Medido en PRs publicos el 2026-09-04: un solo PR con un build de
# Next.js dentro producia 62 hallazgos, todos de libreria minificada.
_GENERATED_FILE_RE = re.compile(
    r"(^|/)(dist|build|out|_next|node_modules|vendor|third_party|ui_dist|"
    r"site-packages|coverage|__generated__)/"
    r"|\.(min\.js|min\.css|bundle\.js|map|lock|sum)$"
    r"|(^|/)(package-lock\.json|yarn\.lock|poetry\.lock|Cargo\.lock|go\.sum)$",
    re.IGNORECASE,
)

# Una linea de comentario describe codigo, no lo ejecuta. Marcar como CRITICO el
# comentario "# no uses eval() aqui" es exactamente el error contrario al que el
# producto promete evitar.
_COMMENT_LINE_RE = re.compile(r"^\s*(#|//|/\*|\*|<!--|--\s|;|\{#)")

# Cierre de un comentario de plantilla Jinja: `{# ... #}`. Se busca al final de
# la linea, no al principio, porque la apertura suele estar lineas mas arriba.
# Observado en un PR publico.
_FIN_COMENTARIO_PLANTILLA = re.compile(r"#\}\s*$")

_MINIFIED_LINE = 400   # una linea de codigo escrita a mano no llega aqui

_BAJA_UN_NIVEL = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}

# Las reglas de CODIGO solo se aplican a ficheros que son codigo. Lista blanca,
# no lista negra: no se puede enumerar todo lo que no es codigo, y para un
# producto de seguridad equivocarse cuesta mas que callarse.
#
# Medido el 2026-09-05: un PR publico producia 581 hallazgos graves, casi todos sobre
# ficheros `.canonical` de datos de prueba de cristalografia que contienen la
# palabra eval.
#
# Las reglas de SECRETO no usan esta lista: una credencial en un .txt sigue
# siendo una credencial filtrada.
_EXT_DE_CODIGO = {
    "py", "pyw", "pyi", "js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts",
    "vue", "svelte", "rb", "erb", "php", "go", "java", "kt", "kts", "cs",
    "rs", "scala", "swift", "sh", "bash", "zsh", "sql", "html", "htm",
    "astro", "ejs", "twig", "jinja", "jinja2", "j2", "tpl", "cshtml", "razor",
    "yml", "yaml", "tf", "tfvars", "gradle", "groovy", "pl", "pm", "lua", "r",
    # Configuracion: aqui viven las variables que exponen un secreto al
    # navegador y los interruptores de depuracion.
    "ini", "cfg", "conf", "properties", "toml", "json", "xml", "env",
}
_FICHEROS_DE_CODIGO_SIN_EXT = {"dockerfile", "makefile", "rakefile", "gemfile",
                               "procfile", "justfile", "vagrantfile"}


def _es_codigo(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    if base in _FICHEROS_DE_CODIGO_SIN_EXT or base.startswith(("dockerfile", ".env")):
        return True
    return "." in base and base.rsplit(".", 1)[-1] in _EXT_DE_CODIGO

# Prosa. Una tabla de Markdown que contiene "| safe automated execution |" no es
# el filtro `|safe` de una plantilla. Observado en un PR publico.
_DOC_FILE_RE = re.compile(r"\.(?:md|markdown|rst|txt|adoc|org)$", re.IGNORECASE)

# El autor ya ha declarado que conoce el aviso y lo asume. Repetirselo en su PR
# no le informa de nada. Solo se respetan supresiones de SEGURIDAD explicitas,
# no un `# noqa` suelto (que casi siempre es por longitud de linea).
# Observado en un PR publico (`# noqa: S608`).
_SUPPRESSION_RE = re.compile(r"\bnosec\b|\bnosemgrep\b|noqa:\s*[SB]\d{3}", re.IGNORECASE)

_PY_FILE_RE = re.compile(r"\.(?:py|pyw|pyi)$", re.IGNORECASE)

# `def exec(self)` DEFINE una funcion, no la ejecuta. Observado en
# un PR publico marcado como CRITICAL.
_DEF_DE_ESE_NOMBRE = re.compile(
    r"^\s*(?:async\s+)?(?:def|function)\s+(?:eval|exec)\b", re.IGNORECASE)


# Una variable con prefijo de navegador a la que se le asigna una cadena VACIA
# no es una fuga: es justo lo contrario, la corrección de la fuga.
#
# Encontrado el 2026-09-10 en un repositorio publico:
#
#     ...(command === "build"
#       ? { "import.meta.env.VITE_OPENAI_API_KEY": '""' }
#       : {}),
#
# El comentario que lo acompaña explica que Vite incrusta los VITE_* en el
# bundle y que por eso fuerzan la clave a vacío en cada build de producción.
# Es decir: nuestro aviso le habría dicho a un equipo que tiene el fallo que
# ellos mismos identificaron, documentaron y arreglaron. Para un proveedor de
# seguridad no hay resultado peor.
#
# La regla se mantiene estrecha a propósito. Solo se calla ante la asignación
# de una cadena literalmente vacía o `undefined`/`null`, que es inequívoca.
# Cualquier otro valor sigue disparando: no se puede saber si una cadena no
# vacía es un marcador o una clave de verdad, y ante la duda hay que avisar.
_MITIGACION = re.compile(
    r"""^\w*                            # resto del identificador: la regla casa
                                        # `SECRET` dentro de `STRIPE_SECRET_KEY`,
                                        # así que aquí aún queda `_KEY`
        \s*(?:["'`]\s*)?[:=]\s*(?:      # (antes `\s*["'`]?\s*`: cuadratico con espacios)
          ['"`]\s*['"`]                 # '' o "" o ``, incluso anidadas: '""'
        | ['"`]\s*\\?['"]\s*\\?['"]\s*['"`]
        | undefined\b | null\b
        | $                             # `VAR=` sin nada detrás, en un .env
    )""",
    re.VERBOSE)


def _es_mitigacion(texto: str, fin: int) -> bool:
    """¿Lo que sigue al nombre de la variable la deja vacía?"""
    return bool(_MITIGACION.match(texto[fin:]))


# En `.env.production`, `VITE_X=` vacía la clave: es la mitigación. En
# `.env.example` todas las variables van vacías: es la plantilla que cada
# desarrollador copia y rellena, y el fallo es el NOMBRE, que le dice dónde
# poner la clave para que acabe en el navegador. Es además lo único que se
# sube al repositorio, porque el `.env` de verdad está en el .gitignore.
_PLANTILLA_DE_ENTORNO = re.compile(r"(^|/)\.env\.(example|sample|template|dist|defaults?)$", re.I)


def _es_plantilla_de_entorno(ruta: str) -> bool:
    return bool(_PLANTILLA_DE_ENTORNO.search(ruta or ""))


# Claves que el proveedor diseña para ir en el navegador y documenta como
# públicas: la de Google Maps (se restringe por dominio), el token público de
# Mapbox, la configuración web de Firebase, las «site key» de los captchas y la
# clave de solo búsqueda de Algolia. Llevan `API_KEY` en el nombre y la regla
# las marcaba (conjunto de contraste del benchmark, 2026-11-11).
_PUBLICA_POR_DISEÑO = re.compile(
    r"^\w*?(?:GOOGLE_MAPS|MAPS_API|MAPBOX|FIREBASE|RECAPTCHA|SITE_KEY|ALGOLIA_SEARCH)", re.I)

# La salida se sanea en la misma línea, con una función que existe para eso.
_SANEADO_EN_LA_LINEA = re.compile(
    r"\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitize_html|bleach\.clean|escapeHtml)\s*\(")


# ── Las mismas clases de fallo, como se escriben en JavaScript ───────────────
#
# El benchmark del 2026-11-11 (tests/benchmark/corpus.py) plantó las formas más
# corrientes de inyección en un servidor Node y no se vio ninguna: las reglas
# generales buscan `execute(`, `shell=True` y `verify=False`, que son Python.
# Reglas para React/Next.js. Aquí van, con el mismo
# identificador de regla, solo en ficheros de JavaScript o TypeScript.
_ES_JS = re.compile(r"\.(?:js|mjs|cjs|jsx|ts|mts|cts|tsx|vue|svelte|astro)$", re.I)
_VERBO_SQL = r"\b(?:SELECT\b[^`'\"\n]*?\bFROM|INSERT\s+INTO|UPDATE\b[^`'\"\n]*?\bSET|DELETE\s+FROM)\b"

_REGLAS_JS = [
    # Una plantilla con etiqueta (sql`...`, prisma.$queryRaw`...`) NO entra: la
    # etiqueta parametriza los valores. Solo la plantilla suelta, que es texto.
    ("VULN-SQLI-FSTRING", "Possible SQL injection (interpolation in a query string)", "HIGH",
     "injection", "CWE-89",
     # El verbo tiene que abrir la plantilla. Sin eso, un texto de interfaz
     # como `Please select ${n} items from ${lista}` era una inyeccion SQL
     # (conjunto de contraste del benchmark, 2026-11-11).
     re.compile(r"(?<![\w$.)\]])`(?=[^`\n]*\$\{)\s*" + _VERBO_SQL, re.IGNORECASE),
     "A SQL query built with a template literal and interpolated values allows SQL injection.",
     "Use the driver's placeholders ($1, ?) and pass the values as parameters, or a tagged "
     "template such as sql`...` that parameterises them for you."),

    ("VULN-SQLI", "Possible SQL injection (query built by concatenation)", "HIGH", "injection", "CWE-89",
     re.compile(r"\b(?:query|execute|raw|queryRawUnsafe|executeRawUnsafe)\s*\(\s*"
                r"(?:\"[^\"\n]*" + _VERBO_SQL + r"[^\"\n]*\"|'[^'\n]*" + _VERBO_SQL + r"[^'\n]*')\s*\+",
                re.IGNORECASE),
     "Building SQL by concatenating values allows SQL injection.",
     "Use the driver's placeholders ($1, ?) and pass the values as parameters."),

    # `exec` de child_process. `regex.exec(...)` no entra: lleva un punto delante.
    ("VULN-SHELL", "Command injection (shell command built from variables)", "HIGH", "injection", "CWE-78",
     re.compile(r"(?:\b(?:child_process|cp)\.|(?<![\w.$]))(?:exec|execSync)\s*\(\s*"
                r"(?:`[^`\n]*\$\{|" + _CADENA + r"\s*\+|[A-Za-z_$][\w$.]*\s*\+)"),
     "exec() runs its argument in a shell. A command built from variables allows OS command "
     "injection.",
     "Use execFile or spawn with the arguments as an array, and never build the command "
     "from input."),
]


# Un fichero `*.config.js` LEYENDO `process.env.VITE_X` corre en Node, en
# tiempo de build. No es la frontera del navegador.
#
# Encontrado el 2026-09-10 en un repositorio publico:
#
#     module.exports = {
#       openAIApiKey: process.env.VITE_OPENAI_API_KEY,
#
# Es la configuración de Transmart, una herramienta de traducción que se
# ejecuta en Node. El prefijo `VITE_` engaña: el proyecto guarda todas sus
# variables juntas, pero **leer** una variable en Node no la publica. Lo que la
# publica es que exista con un valor real y que el cliente la referencie — y
# eso no se puede saber desde esta línea.
#
# Se limita a ficheros de configuración a propósito. `const k =
# process.env.NEXT_PUBLIC_SERVICE_ROLE_KEY` dentro de `src/` SÍ es código de
# cliente y sigue disparando; y una asignación directa en un `.env`
# (`VITE_X=valor`) también, porque ahí no hay `process.env` de por medio.
_FICHERO_DE_CONFIG = re.compile(r"(^|/)[\w.-]*\.config\.(?:[cm]?[jt]s)$", re.IGNORECASE)
_LEE_DEL_ENTORNO = re.compile(r"(?:process\.env|import\.meta\.env)\s*[.\[]")


def _lectura_en_node(path: str, texto: str) -> bool:
    return bool(_FICHERO_DE_CONFIG.search(path or "")
                and _LEE_DEL_ENTORNO.search(texto))


def _dentro_de_cadena(texto: str, pos: int) -> bool:
    """¿La posicion `pos` cae dentro de un literal de cadena?

    Cuenta comillas sin escapar antes de la posicion: si son impares, estamos
    dentro. Es una heuristica de una sola linea, no un analizador lexico, pero
    resuelve el caso que importa: una expresion regular que MENCIONA eval no lo
    ejecuta. Observado en un PR publico el 2026-09-05:
        r"eval(?:uate)?\\s*\\(\\s*\\$(?P<name>[A-Za-z0-9_]+)"
    marcado como ejecucion dinamica de codigo CRITICA.
    """
    antes = texto[:pos]
    for comilla in ('"', "'"):
        n = 0
        i = 0
        while i < len(antes):
            if antes[i] == "\\":
                i += 2
                continue
            if antes[i] == comilla:
                n += 1
            i += 1
        if n % 2 == 1:
            return True
    return False


def _eval_es_real(al: "AddedLine", nombre: str) -> bool:
    """Distingue el builtin de un homonimo cualquiera.

    En JavaScript y TypeScript `exec` NO es un builtin: es
    `RegExp.prototype.exec` o un metodo que se ha escrito el propio autor.
    Observado en un PR publico, donde seis lineas de
    un ayudante `exec()` propio se marcaron como ejecucion dinamica CRITICA.
    `eval` si existe en ambos lenguajes, asi que ese no se restringe.
    """
    if _DEF_DE_ESE_NOMBRE.match(al.text):
        return False
    if nombre.lower() == "exec" and not _PY_FILE_RE.search(al.file):
        return False
    return True


def _scan_vulns(al: AddedLine) -> list:
    # Las reglas de SECRETO si se aplican a estos ficheros y lineas: una clave
    # real dentro de un bundle publicado sigue siendo una filtracion real. Lo que
    # se silencia aqui son las reglas de CODIGO, que ahi no dicen nada del autor.
    if not _es_codigo(al.file):
        return []
    if _GENERATED_FILE_RE.search(al.file) or len(al.text) > _MINIFIED_LINE:
        return []
    if _DOC_FILE_RE.search(al.file):
        return []
    if (_COMMENT_LINE_RE.match(al.text)
            or _FIN_COMENTARIO_PLANTILLA.search(al.text)
            or _SUPPRESSION_RE.search(al.text)):
        return []

    # Una f-string de SQL dentro de una prueba no es una vulnerabilidad en
    # produccion: no la alcanza ningun usuario. Se informa igual, pero no con la
    # misma gravedad, que es lo que distingue un aviso util de una alarma.
    nonprod = bool(_NONPROD_FILE_RE.search(al.file))

    out = []
    reglas = _VULN_RULES + _REGLAS_JS if _ES_JS.search(al.file) else _VULN_RULES
    for rid, title, sev, cat, cwe, rx, why, fix in reglas:
        m = rx.search(al.text)
        if m:
            if any(f.rule_id == rid for f in out):
                continue          # la regla general ya lo dijo en esta linea
            if rid == "VULN-EVAL" and (not _eval_es_real(al, m.group(1))
                                       or _dentro_de_cadena(al.text, m.start())):
                continue
            # `pickle.loads(pickle.dumps(x))` es un viaje de ida y vuelta sobre
            # datos propios: no hay entrada de un tercero, que es lo unico que
            # hace peligroso a pickle. Era el patron mas repetido del corpus del
            # 2026-09-17 (75 hallazgos de VULN-PICKLE, la mayoria de este tipo
            # en suites de pruebas de librerias muy usadas).
            if rid == "VULN-PICKLE" and _RONDA_DE_PICKLE.search(al.text):
                continue
            if rid.startswith("VULN-SQLI") and _solo_constantes_interpoladas(al.text):
                continue
            if rid == "VULN-LLM-XSS" and _SANEADO_EN_LA_LINEA.search(al.text):
                # `el.innerHTML = DOMPurify.sanitize(x)` es el arreglo que la
                # propia regla recomienda.
                continue
            if rid == "VULN-CLIENT-SECRET" and (
                    _PUBLICA_POR_DISEÑO.search(m.group(0) + al.text[m.end():m.end() + 40])
                    or (_es_mitigacion(al.text, m.end()) and not _es_plantilla_de_entorno(al.file))
                    or _lectura_en_node(al.file, al.text)):
                continue
            sev_final = _BAJA_UN_NIVEL.get(sev, sev) if nonprod else sev
            out.append(Finding(
                rule_id=rid, title=title, severity=sev_final, category=cat, cwe=cwe,
                file=al.file, line=al.line_no, snippet=al.text.strip()[:160],
                why=why + (" Observado en codigo de prueba o de ejemplo, no en la ruta "
                           "de produccion: por eso la gravedad baja un nivel." if nonprod else ""),
                remediation=fix,
                confidence="high" if (sev_final in ("CRITICAL", "HIGH") and not nonprod) else "medium",
            ))
    return out


# `{{ x | safe }}` cuando el MISMO diff muestra que `x` es una tabla que pandas
# ya ha escapado. Observado el 2026-10-02 en un PR publico:
#
#   paginated_metrics.html.j2:7   {{ table_html | safe }}
#   paginated_metrics.py          table_html = df.to_html(index=False)
#                                 table_html = _annotate_tbody_rows(table_html)
#
# `DataFrame.to_html` escapa por defecto (`escape=True`), asi que `|safe` solo
# evita escapar dos veces. Una linea sola no lo puede saber; el diff entero si.
#
# Estrecha a proposito: TODAS las asignaciones de `x` en el diff tienen que ser
# un `to_html` con el escape por defecto o una funcion aplicada a la propia `x`.
# `escape=False` y el `Styler` de pandas (que no escapa por defecto) siguen
# saltando. Si `x` llega de otro fichero que el PR no toca, no hay evidencia y
# se avisa igual.
_SAFE_SOBRE_VARIABLE = re.compile(r"\{\{\s*([A-Za-z_]\w*)\s*\|\s*safe\s*\}\}")
_ASIGNACION_PY = re.compile(r"^\s*([A-Za-z_]\w*)\s*=(?!=)\s*(.+?)\s*$")
_TO_HTML_ESCAPADO = re.compile(r"\.to_html\s*\((?![^)]*\bescape\s*=\s*False)")
_STYLER = re.compile(r"\.style\b|styler", re.IGNORECASE)
_RX_XSS = next(r[5] for r in _VULN_RULES if r[0] == "VULN-LLM-XSS")


def _html_escapado_en_el_diff(added: list) -> set:
    # `x = f(x)` solo conserva el escape si `f` es una funcion que el propio
    # diff define y por tanto se puede leer: una funcion ajena podria meter HTML
    # sin escapar (`x = add_raw_note(x)`). Estrechado el 2026-10-02; el caso de
    # skore#3270 (`_annotate_tbody_rows`) se define en el mismo PR.
    definidas = {m.group(1) for al in added if _PY_FILE_RE.search(al.file)
                 for m in [re.match(r"\s*def\s+(\w+)\s*\(", al.text)] if m}
    origenes: dict = {}
    for al in added:
        m = _ASIGNACION_PY.match(al.text) if _PY_FILE_RE.search(al.file) else None
        if not m:
            continue
        nombre, valor = m.groups()
        escapa = bool(_TO_HTML_ESCAPADO.search(valor)) and not _STYLER.search(valor)
        envoltura = re.fullmatch(rf"([\w.]+)\(\s*{nombre}\s*\)", valor)
        sobre_si_misma = bool(envoltura) and envoltura.group(1).split(".")[-1] in definidas
        origenes.setdefault(nombre, []).append((escapa, sobre_si_misma))
    return {n for n, v in origenes.items()
            if all(e or s for e, s in v) and any(e for e, _ in v)}


def _safe_sobre_html_escapado(texto: str, escapados: set) -> bool:
    """¿Lo unico que dispara VULN-LLM-XSS en la linea son `|safe` sobre HTML
    que el propio diff demuestra escapado?"""
    if not escapados:
        return False
    resto = _SAFE_SOBRE_VARIABLE.sub(
        lambda m: "" if m.group(1) in escapados else m.group(0), texto)
    return resto != texto and not _RX_XSS.search(resto)


# ── API principal ──────────────────────────────────────────────────────────

_SEV_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


def audit_diff(diff: str) -> dict:
    """Audita un unified diff y devuelve findings precisos + resumen de riesgo."""
    added = parse_diff(diff)
    findings: list = []
    revisables: list = []
    escapados = _html_escapado_en_el_diff(added)
    for al in added:
        if not al.text.strip():
            continue
        # Una linea que el equipo ya marco como revisada no se vuelve a
        # mirar -- con cualquiera de los marcadores del ecosistema, no solo
        # el nuestro. Se filtra AQUI, por donde pasan todos los hallazgos, para
        # que anadir una regla nueva no pueda saltarse el acuerdo.
        if _SUPRESION_EN_LINEA.search(al.text):
            continue
        revisables.append(al)
        findings.extend(_scan_secrets(al))
        findings.extend(f for f in _scan_vulns(al)
                        if not (f.rule_id == "VULN-LLM-XSS"
                                and _safe_sobre_html_escapado(al.text, escapados)))

    # Configuracion: Dockerfile, docker-compose, workflows, Terraform, k8s.
    # Va aparte porque necesita el diff ENTERO -- `pull_request_target` casi
    # nunca esta en el mismo hunk que el checkout al que da poder -- y porque
    # sus reglas no son de codigo: un `privileged: true` no se parece en nada a
    # un `eval`. Se le pasan solo las lineas ya filtradas, para que respete los
    # marcadores de supresion igual que todo lo demas.
    try:
        from src.github_app.iac import escanear as _escanear_iac
        for h in _escanear_iac(revisables, diff):
            findings.append(Finding(**{k: v for k, v in h.items()
                                       if k in Finding.__dataclass_fields__}))
    except Exception:
        pass        # cobertura nueva que nunca puede tumbar la auditoria vieja

    # Deduplicar por (rule, file, line) y ADEMAS por (file, line, cwe): dos
    # reglas distintas que describen la misma debilidad sobre la misma linea
    # son un solo hallazgo. Observado el 2026-09-17 en un PR publico, con
    # VULN-SQLI y VULN-SQLI-FSTRING senalando el mismo `conn.execute(f"...")`.
    # Se ordena antes por gravedad para que sobreviva la lectura mas severa.
    # Cuando dos reglas describen la misma debilidad, sobrevive la que mejor
    # dice QUE ARREGLAR. "interpolacion en f-string" es accionable;
    # "construida por concatenacion" obliga a mirar la linea para deducirlo.
    findings.sort(key=lambda f: (-_SEV_ORDER.get(f.severity, 0),
                                 -_MAS_ESPECIFICA.get(f.rule_id, 0)))
    seen, vistos_cwe = set(), set()
    uniq = []
    for f in findings:
        key = (f.rule_id, f.file, f.line)
        familia = (f.file, f.line, f.cwe)
        if key in seen or familia in vistos_cwe:
            continue
        seen.add(key)
        vistos_cwe.add(familia)
        uniq.append(f)
    uniq.sort(key=lambda f: (-_SEV_ORDER.get(f.severity, 0), f.file, f.line))

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in uniq:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    if sev_counts["CRITICAL"]:
        risk = "CRITICAL"
    elif sev_counts["HIGH"]:
        risk = "HIGH"
    elif sev_counts["MEDIUM"]:
        risk = "MEDIUM"
    elif sev_counts["LOW"]:
        risk = "LOW"
    else:
        risk = "CLEAN"

    return {
        "risk_level": risk,
        "findings": [asdict(f) for f in uniq],
        "findings_count": len(uniq),
        "severity_counts": sev_counts,
        "lines_added_scanned": len(added),
        "files_touched": sorted(set(a.file for a in added)),
    }
