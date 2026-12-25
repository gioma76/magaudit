"""CORS que deja a cualquier web hablar con la API como el usuario.

De donde sale
-------------
Candidata de la checklist `security-review` de ECC (2026-10-03). Antes de
entrar se midio: 0 disparos en 298 PRs publicos recientes, y en los 101
ficheros reales donde aparece, la configuracion era exactamente la descrita.

Por que es un fallo y no un estilo
----------------------------------
Un navegador no acepta `Access-Control-Allow-Origin: *` con credenciales, asi
que los frameworks hacen otra cosa: Starlette (cors.py:166-168 en la 1.3.1) y
el paquete `cors` de Express con `origin: true` DEVUELVEN el origen que pida la
peticion. Con cookies de sesion, cualquier web lee las respuestas del usuario.

Lo que no se marca: origenes explicitos, comodin sin credenciales, y `origin:
'*'` con credenciales (ahi el propio navegador bloquea la respuesta).
"""

import pytest

from src.github_app.detector import audit_diff


def _reglas(path, linea):
    d = (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
         f"@@ -1,0 +1,1 @@\n+{linea}\n")
    return {f["rule_id"] for f in audit_diff(d)["findings"]}


@pytest.mark.parametrize("path,linea", [
    # lineas reales de la medicion del 2026-10-03
    ("api.py", 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, '
               'allow_methods=["*"], allow_headers=["*"])'),
    ("app.py", '    allow_origins=["*"], allow_credentials=True,'),
    ("app.py", "app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=['*'])"),
    ("app.js", "app.use(cors({ origin: true, credentials: true }));"),
    ("index.js", "await app.register(cors, { origin: true, credentials: true });"),
    ("server.js", "corsOptions = { origin: true, credentials: true };"),
    ("app.js", "app.use(require('cors')({allowedHeaders: 'Authorization, Content-Type', "
               "origin: true, credentials: true}));"),
    ("server.ts", "app.use(cors({ credentials: true, methods: ['GET'], origin: true }));"),
])
def test_cualquier_origen_con_credenciales_avisa(path, linea):
    assert "VULN-CORS-CREDS" in _reglas(path, linea)


@pytest.mark.parametrize("path,linea", [
    ("api.py", 'app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], '
               'allow_credentials=True)'),
    ("api.py", 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)'),
    ("api.py", 'app.add_middleware(CORSMiddleware, allow_origins=["*"])'),
    ("app.js", "app.use(cors({ origin: 'https://app.example.com', credentials: true }));"),
    ("app.js", "app.use(cors({ origin: true }));"),
    ("app.js", "app.use(cors({ origin: '*', credentials: true }));"),
    ("app.js", "app.use(cors({ origin: true, credentials: false }));"),
    # dos objetos distintos en la misma linea no son una configuracion
    ("app.js", "f({ origin: true }, { credentials: true });"),
])
def test_lo_acotado_o_sin_credenciales_no_avisa(path, linea):
    assert "VULN-CORS-CREDS" not in _reglas(path, linea)


def test_la_severidad_es_media_y_el_mensaje_condiciona_a_cookies():
    """Que sea explotable depende de que la API autentique con cookies: un
    HIGH sin esa condicion seria exagerar, que es lo que este producto mide."""
    d = ("diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1,0 +1,1 @@\n"
         "+app.use(cors({ origin: true, credentials: true }));\n")
    f = next(x for x in audit_diff(d)["findings"] if x["rule_id"] == "VULN-CORS-CREDS")
    assert f["severity"] == "MEDIUM"
    assert "cookies" in (f.get("description") or f.get("message") or str(f))
