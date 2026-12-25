"""Secretos al otro lado de la frontera del navegador.

Por qué esta regla es la que más justifica el producto
------------------------------------------------------
Medido el 2026-09-09 con la búsqueda de código de GitHub, solo en ficheros
públicos:

    VITE_OPENAI_API_KEY                     27.776
    NEXT_PUBLIC_OPENAI_API_KEY               7.888
    NEXT_PUBLIC_STRIPE_SECRET_KEY            2.712
    NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY    2.680

El secret scanning de GitHub **no lo caza**, y esa es la diferencia entera: él
busca patrones de credencial (`sk-…`, `AKIA…`); aquí el fallo es de frontera. El
código es vulnerable aunque la clave viva en un `.env` que nunca se sube, porque
el framework publica al navegador todo lo que lleve ese prefijo.

La mitad difícil: no marcar lo que SÍ debe ser público
------------------------------------------------------
`NEXT_PUBLIC_SUPABASE_ANON_KEY` y `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY` están
diseñadas para el cliente. Marcarlas enseñaría al equipo a ignorar el aviso, que
es exactamente el fallo de los 79 CRÍTICOS falsos.
"""

import pytest

from src.github_app.detector import audit_diff


def _reglas(path, linea):
    d = (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
         f"@@ -1,0 +1,1 @@\n+{linea}\n")
    return {f["rule_id"] for f in audit_diff(d)["findings"]}


class TestLoQueNuncaDebeLlegarAlNavegador:
    @pytest.mark.parametrize("linea", [
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=algo",
        "VITE_OPENAI_API_KEY=algo",
        "NEXT_PUBLIC_STRIPE_SECRET_KEY=algo",
        "REACT_APP_SENDGRID_API_KEY=algo",
        "EXPO_PUBLIC_ANTHROPIC_API_KEY=algo",
        "NUXT_PUBLIC_ADMIN_KEY=algo",
    ])
    def test_en_un_fichero_de_entorno(self, linea):
        assert "VULN-CLIENT-SECRET" in _reglas(".env.local", linea)

    @pytest.mark.parametrize("linea", [
        "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;",
        "const k = import.meta.env.VITE_ANTHROPIC_API_KEY;",
        "const c = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY });",
    ])
    def test_y_tambien_cuando_solo_lo_lee_el_codigo(self, linea):
        """La forma más común: la clave vive en un .env que no se sube, y el
        código sigue publicándola en el bundle."""
        assert "VULN-CLIENT-SECRET" in _reglas("src/app.ts", linea)


class TestLoQueDebeSerPublicoYNoSeMarca:
    @pytest.mark.parametrize("linea", [
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=algo",
        "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=algo",
        "NEXT_PUBLIC_FIREBASE_PROJECT_ID=algo",
        "NEXT_PUBLIC_FIREBASE_MEASUREMENT_ID=algo",
        "NEXT_PUBLIC_GOOGLE_CLIENT_ID=algo",
        "VITE_API_URL=https://api.ejemplo.com",
        "NEXT_PUBLIC_APP_VERSION=1.2.0",
    ])
    def test_no_se_marca_lo_disenado_para_el_cliente(self, linea):
        assert "VULN-CLIENT-SECRET" not in _reglas(".env", linea), (
            "marcar una clave pública por diseño enseña a ignorar el aviso")

    def test_una_variable_sin_prefijo_publico_no_es_este_fallo(self):
        """`SUPABASE_SERVICE_ROLE_KEY` sin prefijo se queda en el servidor.
        Puede ser otro problema, pero no éste."""
        assert "VULN-CLIENT-SECRET" not in _reglas("src/server.ts",
                                                   "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;")


class TestSeveridadYUbicacion:
    def test_es_grave_en_codigo_de_produccion(self):
        d = (".env.production", "NEXT_PUBLIC_OPENAI_API_KEY=algo")
        f = [x for x in audit_diff(
            f"diff --git a/{d[0]} b/{d[0]}\n--- a/{d[0]}\n+++ b/{d[0]}\n"
            f"@@ -1,0 +1,1 @@\n+{d[1]}\n")["findings"]
            if x["rule_id"] == "VULN-CLIENT-SECRET"]
        assert f and f[0]["severity"] == "HIGH"
