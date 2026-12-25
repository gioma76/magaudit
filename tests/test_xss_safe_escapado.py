"""`{{ x | safe }}` solo se calla con pruebas de escape que el diff permita leer.

La excepcion del 2026-10-02 (skore#3270) aceptaba `x = f(x)` para cualquier
`f`. Una funcion que el PR no muestra puede meter HTML sin escapar, asi que
ahora `f` tiene que estar definida en el propio diff. Este fichero no cuenta
como correccion de un falso positivo: comprueba que un riesgo real sigue
avisando, y por eso no vive en test_detector_false_positives.py.
"""

from src.github_app.detector import audit_diff


def _diff(*ficheros) -> str:
    partes = []
    for ruta, lineas in ficheros:
        partes.append(f"diff --git a/{ruta} b/{ruta}\n--- /dev/null\n+++ b/{ruta}\n"
                      f"@@ -0,0 +1,{len(lineas)} @@\n" + "".join(f"+{l}\n" for l in lineas))
    return "".join(partes)


def _xss(*ficheros) -> list:
    return [f for f in audit_diff(_diff(*ficheros))["findings"] if f["rule_id"] == "VULN-LLM-XSS"]


_PLANTILLA = ("app/templates/tabla.html.j2", ["<div>{{ table_html | safe }}</div>"])


def test_una_funcion_ajena_sobre_html_escapado_sigue_saltando():
    assert _xss(_PLANTILLA, ("app/vista.py", [
        "table_html = df.to_html(index=False)",
        "table_html = add_raw_note(table_html)",
    ])), "add_raw_note no esta en el diff: no hay prueba de que conserve el escape"


def test_una_funcion_definida_en_el_mismo_diff_no_salta():
    assert _xss(_PLANTILLA, ("app/vista.py", [
        "table_html = df.to_html(index=False)",
        "table_html = _marcar_filas(table_html)",
        "def _marcar_filas(table_html: str) -> str:",
    ])) == []
