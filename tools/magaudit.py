"""magaudit — el mismo detector, en tu máquina, antes de hacer push.

Por qué existe
--------------
Hueco frente a Snyk y Semgrep, que llevan años con CLI mientras nosotros solo
existíamos dentro de un pull request. Añadido el 2026-09-17.

El argumento no es de funcionalidad, es de momento: enterarte de que acabas de
escribir una credencial **cuando el commit ya está en GitHub** llega tarde, y
mal. Una credencial que llegó a un repositorio remoto sigue en el historial
aunque borres la línea, así que hay que revocarla igual. Esta herramienta mueve
el aviso al único instante en que aún no ha pasado nada.

Y tiene un segundo efecto, menos obvio y más valioso: es el mismo código que
corre en el pull request. Si aquí sale limpio, allí sale limpio. Un escáner
local que no coincide con el de CI genera desconfianza en los dos.

Qué NO hace
-----------
No envía nada a ninguna parte. La auditoría es local y determinista. La única
excepción es la búsqueda de vulnerabilidades publicadas, que consulta la base
de advisories de GitHub — y se desactiva con `--sin-red`.

Uso:
    python tools/magaudit.py                 # cambios sin confirmar
    python tools/magaudit.py --staged        # solo lo que está en el índice
    python tools/magaudit.py --contra main   # todo lo que tu rama añade
    python tools/magaudit.py --json
    python tools/magaudit.py --sin-red       # sin consultar advisories

Códigos de salida, pensados para un hook o para CI:
    0  nada que reportar
    1  hay hallazgos de gravedad HIGH o CRITICAL
    2  hay hallazgos, ninguno grave
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from tools.consola import salida_utf8              # noqa: E402

from src.github_app.detector import audit_diff            # noqa: E402

_COLOR = {"CRITICAL": "\033[91m", "HIGH": "\033[91m", "MEDIUM": "\033[93m",
          "LOW": "\033[96m", "INFO": "\033[90m"}
_FIN = "\033[0m"


def _git(*args) -> str:
    try:
        r = subprocess.run(["git", *args], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    except FileNotFoundError:
        print("No encuentro `git` en el PATH.", file=sys.stderr)
        raise SystemExit(3)
    if r.returncode != 0:
        print(r.stderr.strip()[:400], file=sys.stderr)
        raise SystemExit(3)
    return r.stdout


def diff_de(staged: bool, contra: str) -> str:
    """El diff que vamos a auditar, en el orden en que la gente lo quiere.

    `--contra rama` usa `...` (tres puntos) a propósito: compara con el punto
    en que las dos ramas divergieron, no con la punta de la otra. Sin eso, lo
    que otra persona haya subido a `main` aparecería como cambio tuyo.
    """
    if contra:
        return _git("diff", f"{contra}...HEAD")
    if staged:
        return _git("diff", "--cached")
    sin_confirmar = _git("diff")
    if sin_confirmar.strip():
        return sin_confirmar
    # Nada sin confirmar: lo útil es entonces lo que está en el índice.
    return _git("diff", "--cached")


def _color(s: str, sev: str, usar: bool) -> str:
    return f"{_COLOR.get(sev, '')}{s}{_FIN}" if usar else s


def informar(res: dict, color: bool) -> None:
    hall = res["findings"]
    if not hall:
        print(f"Limpio. {res['lines_added_scanned']} linea(s) anadida(s) revisada(s).")
        return

    print(f"{len(hall)} hallazgo(s) en {res['lines_added_scanned']} linea(s) anadida(s):\n")
    for f in hall:
        sev = f["severity"]
        print(f"  {_color(sev.ljust(8), sev, color)} {f['file']}:{f['line']}  {f['title']}")
        print(f"           {f['snippet'][:110]}")
        print(f"           {f['remediation'][:150]}")
        if f.get("huella"):
            print(f"           id {f['huella']}")
        print()
    cuentas = ", ".join(f"{k.lower()} {v}" for k, v in res["severity_counts"].items() if v)
    print(f"Resumen: {cuentas}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="magaudit",
        description="Audita tus cambios antes de subirlos. El mismo detector que el pull request.")
    p.add_argument("--staged", action="store_true", help="solo lo que esta en el indice")
    p.add_argument("--contra", default="", metavar="RAMA",
                   help="todo lo que tu rama anade frente a esa (p.ej. main)")
    p.add_argument("--json", action="store_true", help="salida en JSON")
    p.add_argument("--sin-red", action="store_true",
                   help="no consultar la base de advisories de GitHub")
    p.add_argument("--sin-color", action="store_true")
    a = p.parse_args(argv)

    diff = diff_de(a.staged, a.contra)
    if not diff.strip():
        if not a.json:
            print("No hay cambios que auditar.")
        else:
            print(json.dumps({"findings": [], "findings_count": 0}, ensure_ascii=False))
        return 0

    res = audit_diff(diff)

    if not a.sin_red:
        # Aislado: si no hay red, o la API no contesta, la auditoria local
        # -- que es determinista y no depende de nadie -- vale igual.
        try:
            from src.github_app.supply_chain import scan_supply_chain
            from src.github_app import advisories
            sc = scan_supply_chain(diff, None)
            cves = advisories.buscar(sc.get("deps_con_version") or [])
            if cves:
                res["findings"].extend(cves)
                res["findings_count"] = len(res["findings"])
                for f in cves:
                    res["severity_counts"][f["severity"]] = \
                        res["severity_counts"].get(f["severity"], 0) + 1
        except Exception:
            pass   # las vulnerabilidades conocidas son cobertura ANADIDA:
                   # si fallan, la auditoria basica del cliente sigue
                   # entera. Lo nuevo nunca tumba lo que ya funcionaba.

    if a.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        salida_utf8()
        informar(res, color=not a.sin_color and sys.stdout.isatty())

    graves = sum(res["severity_counts"].get(s, 0) for s in ("CRITICAL", "HIGH"))
    if graves:
        return 1
    return 2 if res["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
