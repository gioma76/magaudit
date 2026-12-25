"""advisories — vulnerabilidades ya conocidas en las dependencias que añade un PR.

Por qué, y por qué ahora
------------------------
Es el hueco mayor frente a Snyk y Semgrep, y es literalmente el negocio entero
de Snyk: decirte que la versión que acabas de añadir tiene un CVE publicado.

Encaja con lo que ya medimos, no lo contradice. La §20 del corpus estableció
que un control que depende de una base de amenazas conocidas **llega tarde**:
medido sobre 100 advisories de malware en npm, la mediana es 0 días pero el
30 % tuvo una ventana de más de un día y la peor fue de 95. Esa medición sigue
siendo cierta y sigue siendo nuestro argumento — lo que decía era que la señal
instantánea (edad, adopción, existencia) vale *más*, no que la otra no valga.

Con las dos, el cliente tiene cobertura completa:

    dependencia inexistente  → se detecta el primer segundo  (ya lo teníamos)
    dependencia recién nacida→ se detecta el primer segundo  (ya lo teníamos)
    dependencia con CVE      → se detecta cuando hay advisory (esto)

De dónde salen los datos, y por qué de ahí
-------------------------------------------
De `api.github.com/advisories`, la GitHub Advisory Database.

La decisión importante no es técnica sino de confianza: **no añade ningún host
nuevo**. La promesa comprobable de este producto es que solo habla con GitHub y
con los registros de paquetes, y que por tanto nunca puede estar probando si tu
credencial funciona — el delito del art. 197 bis CP. OSV.dev habría dado los
mismos datos y habría roto esa propiedad, que vale más que la comodidad.

Qué NO hace, deliberadamente
-----------------------------
No avisa cuando no está seguro. Si no puede leer la versión con certeza, o si
el rango del advisory usa una forma que no sabe comparar (pre-releases, epochs,
comodines raros), **se calla**. La §19 del corpus lo dejó zanjado: sugerir mal
es peor que no sugerir, porque una sugerencia dirige a alguien a actuar. Un
falso «tu dependencia es vulnerable» cuesta más que diez silencios.
"""

from __future__ import annotations

import re
import time
from typing import Optional

import requests

API = "https://api.github.com/advisories"

# El ecosistema tal y como lo nombra GitHub. El nuestro dice "pypi"/"npm".
_ECOSISTEMA = {"pypi": "pip", "npm": "npm"}

_CACHE: dict = {}
_CACHE_SEGUNDOS = 3600          # los advisories no cambian cada minuto
_MAX_CONSULTAS_POR_PR = 40      # un PR que añade 300 dependencias no nos vacía la cuota

_SEV_A_NUESTRA = {"critical": "CRITICAL", "high": "HIGH",
                  "moderate": "MEDIUM", "low": "LOW"}
_RANGO_SEV = {"critical": 4, "high": 3, "moderate": 2, "low": 1}


# ── Leer la versión de la línea, solo si es inequívoca ───────────────────

# `flask==2.0.1`, `flask == 2.0.1`, `flask===2.0.1`
_PIN_PIP = re.compile(r"^\s*[A-Za-z0-9][\w.\-]*\s*={2,3}\s*v?([0-9][\w.\-+]*)\s*(?:[;#].*)?$")
# `"flask": "2.0.1"`, `"flask": "^2.0.1"`, `"flask": "~2.0.1"`, `"flask": "=2.0.1"`
_PIN_NPM = re.compile(r'"\s*:\s*"\s*[\^~=]?\s*v?([0-9][\w.\-+]*)\s*"')
# poetry / pep621: `flask = "^2.0.1"`  ·  `"flask==2.0.1",`
_PIN_TOML = re.compile(r'^\s*[A-Za-z0-9][\w.\-]*\s*=\s*"[\^~=]?v?([0-9][\w.\-+]*)"')
_PIN_TOML_LISTA = re.compile(r'^\s*"[A-Za-z0-9][\w.\-]*\s*={2,3}\s*v?([0-9][\w.\-+]*)"')


def version_de(linea: str, ecosistema: str) -> Optional[str]:
    """La versión exacta que fija esta línea, o None si no es exacta.

    Un rango (`>=2.0`, `*`, `^` sin número) no dice qué se va a instalar, así
    que no se puede afirmar nada sobre él sin resolver el árbol de
    dependencias — que es trabajo de un gestor de paquetes, no nuestro.
    """
    if ecosistema == "npm":
        m = _PIN_NPM.search(linea)
    else:
        m = (_PIN_PIP.match(linea) or _PIN_TOML.match(linea)
             or _PIN_TOML_LISTA.match(linea))
    return m.group(1) if m else None


# ── Comparar versiones sin adivinar ──────────────────────────────────────

_NUMERICA = re.compile(r"^\d+(?:\.\d+)*$")


def _tupla(v: str) -> Optional[tuple]:
    """(1, 2, 3) a partir de "1.2.3". None si trae algo que no sabemos ordenar.

    Se descarta a propósito todo lo que lleve pre-release, build o epoch
    (`2.0.0-rc1`, `1!2.0`, `1.0.0+build`). Ordenarlos bien exige implementar
    PEP 440 y semver enteros, y hacerlo a medias produce exactamente el error
    que no nos podemos permitir: decirle a alguien que su versión es vulnerable
    cuando no lo es.
    """
    v = (v or "").strip().lstrip("vV")
    if not _NUMERICA.match(v):
        return None
    return tuple(int(x) for x in v.split("."))


def _compara(a: tuple, b: tuple) -> int:
    largo = max(len(a), len(b))
    a = a + (0,) * (largo - len(a))
    b = b + (0,) * (largo - len(b))
    return (a > b) - (a < b)


_CLAUSULA = re.compile(r"(>=|<=|>|<|=)\s*v?([0-9][\w.\-+]*)")


def en_rango(version: str, rango: str) -> Optional[bool]:
    """¿Cae `version` dentro del rango vulnerable? None = no se puede afirmar.

    Los rangos de GitHub son del tipo `< 3.1.3` o `>= 2.0, < 2.5`. Todas las
    cláusulas tienen que cumplirse, y si UNA sola no se puede comparar el
    resultado entero es None: no hay respuesta parcial que valga.
    """
    v = _tupla(version)
    if v is None or not rango:
        return None
    clausulas = _CLAUSULA.findall(rango)
    if not clausulas:
        return None
    for op, ref in clausulas:
        r = _tupla(ref)
        if r is None:
            return None
        c = _compara(v, r)
        if op == "<" and not c < 0:
            return False
        if op == "<=" and not c <= 0:
            return False
        if op == ">" and not c > 0:
            return False
        if op == ">=" and not c >= 0:
            return False
        if op == "=" and c != 0:
            return False
    return True


# ── Consultar la base de GitHub ──────────────────────────────────────────

def _consulta(nombre: str, ecosistema: str, token: Optional[str],
              ahora: Optional[float] = None) -> list:
    eco = _ECOSISTEMA.get(ecosistema)
    if not eco:
        return []
    t = ahora if ahora is not None else time.time()
    clave = (eco, nombre.lower())
    guardado = _CACHE.get(clave)
    if guardado and guardado[0] > t:
        return guardado[1]

    cab = {"Accept": "application/vnd.github+json",
           "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        cab["Authorization"] = f"Bearer {token}"
    try:
        r = requests.get(API, headers=cab, timeout=10,
                         params={"ecosystem": eco, "affects": nombre,
                                 "per_page": 30})
        datos = r.json() if r.status_code == 200 else []
        if not isinstance(datos, list):
            datos = []
    except Exception:
        # Sin respuesta no se afirma nada. NO se cachea el fallo: cachear un
        # "no hay vulnerabilidades" que en realidad era "no pude preguntar"
        # convierte una caida de red en un falso negativo de una hora.
        return []

    _CACHE[clave] = (t + _CACHE_SEGUNDOS, datos)
    return datos


def olvidar_cache() -> None:
    _CACHE.clear()


def _parche(trozo: dict) -> Optional[str]:
    # La API devuelve `first_patched_version` unas veces como objeto
    # {"identifier": "3.1.3"} y otras como la cadena "3.1.3". Asumir una
    # sola forma reventaba con AttributeError -- y este codigo corre
    # dentro del camino que publica el comentario de un cliente.
    fpv = trozo.get("first_patched_version")
    if isinstance(fpv, dict):
        return fpv.get("identifier")
    return fpv or None


def _afecta(aviso: dict, nombre: str, version: str) -> Optional[dict]:
    """El trozo del aviso que afecta a ESTE paquete en ESTA version."""
    for v in aviso.get("vulnerabilities") or []:
        paquete = (v.get("package") or {}).get("name") or ""
        if paquete.lower() != nombre.lower():
            continue
        if en_rango(version, v.get("vulnerable_version_range") or "") is True:
            return v
    return None


def buscar(deps: list, token: Optional[str] = None, limite: int = _MAX_CONSULTAS_POR_PR) -> list:
    """Hallazgos para las dependencias añadidas cuya version esta fijada.

    `deps` son objetos con `.name`, `.ecosystem`, `.file`, `.line` y, anadido
    por el llamante, `.raw` con la linea tal cual venia en el diff.
    """
    fuera, consultadas = [], 0
    for d in deps:
        if consultadas >= limite:
            break
        version = version_de(getattr(d, "raw", "") or "", d.ecosystem)
        if not version:
            continue                 # un rango no dice que se instalara
        consultadas += 1
        # Un hallazgo por dependencia, con el aviso MAS GRAVE. Hasta el
        # 2026-09-30 se tomaba el primero que devolvia la API, que los ordena
        # por fecha, no por gravedad: sobre PyJWT 2.13.0 habia 11 avisos que
        # la afectaban, uno CRITICAL, y el informe decia MEDIUM -- el check
        # salia neutral en vez de rojo. Lo destapo pasar nuestro detector por
        # nuestro propio requirements.txt y compararlo con Dependabot.
        avisos = _consulta(d.name, d.ecosystem, token)
        afectan = [(aviso, trozo) for aviso in avisos
                   for trozo in [_afecta(aviso, d.name, version)] if trozo]
        # Rangos que no sabemos comparar (pre-releases, epochs): no se afirma
        # nada sobre ellos, pero tampoco se esconde que existen.
        dudosos = sum(1 for aviso in avisos for v in aviso.get("vulnerabilities") or []
                      if ((v.get("package") or {}).get("name") or "").lower() == d.name.lower()
                      and en_rango(version, v.get("vulnerable_version_range") or "") is None)
        if afectan:
            aviso, trozo = max(afectan, key=lambda at: _RANGO_SEV.get(
                (at[0].get("severity") or "").lower(), 0))
            otros = len(afectan) - 1
            # La version a la que subir es la que cierra TODOS los avisos que
            # afectan, no solo el mas grave: con PyJWT, subir al parche del
            # CRITICAL (2.14.0) dejaba otro abierto. Si alguno no tiene parche
            # o no se sabe ordenar, no se afirma que haya una que los cierre.
            parches = [_parche(t) for _, t in afectan]
            if all(p and _tupla(p) for p in parches):
                parche = max(parches, key=_tupla)
            elif otros == 0:
                parche = parches[0]
            else:
                parche = None
            ident = aviso.get("cve_id") or aviso.get("ghsa_id") or "advisory"
            fuera.append({
                "rule_id": "SUPPLY-CVE",
                "title": f"{d.name} {version} has a published vulnerability ({ident})",
                "severity": _SEV_A_NUESTRA.get((aviso.get("severity") or "").lower(), "MEDIUM"),
                "category": "dependency",
                "cwe": "CWE-1395",
                "file": d.file,
                "line": d.line,
                "snippet": f"{d.name}=={version}",
                "why": ((aviso.get("summary") or "A published advisory affects this version.")[:300]
                        + f" Affected: {trozo.get('vulnerable_version_range')}."
                        + (f" {otros} more published advisor{'y' if otros == 1 else 'ies'} "
                           f"also affect{'s' if otros == 1 else ''} this version."
                           if otros else "")
                        + (f" {dudosos} other advisor{'y' if dudosos == 1 else 'ies'} for "
                           f"{d.name} use{'s' if dudosos == 1 else ''} a version range we cannot "
                           f"compare exactly and {'was' if dudosos == 1 else 'were'} not checked."
                           if dudosos else "")),
                "remediation": (f"Upgrade {d.name} to {parche} or later."
                                if parche else
                                f"No patched version is published yet for {d.name}. "
                                f"Check the advisory before shipping."
                                if otros == 0 else
                                f"{len(afectan)} advisories affect {d.name} {version} and not all "
                                f"of them publish a fix we can compare. Check each one before "
                                f"choosing a version."),
                "confidence": "high",
                "evidence": {
                    "endpoint": f"GET /advisories?ecosystem={_ECOSISTEMA.get(d.ecosystem)}"
                                f"&affects={d.name}",
                    "http_status": 200,
                    "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "advisory": aviso.get("html_url") or aviso.get("ghsa_id"),
                    "advisories_affecting": len(afectan),
                },
            })
    return fuera
