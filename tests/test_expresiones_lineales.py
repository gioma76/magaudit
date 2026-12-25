"""Ninguna expresion regular del motor puede ser cuadratica con una linea larga.

POR QUE EXISTE
--------------
El motor aplica sus expresiones a lineas que escribe quien abre el pull
request, y una linea de un fichero minificado mide decenas de miles de
caracteres. La revision finecomb del 2026-11-14 midio las 92 expresiones del
motor contra lineas patologicas de 20.000 caracteres y cuatro eran
cuadraticas: la regla de CORS tardaba 6,8 s, la de mitigacion de secretos
1,6 s y las de `run:` y `uses:` de los workflows 1,0 y 0,5 s. Con una linea de
200.000 caracteres, un solo pull request ocupaba el servicio minutos.

La guarda recorre TODAS las expresiones de los modulos del motor, no una lista:
una regla nueva queda cubierta sin tocar esta prueba. Mide el crecimiento, no
un tiempo absoluto, para no depender de la maquina: con una linea cuatro veces
mas larga, lo lineal tarda unas cuatro veces mas y lo cuadratico dieciseis.
"""
import re
import time
import types

import pytest

from src.github_app import advisories, detector, iac, supply_chain


def _expresiones() -> dict:
    encontradas = {}

    def recoger(obj, nombre, profundidad=0):
        if profundidad > 4 or isinstance(obj, (types.ModuleType, types.FunctionType, type)):
            return
        if isinstance(obj, re.Pattern):
            encontradas[nombre] = obj
        elif isinstance(obj, dict):
            for k, v in obj.items():
                recoger(v, f"{nombre}[{k!r}]"[:100], profundidad + 1)
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                recoger(v, f"{nombre}[{i}]", profundidad + 1)
        elif hasattr(obj, "__dict__") and not callable(obj) and profundidad < 3:
            for k, v in vars(obj).items():
                recoger(v, f"{nombre}.{k}", profundidad + 1)

    for modulo in (detector, iac, supply_chain, advisories):
        for k, v in vars(modulo).items():
            if not k.startswith("__"):
                recoger(v, f"{modulo.__name__.rsplit('.', 1)[-1]}.{k}")
    return encontradas


# Cada generador produce una linea patologica de n caracteres.
_LINEAS = {
    "espacios": lambda n: " " * n + "x",
    "llaves": lambda n: "{" * n,
    "letras": lambda n: "a" * n + "!",
    "igual": lambda n: "a=" * (n // 2),
    "comillas": lambda n: "\"" * n,
    "puntos": lambda n: "x" * 30 + "." * n,
    "clave": lambda n: "key=" + "A" * n + "@",
    "guiones": lambda n: "- " * (n // 2),
}


def _tiempo(patron: re.Pattern, linea: str) -> float:
    entrada = linea.encode() if isinstance(patron.pattern, bytes) else linea
    t = time.perf_counter()
    patron.search(entrada)
    return time.perf_counter() - t


def test_hay_expresiones_que_medir():
    assert len(_expresiones()) > 50, "la guarda no esta encontrando las reglas del motor"


@pytest.mark.parametrize("nombre_linea", sorted(_LINEAS))
def test_ninguna_expresion_crece_mas_que_lineal(nombre_linea):
    hacer = _LINEAS[nombre_linea]
    corta, larga = hacer(5_000), hacer(20_000)
    cuadraticas = []
    for nombre, patron in _expresiones().items():
        t_larga = _tiempo(patron, larga)
        if t_larga < 0.05:              # rapida de sobra: no hace falta mirar la curva
            continue
        t_corta = max(_tiempo(patron, corta), 1e-4)
        if t_larga / t_corta > 9:       # x4 de longitud: lineal ~x4, cuadratica ~x16
            cuadraticas.append(f"{nombre}: {t_corta:.3f}s -> {t_larga:.3f}s")
    assert not cuadraticas, "expresiones cuadraticas con lineas de «%s»:\n  %s" % (
        nombre_linea, "\n  ".join(cuadraticas))
