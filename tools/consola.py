"""consola — la salida de texto, en un solo sitio.

POR QUE EXISTE
==============
El 2026-09-23, la primera pasada de `revisar_codigo.py` encontró 42
incumplimientos del contrato y **34 eran el mismo bloque de cuatro líneas
copiado**: el apaño para que la consola de Windows no reviente al imprimir una
tilde.

La regla decía «un error que se traga lleva su explicación al lado» y tenía
razón, pero el arreglo no era escribir el mismo comentario catorce veces: era
que ese apaño existiera **una vez**. Un idiom repetido catorce veces no es un
idiom, es una función que nadie ha escrito todavía.

QUE HACE
--------
`salida_utf8()` pone la salida estándar en UTF-8 y se traga el fallo a
propósito: en una consola que no lo admite, imprimir con acentos rotos es
infinitamente mejor que no imprimir nada. Es el único sitio del repositorio
donde ese error se ignora, y aquí queda dicho por qué.
"""

from __future__ import annotations

import sys


def salida_utf8() -> None:
    """La consola de Windows habla cp1252 y revienta con una tilde.

    Se traga el fallo porque no hay nada que hacer con él: si la consola no
    admite UTF-8, el programa tiene que seguir e imprimir como pueda. Perder
    la salida entera por un acento sería el peor de los dos resultados.
    """
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass   # consola que no admite reconfigurar: se imprime como se pueda
