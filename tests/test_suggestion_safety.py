"""Nunca sugerir un typosquat. Es el fallo más grave que puede tener esto.

Qué pasó
--------
El 2026-09-09, midiendo errores de instalación en issues públicos, el propio
producto sugirió `urlprase` como corrección de `urlparse`. Ese paquete existe:
subido en 2017, **una sola versión**, resumen «prase stuff». Es un nombre
okupado, y el detector de typosquatting lo recomendaba para instalar.

La causa era una condición en OR: se aceptaba el candidato si era viejo **o**
si era popular. Como la API pública de PyPI no da descargas, en Python la regla
se reducía a «tiene más de 180 días», y un nombre okupado desde 2017 es viejo
precisamente porque nadie lo toca.

Por qué esto es peor que un falso positivo
------------------------------------------
Un falso positivo hace perder un minuto. Una sugerencia equivocada dirige a
alguien a **instalar** algo, y lo hace con la autoridad de una herramienta de
seguridad. Si el nombre está okupado por un atacante, se lo hemos servido.

Regla aplicada: ausencia de evidencia es rechazo, no duda.
"""

import pytest

from src.github_app.supply_chain import (Dep, RegistryFact, suggest_correction,
                                         _esta_mantenido)


def _dep(nombre, eco="pypi"):
    return Dep(name=nombre, ecosystem=eco, file="requirements.txt", line=1)


def _oraculo(mapa):
    """Oráculo de prueba: devuelve el hecho declarado para cada nombre."""
    def fetch(eco, nombre):
        return mapa.get(nombre, RegistryFact(exists=False, http_status=404,
                                             endpoint="x", checked_at="hoy"))
    return fetch


VIVO = RegistryFact(exists=True, age_days=5800, releases=64, last_upload_days=40,
                    http_status=200, endpoint="x", checked_at="hoy")
OKUPA = RegistryFact(exists=True, age_days=3400, releases=1, last_upload_days=3400,
                     http_status=200, endpoint="x", checked_at="hoy")


class TestElCasoReal:
    def test_no_sugiere_urlprase_para_urlparse(self):
        """El caso exacto observado: 2017, una versión, nunca actualizado."""
        s = suggest_correction(_dep("urlparse"), _oraculo({"urlprase": OKUPA}))
        assert s is None

    def test_si_sugiere_flask_para_flaks(self):
        """El acierto que sí queremos conservar."""
        s = suggest_correction(_dep("flaks"), _oraculo({"flask": VIVO}))
        assert s is not None and s.name == "flask"


class TestQueCuentaComoMantenido:
    def test_una_sola_version_no_basta_por_muy_viejo_que_sea(self):
        assert _esta_mantenido(OKUPA) is False

    def test_anios_sin_publicar_descarta(self):
        abandonado = RegistryFact(exists=True, age_days=4000, releases=12,
                                  last_upload_days=2000)
        assert _esta_mantenido(abandonado) is False

    def test_recien_creado_descarta_aunque_tenga_versiones(self):
        nuevo = RegistryFact(exists=True, age_days=20, releases=9, last_upload_days=1)
        assert _esta_mantenido(nuevo) is False

    def test_vivo_y_mantenido_pasa(self):
        assert _esta_mantenido(VIVO) is True


class TestAusenciaDeEvidenciaEsRechazo:
    def test_sin_numero_de_versiones_no_se_sugiere(self):
        """Antes, un hecho sin `releases` pasaba solo por ser viejo."""
        incompleto = RegistryFact(exists=True, age_days=5000, releases=None,
                                  last_upload_days=10)
        assert _esta_mantenido(incompleto) is False

    def test_sin_fecha_de_ultima_subida_no_se_sugiere(self):
        incompleto = RegistryFact(exists=True, age_days=5000, releases=40,
                                  last_upload_days=None)
        assert _esta_mantenido(incompleto) is False

    def test_un_hecho_vacio_nunca_se_sugiere(self):
        assert _esta_mantenido(RegistryFact(exists=True)) is False


class TestNpmSigueJuzgandoPorAdopcion:
    def test_muchas_descargas_basta(self):
        popular = RegistryFact(exists=True, downloads=900_000, age_days=30)
        assert _esta_mantenido(popular) is True

    def test_pocas_descargas_descarta_aunque_sea_viejo(self):
        muerto = RegistryFact(exists=True, downloads=3, age_days=4000,
                              releases=50, last_upload_days=10)
        assert _esta_mantenido(muerto) is False, (
            "con descargas medidas mandan las descargas: 3 a la semana es nadie")
