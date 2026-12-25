"""Ledger — registro historico, local y opcional, de nombres de paquete inexistentes.

Apagado por defecto; se activa con LEDGER_ENABLED=1. Guarda solo nombres de paquete en un
fichero SQLite de esta maquina: nunca codigo ni diffs, y nunca se envia a ninguna parte.
Sirve para avisar cuando un nombre que no existia aparece registrado despues.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

DATA_DIR = Path(os.getenv("MSAI_DATA_DIR",
                          Path(__file__).parent.parent.parent / "billing_data"))
DB_PATH = DATA_DIR / "ledger.db"

# Un nombre visto muchas veces y por varias organizaciones deja de ser un despiste
# tipografico y pasa a ser una alucinacion sistematica: exactamente lo que un
# atacante puede predecir y registrar.
SYSTEMATIC_MIN_SIGHTINGS = 3
SYSTEMATIC_MIN_ORGS = 2


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _org_hash(org: str) -> str:
    """Hash truncado: permite contar organizaciones distintas sin identificarlas."""
    return hashlib.sha256((org or "").encode()).hexdigest()[:12]


def _conn(db_path: Optional[Path] = None) -> sqlite3.Connection:
    p = Path(db_path) if db_path else DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(p))
    c.row_factory = sqlite3.Row
    return c


def init_db(db_path: Optional[Path] = None) -> None:
    with _conn(db_path) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS phantom_sightings (
                ecosystem     TEXT NOT NULL,
                name          TEXT NOT NULL,
                first_seen    TEXT NOT NULL,
                last_seen     TEXT NOT NULL,
                times_seen    INTEGER NOT NULL DEFAULT 1,
                registered_at TEXT,
                PRIMARY KEY (ecosystem, name)
            )""")
        # Revision humana. `revisado` es 0 al entrar, 1 si una persona lo
        # confirmo como inventado, -1 si lo descarto. La cifra publica cuenta
        # SOLO los 1. Ver `stats()`.
        cols = {r["name"] for r in c.execute("PRAGMA table_info(phantom_sightings)")}
        if "revisado" not in cols:
            c.execute("ALTER TABLE phantom_sightings ADD COLUMN revisado INTEGER NOT NULL DEFAULT 0")
        if "motivo" not in cols:
            c.execute("ALTER TABLE phantom_sightings ADD COLUMN motivo TEXT")
        if "revisado_el" not in cols:
            c.execute("ALTER TABLE phantom_sightings ADD COLUMN revisado_el TEXT")
        c.execute("""
            CREATE TABLE IF NOT EXISTS phantom_orgs (
                ecosystem TEXT NOT NULL,
                name      TEXT NOT NULL,
                org_hash  TEXT NOT NULL,
                PRIMARY KEY (ecosystem, name, org_hash)
            )""")
        c.execute("CREATE INDEX IF NOT EXISTS ix_last_seen ON phantom_sightings(last_seen)")


def record_phantom(name: str, ecosystem: str, org: str = "",
                   db_path: Optional[Path] = None) -> None:
    """Anota que este nombre NO existia. Idempotente por (ecosistema, nombre)."""
    if not name:
        return
    key = (ecosystem, name.lower())
    now = _now()
    with _conn(db_path) as c:
        c.execute("""
            INSERT INTO phantom_sightings (ecosystem, name, first_seen, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ecosystem, name) DO UPDATE SET
                last_seen  = excluded.last_seen,
                times_seen = times_seen + 1
        """, (*key, now, now))
        if org:
            c.execute("INSERT OR IGNORE INTO phantom_orgs VALUES (?,?,?)",
                      (*key, _org_hash(org)))


def revisar(name: str, ecosystem: str, inventado: bool, motivo: str,
            db_path: Optional[Path] = None) -> None:
    """Dictamen humano sobre un nombre del indice.

    POR QUE EXISTE
    --------------
    El 2026-09-21 el barrido semanal metio siete nombres en el indice sin que
    nadie los mirara, y `/measurement` los publico como «confirmados» mientras
    la nota del mismo endpoint prometia que cada candidato se revisaba a mano.
    Seis de los siete eran hermanos de monorepo —`@memberjunction/*` con el
    scope publicando ya, `prismarine-xbox-services` con 153 hermanos en npm—,
    que es el falso positivo que el corpus tiene documentado desde el principio.

    Un 404 dice que el nombre no esta publicado. No dice que se lo haya
    inventado nadie. Esa distincion no la puede hacer una consulta HTTP, asi
    que la hace una persona y queda escrito con su motivo.
    """
    with _conn(db_path) as c:
        c.execute("""UPDATE phantom_sightings
                     SET revisado = ?, motivo = ?, revisado_el = ?
                     WHERE ecosystem = ? AND name = ?""",
                  (1 if inventado else -1, motivo, _now(), ecosystem, name.lower()))


def check_trap(name: str, ecosystem: str,
               db_path: Optional[Path] = None) -> Optional[dict]:
    """¿Este paquete —que AHORA existe— lo vimos antes cuando NO existia?

    Si la respuesta es si, no estamos ante un paquete nuevo cualquiera: estamos
    ante un nombre que los asistentes de IA venian inventando y que alguien acaba
    de reclamar. Esta consulta es el producto; el resto es plomeria.

    Devuelve None si no hay historial. La ausencia de historial NUNCA es una
    señal de seguridad: solo significa que no lo habiamos visto.
    """
    if not name:
        return None
    try:
        with _conn(db_path) as c:
            row = c.execute(
                "SELECT * FROM phantom_sightings WHERE ecosystem=? AND name=?",
                (ecosystem, name.lower())).fetchone()
            if not row:
                return None
            orgs = c.execute(
                "SELECT COUNT(*) n FROM phantom_orgs WHERE ecosystem=? AND name=?",
                (ecosystem, name.lower())).fetchone()["n"]
    except sqlite3.Error:
        return None            # el historial nunca puede tumbar una auditoria

    systematic = (row["times_seen"] >= SYSTEMATIC_MIN_SIGHTINGS
                  or orgs >= SYSTEMATIC_MIN_ORGS)
    days = None
    try:
        first = datetime.fromisoformat(row["first_seen"])
        days = (datetime.now(timezone.utc) - first).days
    except (ValueError, TypeError):
        pass   # una fecha ilegible deja `days` en None, que es justo lo
               # que significa: no sabemos cuanto lleva. Inventar un 0
               # diria 'lo vimos hoy', que es lo contrario.

    return {
        "name": name,
        "ecosystem": ecosystem,
        "times_seen": row["times_seen"],
        "orgs": orgs,
        "first_seen": row["first_seen"],
        "days_tracked": days,
        "systematic": systematic,
    }


def mark_registered(name: str, ecosystem: str,
                    db_path: Optional[Path] = None) -> None:
    """Sella la fecha en que un fantasma paso a existir. Solo la primera vez."""
    try:
        with _conn(db_path) as c:
            c.execute("""UPDATE phantom_sightings SET registered_at=?
                         WHERE ecosystem=? AND name=? AND registered_at IS NULL""",
                      (_now(), ecosystem, name.lower()))
    except sqlite3.Error:
        pass   # sellar la fecha es un extra del corpus: si la base falla,
               # la auditoria del cliente sigue. Nunca al reves.


def stats(db_path: Optional[Path] = None) -> dict:
    """Resumen del corpus. Es la cifra que crece sola y que no se puede comprar."""
    try:
        with _conn(db_path) as c:
            # `unique_names` es la cifra que se publica, asi que cuenta SOLO lo
            # que una persona confirmo. Un candidato sin revisar no es un
            # hallazgo: es una consulta HTTP que dio 404.
            t = c.execute("""SELECT COUNT(*) n, COALESCE(SUM(times_seen),0) s,
                                    MIN(first_seen) since
                             FROM phantom_sightings WHERE revisado = 1""").fetchone()
            pendientes = c.execute(
                "SELECT COUNT(*) n FROM phantom_sightings WHERE revisado = 0").fetchone()["n"]
            descartados = c.execute(
                "SELECT COUNT(*) n FROM phantom_sightings WHERE revisado = -1").fetchone()["n"]
            claimed = c.execute(
                "SELECT COUNT(*) n FROM phantom_sightings "
                "WHERE registered_at IS NOT NULL AND revisado = 1").fetchone()["n"]
            top = c.execute("""SELECT name, ecosystem, times_seen
                               FROM phantom_sightings WHERE revisado = 1
                               ORDER BY times_seen DESC, last_seen DESC LIMIT 10""").fetchall()
    except sqlite3.Error:
        return {"unique_names": 0, "total_sightings": 0, "claimed_later": 0,
                "pending_review": 0, "rejected_on_review": 0, "top": []}
    return {
        "unique_names": t["n"],
        "total_sightings": t["s"],
        "claimed_later": claimed,
        "pending_review": pendientes,
        "rejected_on_review": descartados,
        "tracking_since": t["since"],
        "top": [dict(r) for r in top],
    }
