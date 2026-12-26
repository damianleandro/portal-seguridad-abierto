"""Capa SQLite: esquema y helpers de conexión (stdlib, sin ORM)."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from . import config

ESQUEMA = """
CREATE TABLE IF NOT EXISTS eventos (
    id_evento             TEXT PRIMARY KEY,
    origen                TEXT NOT NULL CHECK (origen IN ('kev', 'euvd', 'hibp', 'manual')),
    cve                   TEXT,
    titulo                TEXT NOT NULL,
    proveedor             TEXT,
    producto              TEXT,
    categoria             TEXT NOT NULL DEFAULT 'otro',
    tecnologias_afectadas TEXT,
    descripcion_tecnica   TEXT,
    accion_fuente         TEXT,
    fecha_deteccion       TEXT NOT NULL,
    fecha_limite          TEXT,
    fecha_parche          TEXT,
    ransomware            INTEGER NOT NULL DEFAULT 0,
    explotacion_activa    TEXT NOT NULL CHECK (explotacion_activa IN ('sí', 'no', 'en_investigación')),
    estado_verificacion   TEXT NOT NULL CHECK (estado_verificacion IN
                            ('explotacion_confirmada', 'brecha_confirmada', 'vulnerabilidad_parcheada', 'en_investigacion')),
    cvss                  REAL,
    epss                  REAL,
    epss_percentil        REAL,
    epss_fecha            TEXT,
    nivel                 TEXT NOT NULL CHECK (nivel IN ('ACTUAR_HOY', 'ACTUALIZAR_PRONTO', 'INFORMATIVO')),
    pais                  TEXT NOT NULL DEFAULT 'GLOBAL',
    cuentas_expuestas     INTEGER NOT NULL DEFAULT 0,
    datos_comprometidos   TEXT NOT NULL DEFAULT '[]',
    fuente_oficial_url    TEXT NOT NULL,
    referencias           TEXT NOT NULL DEFAULT '[]',
    que_paso              TEXT NOT NULL,
    te_afecta             TEXT NOT NULL DEFAULT '[]',
    que_hacer             TEXT NOT NULL DEFAULT '[]',
    publicado             INTEGER NOT NULL DEFAULT 1,
    creado_en             TEXT NOT NULL,
    actualizado_en        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eventos_nivel ON eventos(nivel);
CREATE INDEX IF NOT EXISTS idx_eventos_fecha ON eventos(fecha_deteccion);
CREATE INDEX IF NOT EXISTS idx_eventos_cve ON eventos(cve);
CREATE INDEX IF NOT EXISTS idx_eventos_origen ON eventos(origen);
CREATE INDEX IF NOT EXISTS idx_eventos_pais ON eventos(pais);

CREATE TABLE IF NOT EXISTS brechas_deepweb (
    id_registro     TEXT PRIMARY KEY,
    fuente          TEXT NOT NULL,
    victima         TEXT NOT NULL,
    grupo           TEXT NOT NULL,
    pais            TEXT,
    sector          TEXT,
    dominio         TEXT,
    fecha_ataque    TEXT NOT NULL,
    fecha_deteccion TEXT NOT NULL,
    resumen         TEXT,
    url_referencia  TEXT NOT NULL,
    actualizado_en  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deepweb_fecha ON brechas_deepweb(fecha_deteccion);
CREATE INDEX IF NOT EXISTS idx_deepweb_pais ON brechas_deepweb(pais);
CREATE INDEX IF NOT EXISTS idx_deepweb_grupo ON brechas_deepweb(grupo);

CREATE TABLE IF NOT EXISTS activos (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre            TEXT NOT NULL UNIQUE,
    tipo              TEXT NOT NULL CHECK (tipo IN ('repositorio', 'dominio', 'contenedor', 'aplicacion', 'otro')),
    autorizacion_ref  TEXT NOT NULL,
    autorizado_por    TEXT NOT NULL,
    creado_en         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hallazgos (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    huella             TEXT NOT NULL UNIQUE,
    activo_id          INTEGER NOT NULL REFERENCES activos(id) ON DELETE CASCADE,
    herramienta        TEXT NOT NULL,
    cve_o_regla        TEXT NOT NULL,
    severidad          TEXT NOT NULL CHECK (severidad IN ('CRÍTICA', 'ALTA', 'MEDIA', 'BAJA', 'DESCONOCIDA')),
    evidencia_resumida TEXT NOT NULL,
    remediacion        TEXT NOT NULL,
    estado             TEXT NOT NULL DEFAULT 'nuevo' CHECK (estado IN ('nuevo', 'en_revisión', 'parcheado', 'falso_positivo')),
    primera_vez        TEXT NOT NULL,
    ultima_vez         TEXT NOT NULL,
    veces_visto        INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_hallazgos_activo ON hallazgos(activo_id);

CREATE TABLE IF NOT EXISTS ingestas (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    fuente        TEXT NOT NULL,
    iniciado_en   TEXT NOT NULL,
    finalizado_en TEXT,
    ok            INTEGER NOT NULL DEFAULT 0,
    procesados    INTEGER NOT NULL DEFAULT 0,
    detalle       TEXT
);

CREATE TABLE IF NOT EXISTS repos_github (
    full_name       TEXT PRIMARY KEY,
    estrellas       INTEGER NOT NULL DEFAULT 0,
    forks           INTEGER NOT NULL DEFAULT 0,
    licencia        TEXT,
    ultimo_push     TEXT,
    descripcion     TEXT,
    sincronizado_en TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chistes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    texto       TEXT NOT NULL UNIQUE,
    tema        TEXT NOT NULL DEFAULT 'general',
    activo      INTEGER NOT NULL DEFAULT 1,
    creado_en   TEXT NOT NULL
);
"""


def conectar(db_path: Path | None = None) -> sqlite3.Connection:
    path = Path(db_path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def _migrar_eventos_si_necesario(conn: sqlite3.Connection) -> None:
    """Actualiza tablas antiguas conservando datos."""
    row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='eventos'").fetchone()
    if not row:
        return
    if "'euvd'" not in (row["sql"] or ""):
        conn.executescript("ALTER TABLE eventos RENAME TO eventos_v1;")
        conn.executescript(ESQUEMA)
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(eventos_v1)").fetchall()]
        col_list = ", ".join(cols)
        conn.execute(f"INSERT INTO eventos ({col_list}) SELECT {col_list} FROM eventos_v1")
        conn.execute("DROP TABLE eventos_v1")
    cols_actuales = {r["name"] for r in conn.execute("PRAGMA table_info(eventos)").fetchall()}
    if "pais" not in cols_actuales:
        conn.execute("ALTER TABLE eventos ADD COLUMN pais TEXT NOT NULL DEFAULT 'GLOBAL'")
    if "cuentas_expuestas" not in cols_actuales:
        conn.execute("ALTER TABLE eventos ADD COLUMN cuentas_expuestas INTEGER NOT NULL DEFAULT 0")
    if "datos_comprometidos" not in cols_actuales:
        conn.execute("ALTER TABLE eventos ADD COLUMN datos_comprometidos TEXT NOT NULL DEFAULT '[]'")


def inicializar(db_path: Path | None = None) -> None:
    with conectar(db_path) as conn:
        _migrar_eventos_si_necesario(conn)
        conn.executescript(ESQUEMA)


@contextmanager
def sesion(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    conn = conectar(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
