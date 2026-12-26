"""CLI del agente renovador de chistes de ciberseguridad.

Permite añadir nuevos chistes a SQLite (sin duplicados) y rotar el catálogo:
    .venv/bin/python -m scripts.renovar_chistes --agregar "Texto del chiste" --tema phishing
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from app import chistes, db


def main() -> int:
    ap = argparse.ArgumentParser(description="Renueva y mantiene el catálogo de humor ciber.")
    ap.add_argument("--agregar", action="append", default=[], help="Chiste nuevo a incorporar.")
    ap.add_argument("--tema", default="general", help="Tema del chiste (contraseñas, phishing, backups, 2fa, web, etc.).")
    args = ap.parse_args()

    db.inicializar()
    ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    agregados = 0
    with db.sesion() as conn:
        chistes.asegurar_semilla(conn)
        for texto in args.agregar:
            limpio = texto.strip()
            if len(limpio) < 15:
                continue
            cur = conn.execute(
                "INSERT OR IGNORE INTO chistes (texto, tema, activo, creado_en) VALUES (?, ?, 1, ?)",
                (limpio, args.tema.strip().lower() or "general", ts),
            )
            agregados += cur.rowcount
        total = conn.execute("SELECT COUNT(*) FROM chistes WHERE activo=1").fetchone()[0]
    print(json.dumps({"ok": True, "agregados": agregados, "total_activos": total}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
