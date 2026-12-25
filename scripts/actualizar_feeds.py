"""Actualiza el feed CISA KEV + EPSS. Pensado para cron cada 4–6 h:

    0 */6 * * *  cd /ruta/al/portal && .venv/bin/python -m scripts.actualizar_feeds
"""
from __future__ import annotations

import sys

from app import db
from app.ingesta import actualizar_feeds


def main() -> int:
    db.inicializar()
    with db.sesion() as conn:
        r = actualizar_feeds(conn)
    print(r["detalle"])
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
