"""Punto de entrada para Cloud Run (respeta $PORT y usa pysqlite3-binary si falta libsqlite3 del sistema)."""
from __future__ import annotations

import os
import sys

try:
    import sqlite3  # noqa: F401
except ImportError:
    import pysqlite3
    sys.modules["sqlite3"] = pysqlite3
    sys.modules["sqlite3.dbapi2"] = pysqlite3.dbapi2

import uvicorn  # noqa: E402

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run("app.main:app", host="0.0.0.0", port=port)
