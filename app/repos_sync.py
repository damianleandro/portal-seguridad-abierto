"""Sincronización automática de métricas reales de repositorios en GitHub (API REST).

Consulta https://api.github.com/repos/{owner}/{repo} (usando GITHUB_TOKEN/GH_TOKEN si está
definido en el entorno para mayor cuota) y guarda estrellas, forks, licencia y último push en SQLite.
"""
from __future__ import annotations

import logging
import os
import sqlite3
from datetime import datetime, timezone

import httpx

from . import config
from .ecosistema import ECOSISTEMA, NUEVAS_10_REPOS, TOP_10_REPOS

log = logging.getLogger(__name__)
GITHUB_REPO_API = "https://api.github.com/repos/{full_name}"


def todos_los_repos() -> list[str]:
    nombres: list[str] = []
    for r in TOP_10_REPOS + NUEVAS_10_REPOS:
        if r["nombre"] not in nombres:
            nombres.append(r["nombre"])
    for bloque in ECOSISTEMA:
        for r in bloque["repos"]:
            if r["nombre"] not in nombres:
                nombres.append(r["nombre"])
    return nombres


def formatear_estrellas(n: int) -> str:
    if n >= 1000:
        return f"{n / 1000:.1f}k ★"
    return f"{n} ★"


def sincronizar_repos_github(conn: sqlite3.Connection, client: httpx.Client | None = None,
                             repos: list[str] | None = None) -> dict:
    """Actualiza en SQLite las métricas reales desde GitHub API."""
    lista = repos or todos_los_repos()
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    headers = {
        "User-Agent": config.USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    propio = client is None
    client = client or httpx.Client(timeout=12.0, headers=headers, follow_redirects=True)
    ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    actualizados = 0
    try:
        for full_name in lista:
            try:
                r = client.get(GITHUB_REPO_API.format(full_name=full_name))
                if r.status_code != 200:
                    continue
                d = r.json()
                lic = (d.get("license") or {}).get("spdx_id")
                if lic == "NOASSERTION":
                    lic = None
                conn.execute(
                    """
                    INSERT INTO repos_github (full_name, estrellas, forks, licencia, ultimo_push, descripcion, sincronizado_en)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(full_name) DO UPDATE SET
                        estrellas=excluded.estrellas, forks=excluded.forks,
                        licencia=COALESCE(excluded.licencia, repos_github.licencia),
                        ultimo_push=excluded.ultimo_push, descripcion=excluded.descripcion,
                        sincronizado_en=excluded.sincronizado_en
                    """,
                    (
                        full_name,
                        int(d.get("stargazers_count") or 0),
                        int(d.get("forks_count") or 0),
                        lic,
                        (d.get("pushed_at") or "")[:10] or None,
                        (d.get("description") or "")[:300] or None,
                        ts,
                    ),
                )
                actualizados += 1
            except Exception as exc:
                log.warning("No se pudo sincronizar %s: %s", full_name, exc)
        return {"actualizados": actualizados, "total": len(lista), "sincronizado_en": ts}
    finally:
        if propio:
            client.close()


def mapa_repos_db(conn: sqlite3.Connection) -> tuple[dict[str, dict], str | None]:
    filas = conn.execute("SELECT * FROM repos_github").fetchall()
    mapa = {f["full_name"].lower(): dict(f) for f in filas}
    ultima = max((f["sincronizado_en"] for f in filas), default=None)
    return mapa, ultima


def enriquecer_lista(lista: list[dict], mapa: dict[str, dict]) -> list[dict]:
    salida = []
    for item in lista:
        copia = dict(item)
        live = mapa.get(item["nombre"].lower())
        if live:
            copia["estrellas"] = formatear_estrellas(live["estrellas"])
            copia["forks"] = live["forks"]
            if live.get("licencia"):
                copia["licencia"] = live["licencia"]
            copia["ultimo_push"] = live.get("ultimo_push")
        salida.append(copia)
    return salida
