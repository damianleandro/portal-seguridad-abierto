"""Aplicación FastAPI del Portal Abierto de Ciberseguridad (Autoauditoría · Análisis · Concientización)."""
from __future__ import annotations

import json
import logging
import re
import secrets
import sqlite3
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from typing import Iterator
from urllib.parse import quote, urlparse
from xml.sax.saxutils import escape

from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from . import analisis, autoauditoria, chistes, config, correo, db, graficos, repos_sync, stix, verificadores
from .clasificacion import (
    CATEGORIAS, CATEGORIAS_POR_CLAVE, ETIQUETAS_NIVEL, NIVELES,
    PAISES_CATALOGO, PAISES_LATAM, PAISES_POR_CODIGO, calcular_nivel,
)
from .ecosistema import ECOSISTEMA, NUEVAS_10_REPOS, TOP_10_REPOS
from .fichas import url_segura
from .fuentes import FUENTES_PRIMARIAS
from .ingesta import actualizar_feeds, ahora_iso

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

APP_DIR = config.BASE_DIR / "app"
POR_PAGINA = 25
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.inicializar()
    yield


app = FastAPI(title="Portal Abierto de Ciberseguridad", version="0.4.0",
              docs_url="/api/docs", redoc_url=None, lifespan=lifespan)
if config.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")
templates = Jinja2Templates(directory=APP_DIR / "templates")
seguridad_basica = HTTPBasic(auto_error=False)

ESTADOS_VERIFICACION = {
    "explotacion_confirmada": "Explotación activa confirmada",
    "brecha_confirmada": "Brecha confirmada",
    "vulnerabilidad_parcheada": "Vulnerabilidad parcheada",
    "en_investigacion": "Reporte en investigación",
}

ORIGENES_ETIQUETA = {
    "kev": "CISA KEV",
    "euvd": "ENISA EUVD",
    "hibp": "Brecha HIBP",
    "manual": "Editorial",
}


# ------------------------------------------------------------------ utilidades de plantilla
def _fecha(valor: str | None) -> str:
    if not valor:
        return "—"
    try:
        if "T" in valor:
            dt = datetime.fromisoformat(valor)
            return dt.astimezone(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
        return date.fromisoformat(valor).strftime("%d/%m/%Y")
    except ValueError:
        return valor


def _porcentaje(valor: float | None) -> str:
    return "—" if valor is None else f"{valor * 100:.1f} %"


_MESES = ("", "Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic")


def _miles(valor: int | None) -> str:
    return "0" if not valor else f"{int(valor):,}".replace(",", ".")


def _mes_anio(valor: str | None) -> str:
    if not valor:
        return "—"
    try:
        d = date.fromisoformat(valor[:10])
        return f"{_MESES[d.month]} {d.year}"
    except ValueError:
        return valor[:7]


templates.env.filters["fecha"] = _fecha
templates.env.filters["porcentaje"] = _porcentaje
templates.env.filters["miles"] = _miles
templates.env.filters["mes_anio"] = _mes_anio
templates.env.globals.update(
    ETIQUETAS_NIVEL=ETIQUETAS_NIVEL, CATEGORIAS=CATEGORIAS, CATEGORIAS_POR_CLAVE=CATEGORIAS_POR_CLAVE,
    NIVELES=NIVELES, ESTADOS_VERIFICACION=ESTADOS_VERIFICACION, ORIGENES_ETIQUETA=ORIGENES_ETIQUETA,
    PAISES_CATALOGO=PAISES_CATALOGO, PAISES_POR_CODIGO=PAISES_POR_CODIGO,
    HERRAMIENTAS=analisis.HERRAMIENTAS, ESTADOS_HALLAZGO=analisis.ESTADOS, EPSS_UMBRAL=config.EPSS_UMBRAL_ALTO,
    ilustracion_svg=graficos.ilustracion_categoria_svg,
)


def evento_a_dict(fila: sqlite3.Row) -> dict:
    d = dict(fila)
    for campo in ("referencias", "te_afecta", "que_hacer", "datos_comprometidos"):
        try:
            d[campo] = json.loads(d.get(campo) or "[]")
        except json.JSONDecodeError:
            d[campo] = []
    d["etiqueta"] = ETIQUETAS_NIVEL[d["nivel"]]
    d["categoria_nombre"] = CATEGORIAS_POR_CLAVE.get(d["categoria"], CATEGORIAS_POR_CLAVE["otro"]).nombre
    d["estado_nombre"] = ESTADOS_VERIFICACION.get(d["estado_verificacion"], d["estado_verificacion"])
    d["origen_nombre"] = ORIGENES_ETIQUETA.get(d["origen"], d["origen"])
    d["pais"] = d.get("pais") or "GLOBAL"
    d["pais_nombre"] = PAISES_POR_CODIGO.get(d["pais"], d["pais"])
    d["cuentas_expuestas"] = int(d.get("cuentas_expuestas") or 0)
    return d


# ------------------------------------------------------------------ dependencias
def get_conn() -> Iterator[sqlite3.Connection]:
    with db.sesion() as conn:
        yield conn


def requiere_admin(credenciales: HTTPBasicCredentials | None = Depends(seguridad_basica)) -> str:
    if not config.ADMIN_PASSWORD:
        raise HTTPException(503, "Área privada deshabilitada: definí PORTAL_ADMIN_PASSWORD en el entorno.")
    ok = credenciales is not None and secrets.compare_digest(
        credenciales.username.encode(), config.ADMIN_USER.encode()
    ) and secrets.compare_digest(credenciales.password.encode(), config.ADMIN_PASSWORD.encode())
    if not ok:
        raise HTTPException(401, "Credenciales requeridas", headers={"WWW-Authenticate": 'Basic realm="portal"'})
    return credenciales.username


def verificar_origen(request: Request) -> None:
    """Protección CSRF: los POST del área privada deben originarse en este mismo sitio."""
    origen = request.headers.get("origin") or request.headers.get("referer")
    host = request.headers.get("host")
    if not origen or urlparse(origen).netloc != host:
        raise HTTPException(403, "Origen de la solicitud no válido.")


def redirigir(url: str, msg: str | None = None) -> RedirectResponse:
    if msg:
        url += ("&" if "?" in url else "?") + "msg=" + quote(msg)
    return RedirectResponse(url, status_code=303)


@app.middleware("http")
async def cabeceras_seguridad(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if not request.url.path.startswith("/api/docs"):
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "worker-src 'self'; manifest-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'",
        )
    return resp


# ------------------------------------------------------------------ consultas
def ultima_ingesta(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM ingestas WHERE ok=1 ORDER BY id DESC LIMIT 1").fetchone()


def buscar_eventos(conn: sqlite3.Connection, *, q: str = "", nivel: str = "", categoria: str = "",
                   origen: str = "", pais: str = "", pagina: int = 1, por_pagina: int = POR_PAGINA,
                   solo_publicados: bool = True):
    where, params = [], []
    if solo_publicados:
        where.append("publicado = 1")
    if nivel in NIVELES:
        where.append("nivel = ?")
        params.append(nivel)
    if categoria in CATEGORIAS_POR_CLAVE:
        where.append("categoria = ?")
        params.append(categoria)
    if origen in ORIGENES_ETIQUETA:
        where.append("origen = ?")
        params.append(origen)
    pais_u = (pais or "").strip().upper()
    if pais_u == "LATAM":
        where.append(f"pais IN ({','.join('?' * len(PAISES_LATAM))})")
        params.extend(PAISES_LATAM)
    elif pais_u in PAISES_POR_CODIGO:
        where.append("pais = ?")
        params.append(pais_u)
    if q:
        where.append("(cve LIKE ? OR titulo LIKE ? OR proveedor LIKE ? OR producto LIKE ? OR tecnologias_afectadas LIKE ?)")
        params += [f"%{q}%"] * 5
    clausula = ("WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM eventos {clausula}", params).fetchone()[0]
    filas = conn.execute(
        f"""SELECT * FROM eventos {clausula}
            ORDER BY CASE nivel WHEN 'ACTUAR_HOY' THEN 0 WHEN 'ACTUALIZAR_PRONTO' THEN 1 ELSE 2 END,
                     fecha_deteccion DESC, id_evento DESC
            LIMIT ? OFFSET ?""",
        params + [por_pagina, (pagina - 1) * por_pagina],
    ).fetchall()
    return total, [evento_a_dict(f) for f in filas]


# ------------------------------------------------------------------ páginas públicas
@app.get("/", response_class=HTMLResponse)
def portada(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    desde = (date.today() - timedelta(days=config.DIAS_RECIENTE)).isoformat()
    recientes = lambda nivel, n: [evento_a_dict(f) for f in conn.execute(  # noqa: E731
        "SELECT * FROM eventos WHERE publicado=1 AND nivel=? AND fecha_deteccion >= ? "
        "ORDER BY fecha_deteccion DESC LIMIT ?", (nivel, desde, n)).fetchall()]
    conteos = {n: 0 for n in NIVELES}
    for fila in conn.execute(
        "SELECT nivel, COUNT(*) c FROM eventos WHERE publicado=1 AND fecha_deteccion >= ? GROUP BY nivel", (desde,)
    ):
        conteos[fila["nivel"]] = fila["c"]
    total = conn.execute("SELECT COUNT(*) FROM eventos WHERE publicado=1").fetchone()[0]
    total_deepweb = conn.execute("SELECT COUNT(*) FROM brechas_deepweb").fetchone()[0]

    hoy = recientes("ACTUAR_HOY", 8)
    pronto = recientes("ACTUALIZAR_PRONTO", 6)
    brechas_slice = [evento_a_dict(f) for f in conn.execute(
        "SELECT * FROM eventos WHERE publicado=1 AND origen='hibp' ORDER BY fecha_deteccion DESC LIMIT 8"
    ).fetchall()]
    destacadas = (hoy[:4] + brechas_slice[:1])[:5] or pronto[:5]

    cats_top = [
        (CATEGORIAS_POR_CLAVE.get(r["categoria"], CATEGORIAS_POR_CLAVE["otro"]).nombre, r["c"])
        for r in conn.execute(
            "SELECT categoria, COUNT(*) c FROM eventos WHERE publicado=1 AND categoria != 'otro' "
            "GROUP BY categoria ORDER BY c DESC LIMIT 6"
        ).fetchall()
    ]
    rw_top = [
        (r["grupo"], r["c"])
        for r in conn.execute(
            "SELECT grupo, COUNT(*) c FROM brechas_deepweb GROUP BY grupo ORDER BY c DESC LIMIT 6"
        ).fetchall()
    ]
    temas_clave = ("navegador", "sistema_operativo", "mensajeria_oficina", "router_iot_vpn")
    por_tema = {
        k: [evento_a_dict(f) for f in conn.execute(
            "SELECT * FROM eventos WHERE publicado=1 AND categoria=? ORDER BY fecha_deteccion DESC LIMIT 4", (k,)
        ).fetchall()]
        for k in temas_clave
    }

    hibp_stats = conn.execute(
        "SELECT COUNT(*) c, COALESCE(SUM(cuentas_expuestas), 0) s FROM eventos WHERE publicado=1 AND origen='hibp'"
    ).fetchone()
    return templates.TemplateResponse(request, "index.html", {
        "ticker": hoy[:4], "destacadas": destacadas, "hoy": hoy[:6], "pronto": pronto,
        "brechas_slice": brechas_slice, "por_tema": por_tema, "temas_clave": temas_clave,
        "conteos": conteos, "total": total, "total_deepweb": total_deepweb,
        "total_brechas_hibp": hibp_stats["c"], "total_cuentas_hibp": hibp_stats["s"],
        "chiste": chistes.chiste_del_dia(conn),
        "dias": config.DIAS_RECIENTE, "ingesta": ultima_ingesta(conn),
        "donut_svg": graficos.donut_niveles_svg(conteos),
        "barras_cat_svg": graficos.barras_horizontales_svg(cats_top, "#1d4ed8", "Categorías cotidianas más afectadas"),
        "barras_rw_svg": graficos.barras_horizontales_svg(rw_top, "#7c3aed", "Grupos ransomware más activos en Deep Web"),
    })


@app.get("/alertas", response_class=HTMLResponse)
def listado(request: Request, q: str = Query("", max_length=100), nivel: str = "", categoria: str = "",
            origen: str = "", pais: str = "", pagina: int = Query(1, ge=1, le=10_000),
            conn: sqlite3.Connection = Depends(get_conn)):
    total, eventos = buscar_eventos(conn, q=q.strip(), nivel=nivel, categoria=categoria,
                                    origen=origen, pais=pais, pagina=pagina)
    paginas = max(1, -(-total // POR_PAGINA))
    return templates.TemplateResponse(request, "alertas.html", {
        "eventos": eventos, "total": total, "pagina": pagina, "paginas": paginas,
        "q": q, "nivel": nivel, "categoria": categoria, "origen": origen, "pais": pais.upper(),
    })


@app.get("/alertas/{id_evento}", response_class=HTMLResponse)
def detalle(request: Request, id_evento: str, conn: sqlite3.Connection = Depends(get_conn)):
    fila = conn.execute("SELECT * FROM eventos WHERE id_evento=? AND publicado=1", (id_evento,)).fetchone()
    if not fila:
        raise HTTPException(404, "Alerta no encontrada")
    return templates.TemplateResponse(request, "alerta.html", {"e": evento_a_dict(fila)})


@app.get("/deepweb", response_class=HTMLResponse)
def monitor_deepweb(request: Request, q: str = Query("", max_length=100), pais: str = "", grupo: str = "",
                    conn: sqlite3.Connection = Depends(get_conn)):
    where, params = [], []
    if q.strip():
        where.append("(victima LIKE ? OR COALESCE(dominio,'') LIKE ? OR COALESCE(sector,'') LIKE ? OR grupo LIKE ?)")
        params += [f"%{q.strip()}%"] * 4
    if pais == "LATAM":
        placeholders = ",".join("?" * len(PAISES_LATAM))
        where.append(f"pais IN ({placeholders})")
        params.extend(PAISES_LATAM)
    elif pais:
        where.append("pais = ?")
        params.append(pais.upper())
    if grupo:
        where.append("grupo = ?")
        params.append(grupo)
    clausula = ("WHERE " + " AND ".join(where)) if where else ""
    registros = conn.execute(
        f"SELECT * FROM brechas_deepweb {clausula} ORDER BY fecha_deteccion DESC LIMIT 120", params
    ).fetchall()
    grupos = conn.execute(
        "SELECT grupo, COUNT(*) c FROM brechas_deepweb GROUP BY grupo ORDER BY c DESC LIMIT 12"
    ).fetchall()
    paises_top = conn.execute(
        "SELECT COALESCE(pais, 'N/D') p, COUNT(*) c FROM brechas_deepweb GROUP BY p ORDER BY c DESC LIMIT 6"
    ).fetchall()
    brechas_hibp = [evento_a_dict(f) for f in conn.execute(
        "SELECT * FROM eventos WHERE publicado=1 AND origen='hibp' ORDER BY fecha_deteccion DESC LIMIT 12"
    ).fetchall()]
    timeline_brechas = [evento_a_dict(f) for f in conn.execute(
        """SELECT * FROM eventos WHERE publicado=1 AND origen='hibp' AND cuentas_expuestas >= 1000000
           ORDER BY cuentas_expuestas DESC LIMIT 10"""
    ).fetchall()]
    timeline_brechas.sort(key=lambda e: e["fecha_deteccion"], reverse=True)
    hibp_stats = conn.execute(
        "SELECT COUNT(*) c, COALESCE(SUM(cuentas_expuestas), 0) s FROM eventos WHERE publicado=1 AND origen='hibp'"
    ).fetchone()
    return templates.TemplateResponse(request, "deepweb.html", {
        "registros": registros, "grupos": grupos, "brechas_hibp": brechas_hibp,
        "timeline_brechas": timeline_brechas, "total_hibp": hibp_stats["c"],
        "total_cuentas_hibp": hibp_stats["s"], "q": q, "pais": pais, "grupo": grupo,
        "barras_grupos_svg": graficos.barras_horizontales_svg([(g["grupo"], g["c"]) for g in grupos[:6]], "#7c3aed", "Grupos ransomware"),
        "barras_paises_svg": graficos.barras_horizontales_svg([(p["p"], p["c"]) for p in paises_top], "#0f766e", "Países más afectados"),
    })


@app.get("/chistes", response_class=HTMLResponse)
def pagina_chistes(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    return templates.TemplateResponse(request, "chistes.html", {"chistes": chistes.listar_chistes(conn)})


@app.get("/api/v1/chiste", tags=["Concientización"])
def api_v1_chiste(excluir: int | None = None, conn: sqlite3.Connection = Depends(get_conn)):
    """Devuelve un chiste de ciberseguridad aleatorio (renovado periódicamente por el agente dedicado)."""
    return chistes.chiste_aleatorio(conn, excluir_id=excluir)


@app.get("/api/v1/chistes", tags=["Concientización"])
def api_v1_chistes(conn: sqlite3.Connection = Depends(get_conn)):
    return {"total": len(chistes.listar_chistes(conn)), "chistes": chistes.listar_chistes(conn)}


@app.get("/autoauditoria", response_class=HTMLResponse)
def pagina_autoauditoria(request: Request):
    return templates.TemplateResponse(request, "autoauditoria.html", {})


@app.get("/concientizacion", response_class=HTMLResponse)
def pagina_concientizacion(request: Request):
    return templates.TemplateResponse(request, "concientizacion.html", {})


@app.get("/resumen-semanal", response_class=HTMLResponse)
def resumen_semanal(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    desde = (date.today() - timedelta(days=7)).isoformat()
    criticas = [evento_a_dict(f) for f in conn.execute(
        "SELECT * FROM eventos WHERE publicado=1 AND nivel='ACTUAR_HOY' AND fecha_deteccion >= ? "
        "ORDER BY fecha_deteccion DESC LIMIT 15", (desde,)
    ).fetchall()]
    pronto = [evento_a_dict(f) for f in conn.execute(
        "SELECT * FROM eventos WHERE publicado=1 AND nivel='ACTUALIZAR_PRONTO' AND fecha_deteccion >= ? "
        "ORDER BY fecha_deteccion DESC LIMIT 15", (desde,)
    ).fetchall()]
    brechas = [evento_a_dict(f) for f in conn.execute(
        "SELECT * FROM eventos WHERE publicado=1 AND origen='hibp' AND fecha_deteccion >= ? "
        "ORDER BY fecha_deteccion DESC LIMIT 10", (desde,)
    ).fetchall()]
    rw_grupos = conn.execute(
        "SELECT grupo, COUNT(*) c FROM brechas_deepweb WHERE fecha_ataque >= ? GROUP BY grupo ORDER BY c DESC LIMIT 8",
        (desde,),
    ).fetchall()
    rw_total = conn.execute("SELECT COUNT(*) FROM brechas_deepweb WHERE fecha_ataque >= ?", (desde,)).fetchone()[0]
    return templates.TemplateResponse(request, "resumen_semanal.html", {
        "desde": desde, "hoy": date.today().isoformat(), "criticas": criticas, "pronto": pronto,
        "brechas": brechas, "rw_grupos": rw_grupos, "rw_total": rw_total,
    })


@app.get("/verificacion", response_class=HTMLResponse)
def pagina_verificacion(request: Request):
    return templates.TemplateResponse(request, "verificacion.html", {"top10": TOP_10_REPOS})


@app.get("/herramientas", response_class=HTMLResponse)
def pagina_herramientas(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    mapa, ultima = repos_sync.mapa_repos_db(conn)
    return templates.TemplateResponse(request, "herramientas.html", {
        "top10": repos_sync.enriquecer_lista(TOP_10_REPOS, mapa),
        "nuevas10": repos_sync.enriquecer_lista(NUEVAS_10_REPOS, mapa),
        "ecosistema": ECOSISTEMA,
        "ultima_sync_gh": ultima,
    })


@app.get("/ecosistema", response_class=HTMLResponse)
def pagina_ecosistema(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    mapa, ultima = repos_sync.mapa_repos_db(conn)
    eco_live = [{"categoria": b["categoria"], "repos": repos_sync.enriquecer_lista(b["repos"], mapa)} for b in ECOSISTEMA]
    return templates.TemplateResponse(request, "ecosistema.html", {
        "top10": repos_sync.enriquecer_lista(TOP_10_REPOS, mapa),
        "nuevas10": repos_sync.enriquecer_lista(NUEVAS_10_REPOS, mapa),
        "ecosistema": eco_live,
        "ultima_sync_gh": ultima,
    })


@app.get("/fuentes", response_class=HTMLResponse)
def pagina_fuentes(request: Request):
    return templates.TemplateResponse(request, "fuentes.html", {"fuentes": FUENTES_PRIMARIAS})


@app.get("/metodologia", response_class=HTMLResponse)
def metodologia(request: Request):
    return templates.TemplateResponse(request, "metodologia.html", {"cvss": config.CVSS_UMBRAL_GRAVE})


@app.get("/manifest.webmanifest")
def manifest_pwa():
    return FileResponse(APP_DIR / "static" / "manifest.webmanifest", media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker():
    return FileResponse(APP_DIR / "static" / "sw.js", media_type="application/javascript",
                        headers={"Service-Worker-Allowed": "/"})


# ------------------------------------------------------------------ API pública (v1) y Autoauditoría
@app.get("/api/v1/resumen", tags=["Sistema"])
def api_v1_resumen(conn: sqlite3.Connection = Depends(get_conn)):
    desde = (date.today() - timedelta(days=config.DIAS_RECIENTE)).isoformat()
    conteos = {n: 0 for n in NIVELES}
    for fila in conn.execute(
        "SELECT nivel, COUNT(*) c FROM eventos WHERE publicado=1 AND fecha_deteccion >= ? GROUP BY nivel", (desde,)
    ):
        conteos[fila["nivel"]] = fila["c"]
    ing = ultima_ingesta(conn)
    return {
        "dias_ventana": config.DIAS_RECIENTE,
        "conteos_recientes": conteos,
        "total_alertas": conn.execute("SELECT COUNT(*) FROM eventos WHERE publicado=1").fetchone()[0],
        "total_deepweb": conn.execute("SELECT COUNT(*) FROM brechas_deepweb").fetchone()[0],
        "ultima_ingesta": ing["finalizado_en"] if ing else None,
        "fuentes_citadas": len(FUENTES_PRIMARIAS),
    }


@app.get("/api/v1/deepweb", tags=["Deep Web"])
def api_v1_deepweb(q: str = Query("", max_length=100), pais: str = "", grupo: str = "",
                   limite: int = Query(50, ge=1, le=200), conn: sqlite3.Connection = Depends(get_conn)):
    where, params = [], []
    if q.strip():
        where.append("(victima LIKE ? OR COALESCE(dominio,'') LIKE ? OR COALESCE(sector,'') LIKE ? OR grupo LIKE ?)")
        params += [f"%{q.strip()}%"] * 4
    if pais.upper() == "LATAM":
        where.append(f"pais IN ({','.join('?' * len(PAISES_LATAM))})")
        params.extend(PAISES_LATAM)
    elif pais:
        where.append("pais = ?")
        params.append(pais.upper())
    if grupo:
        where.append("grupo = ?")
        params.append(grupo)
    clausula = ("WHERE " + " AND ".join(where)) if where else ""
    filas = [dict(r) for r in conn.execute(
        f"SELECT * FROM brechas_deepweb {clausula} ORDER BY fecha_deteccion DESC LIMIT ?", params + [limite]
    ).fetchall()]
    return {"fuente": "Ransomware.live (https://www.ransomware.live/)", "total": len(filas), "registros": filas}


@app.get("/api/v1/fuentes", tags=["Sistema"])
def api_v1_fuentes():
    return {
        "fuentes_primarias": FUENTES_PRIMARIAS,
        "top_10_github": TOP_10_REPOS,
        "nuevas_10_github": NUEVAS_10_REPOS,
        "ecosistema_github": ECOSISTEMA,
    }


@app.get("/api/v1/repos", tags=["Sistema"])
def api_v1_repos(conn: sqlite3.Connection = Depends(get_conn)):
    """Devuelve todos los repositorios del portal con sus métricas sincronizadas desde GitHub."""
    mapa, ultima = repos_sync.mapa_repos_db(conn)
    return {
        "ultima_sincronizacion": ultima,
        "top_10": repos_sync.enriquecer_lista(TOP_10_REPOS, mapa),
        "nuevas_10": repos_sync.enriquecer_lista(NUEVAS_10_REPOS, mapa),
        "complementarios": [{"categoria": b["categoria"], "repos": repos_sync.enriquecer_lista(b["repos"], mapa)} for b in ECOSISTEMA],
    }


@app.get("/api/v1/stix", tags=["Inteligencia CTI"])
def api_v1_stix(limite: int = Query(100, ge=1, le=300), conn: sqlite3.Connection = Depends(get_conn)):
    """Exporta un Bundle STIX 2.1 listo para importar en OpenCTI o MISP."""
    bundle = stix.exportar_stix_bundle(conn, limite=limite)
    return JSONResponse(
        bundle,
        media_type="application/stix+json;version=2.1",
        headers={"Content-Disposition": 'inline; filename="seguridad-abierta-stix21.json"'},
    )


@app.get("/api/v1/cve/{cve}", tags=["Inteligencia CTI"])
def api_v1_cve(cve: str, conn: sqlite3.Connection = Depends(get_conn)):
    """Consulta un CVE combinando KEV/EUVD/EPSS locales con CIRCL Vulnerability-Lookup."""
    try:
        return stix.consultar_cve_enriquecido(conn, cve)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


class SolicitudCodigo(BaseModel):
    archivo: str = Field("snippet.py", min_length=1, max_length=120)
    codigo: str = Field(..., min_length=1, max_length=60_000)


@app.post("/api/v1/verificar/codigo", tags=["Verificación Defensiva"])
def api_verificar_codigo(body: SolicitudCodigo):
    """Auditor estático de código, secretos y configuración (salida + SARIF 2.1.0)."""
    return verificadores.auditar_codigo_estatico(body.codigo, nombre_archivo=body.archivo)


class SolicitudHardening(BaseModel):
    tipo: str = Field("package_json", pattern="^(package_json|dockerfile|config_web)$")
    contenido: str = Field(..., min_length=2, max_length=60_000)


@app.post("/api/v1/verificar/hardening", tags=["Verificación Defensiva"])
def api_verificar_hardening(body: SolicitudHardening):
    """Verificador Blue Team de endurecimiento anti-ingeniería inversa IA (inspirado en qybaihe/bla)."""
    try:
        return verificadores.verificar_hardening_blueteam(body.contenido, tipo=body.tipo)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


class SolicitudPipeline(BaseModel):
    stack: str = Field("python", pattern="^(python|node|go|docker)$")
    herramientas: list[str] = Field(default_factory=lambda: ["osv", "gitleaks", "trivy"])


@app.post("/api/v1/verificar/pipeline", tags=["Verificación Defensiva"])
def api_generar_pipeline(body: SolicitudPipeline):
    """Genera un workflow YAML de GitHub Actions con controles de seguridad defensivos."""
    return {"yaml": verificadores.generar_pipeline_ci(body.stack, body.herramientas)}


class SolicitudArtexLab(BaseModel):
    entorno: str = Field("juice_shop", pattern="^(juice_shop|staging)$")
    objetivo_staging: str = Field("", max_length=250)
    aprobacion_humana: bool = True
    autorizado: bool = False


@app.post("/api/v1/verificar/artex-lab", tags=["Verificación Defensiva"])
def api_artex_lab(body: SolicitudArtexLab):
    """Genera configuración de sandbox local y reglas de scope/frenos para probar BaaRai/ARTEX de forma segura."""
    if not body.autorizado:
        raise HTTPException(422, "Debés confirmar que la prueba se ejecutará solo en laboratorio local o staging autorizado.")
    try:
        return verificadores.generar_lab_artex(body.entorno, body.objetivo_staging, body.aprobacion_humana)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


class SolicitudArtexReporte(BaseModel):
    contenido: str = Field(..., min_length=2, max_length=120_000)


@app.post("/api/v1/verificar/artex-reporte", tags=["Verificación Defensiva"])
def api_artex_reporte(body: SolicitudArtexReporte):
    """Valida, redacta evidencias sensibles y normaliza un reporte JSON de ARTEX a DefectDojo y SARIF."""
    try:
        hallazgos = analisis.parsear("artex", body.contenido.encode("utf-8"))
    except analisis.ReporteInvalido as exc:
        raise HTTPException(422, str(exc))
    filas_dd = [
        {
            "activo": "sandbox-artex",
            "herramienta": h.herramienta,
            "cve_o_regla": h.cve_o_regla,
            "severidad": h.severidad,
            "evidencia_resumida": h.evidencia_resumida,
            "remediacion": h.remediacion,
            "estado": "nuevo",
            "primera_vez": date.today().isoformat(),
            "huella": h.clave_dedupe,
        }
        for h in hallazgos
    ]
    return {
        "total": len(hallazgos),
        "hallazgos": [h.__dict__ for h in hallazgos],
        "defectdojo": analisis.exportar_defectdojo(filas_dd),
    }


class SolicitudCorreoSospechoso(BaseModel):
    remitente: str = Field("", max_length=250)
    asunto: str = Field("", max_length=300)
    cuerpo: str = Field("", max_length=50_000)
    cabeceras_raw: str = Field("", max_length=100_000)


@app.post("/api/v1/verificar/correo-sospechoso", tags=["Autoauditoría"])
def api_analizar_correo_sospechoso(body: SolicitudCorreoSospechoso):
    """Analiza en memoria un correo sospechoso (cabeceras .eml SPF/DKIM/DMARC, URLs, urgencia y adjuntos)."""
    if not any(s.strip() for s in (body.remitente, body.asunto, body.cuerpo, body.cabeceras_raw)):
        raise HTTPException(422, "Pegá las cabeceras completas (.eml) o al menos el asunto/cuerpo del correo.")
    return correo.analizar_correo(
        remitente=body.remitente,
        asunto=body.asunto,
        cuerpo=body.cuerpo,
        cabeceras_raw=body.cabeceras_raw,
    )


@app.get("/api/alertas", tags=["Alertas"])
def api_alertas(q: str = Query("", max_length=100), nivel: str = "", categoria: str = "", origen: str = "",
                pais: str = "", pagina: int = Query(1, ge=1, le=10_000), por_pagina: int = Query(50, ge=1, le=200),
                conn: sqlite3.Connection = Depends(get_conn)):
    total, eventos = buscar_eventos(conn, q=q.strip(), nivel=nivel, categoria=categoria, origen=origen,
                                    pais=pais, pagina=pagina, por_pagina=por_pagina)
    for e in eventos:
        e.pop("publicado", None)
    return {"total": total, "pagina": pagina, "por_pagina": por_pagina, "alertas": eventos}


@app.get("/api/alertas/{id_evento}", tags=["Alertas"])
def api_alerta(id_evento: str, conn: sqlite3.Connection = Depends(get_conn)):
    fila = conn.execute("SELECT * FROM eventos WHERE id_evento=? AND publicado=1", (id_evento,)).fetchone()
    if not fila:
        raise HTTPException(404, "Alerta no encontrada")
    e = evento_a_dict(fila)
    e.pop("publicado", None)
    return e


@app.get("/api/autoauditoria/password-range/{prefix}", response_class=PlainTextResponse, tags=["Autoauditoría"])
def api_password_range(prefix: str):
    """Proxy k-anonymity hacia HIBP Pwned Passwords: solo recibe 5 caracteres hex del SHA-1."""
    try:
        return PlainTextResponse(autoauditoria.consultar_pwned_range(prefix))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar HIBP Pwned Passwords: {exc}")


class SolicitudDependencias(BaseModel):
    formato: str = Field(..., pattern="^(requirements|package_json|go_mod)$")
    contenido: str = Field(..., min_length=3, max_length=100_000)


@app.post("/api/autoauditoria/dependencias", tags=["Autoauditoría"])
def api_auditar_dependencias(body: SolicitudDependencias):
    try:
        paquetes = autoauditoria.parsear_manifiesto(body.formato, body.contenido)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    if not paquetes:
        return {"analizados": 0, "vulnerables": [], "nota": "No se detectaron dependencias con versión fija."}
    try:
        hallazgos = autoauditoria.auditar_dependencias_osv(paquetes)
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar OSV.dev: {exc}")
    return {"analizados": len(paquetes), "vulnerables": hallazgos, "fuente": "OSV.dev (https://osv.dev/)"}


@app.get("/api/autoauditoria/exposicion", tags=["Autoauditoría"])
def api_exposicion(q: str = Query(..., min_length=2, max_length=100), conn: sqlite3.Connection = Depends(get_conn)):
    return autoauditoria.buscar_exposicion_brechas(conn, q)


class SolicitudCabeceras(BaseModel):
    url: str = Field(..., min_length=4, max_length=300)
    autorizado: bool = Field(False)


@app.post("/api/autoauditoria/cabeceras", tags=["Autoauditoría"])
def api_auditar_cabeceras(body: SolicitudCabeceras):
    if not body.autorizado:
        raise HTTPException(422, "Debés confirmar que el dominio es propio o cuenta con autorización.")
    try:
        return autoauditoria.auditar_cabeceras_http(body.url)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo conectar al dominio indicado: {exc}")


@app.get("/api/autoauditoria/correo-dominio", tags=["Autoauditoría"])
def api_auditar_correo(dominio: str = Query(..., min_length=4, max_length=253)):
    try:
        return autoauditoria.auditar_correo_dominio(dominio)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar DNS-over-HTTPS: {exc}")


@app.get("/feed.xml")
def feed(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    filas = conn.execute(
        "SELECT * FROM eventos WHERE publicado=1 AND nivel IN ('ACTUAR_HOY','ACTUALIZAR_PRONTO') "
        "ORDER BY fecha_deteccion DESC LIMIT 50").fetchall()
    base = str(request.base_url).rstrip("/")
    entradas = []
    for f in filas:
        e = evento_a_dict(f)
        url = f"{base}/alertas/{quote(e['id_evento'])}"
        entradas.append(
            f"<entry><title>{escape('[' + e['etiqueta'] + '] ' + e['titulo'])}</title>"
            f"<link href=\"{escape(url)}\"/><id>{escape(url)}</id>"
            f"<updated>{escape(e['actualizado_en'])}</updated>"
            f"<summary>{escape(e['que_paso'])}</summary></entry>")
    actualizado = filas[0]["actualizado_en"] if filas else ahora_iso()
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>Portal Abierto de Ciberseguridad — Alertas</title>"
        f'<link href="{escape(base)}/"/><id>{escape(base)}/feed.xml</id>'
        f"<updated>{escape(actualizado)}</updated>" + "".join(entradas) + "</feed>"
    )
    return Response(xml, media_type="application/atom+xml")


@app.get("/salud")
def salud(conn: sqlite3.Connection = Depends(get_conn)):
    ing = ultima_ingesta(conn)
    return {"ok": True, "ultima_ingesta": ing["finalizado_en"] if ing else None}


# ------------------------------------------------------------------ área privada: editorial
def _tarea_actualizar() -> None:
    with db.sesion() as conn:
        actualizar_feeds(conn)


@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request, msg: str = "", usuario: str = Depends(requiere_admin),
          conn: sqlite3.Connection = Depends(get_conn)):
    ingestas = conn.execute("SELECT * FROM ingestas ORDER BY id DESC LIMIT 10").fetchall()
    manuales = [evento_a_dict(f) for f in conn.execute(
        "SELECT * FROM eventos WHERE origen='manual' ORDER BY creado_en DESC LIMIT 100").fetchall()]
    return templates.TemplateResponse(request, "admin.html", {
        "ingestas": ingestas, "manuales": manuales, "msg": msg, "usuario": usuario})


@app.post("/admin/actualizar", dependencies=[Depends(verificar_origen)])
def admin_actualizar(tareas: BackgroundTasks, _: str = Depends(requiere_admin)):
    tareas.add_task(_tarea_actualizar)
    return redirigir("/admin", "Actualización multi-fuente (KEV, EPSS, EUVD, HIBP y Deep Web) iniciada.")


def _lineas(texto: str) -> list[str]:
    return [linea.strip() for linea in texto.splitlines() if linea.strip()]


def _float_opcional(valor: str, minimo: float, maximo: float, nombre: str) -> float | None:
    valor = (valor or "").strip().replace(",", ".")
    if not valor:
        return None
    try:
        x = float(valor)
    except ValueError:
        raise HTTPException(422, f"{nombre} debe ser numérico.")
    if not minimo <= x <= maximo:
        raise HTTPException(422, f"{nombre} fuera de rango ({minimo}–{maximo}).")
    return x


@app.post("/admin/eventos", dependencies=[Depends(verificar_origen)])
def admin_crear_evento(
    _: str = Depends(requiere_admin), conn: sqlite3.Connection = Depends(get_conn),
    titulo: str = Form(..., max_length=200), categoria: str = Form(...),
    estado_verificacion: str = Form(...), explotacion_activa: str = Form(...),
    fuente_oficial_url: str = Form(..., max_length=500), que_paso: str = Form(..., max_length=1000),
    te_afecta: str = Form(..., max_length=2000), que_hacer: str = Form(..., max_length=2000),
    tecnologias_afectadas: str = Form("", max_length=300), cve: str = Form("", max_length=30),
    cvss: str = Form(""), epss: str = Form(""), referencias: str = Form("", max_length=3000),
    fecha_parche: str = Form(""), pais: str = Form("GLOBAL"), filtracion_masiva: bool = Form(False),
):
    pais_cod = pais.strip().upper() if pais.strip().upper() in PAISES_POR_CODIGO else "GLOBAL"
    if categoria not in CATEGORIAS_POR_CLAVE:
        raise HTTPException(422, "Categoría inválida.")
    if estado_verificacion not in ESTADOS_VERIFICACION:
        raise HTTPException(422, "Estado de verificación inválido.")
    if explotacion_activa not in ("sí", "no", "en_investigación"):
        raise HTTPException(422, "Valor de explotación activa inválido.")
    if not url_segura(fuente_oficial_url):
        raise HTTPException(422, "La fuente oficial debe ser un enlace https:// (regla: fuente primaria obligatoria).")
    refs = _lineas(referencias)
    if any(not url_segura(r) for r in refs):
        raise HTTPException(422, "Todas las referencias deben ser enlaces https://.")
    cve = cve.strip().upper()
    if cve and not CVE_RE.match(cve):
        raise HTTPException(422, "Formato de CVE inválido (ej. CVE-2025-12345).")
    if fecha_parche:
        try:
            date.fromisoformat(fecha_parche)
        except ValueError:
            raise HTTPException(422, "Fecha de parche inválida.")
    cvss_v = _float_opcional(cvss, 0, 10, "CVSS")
    epss_v = _float_opcional(epss, 0, 1, "EPSS")
    afecta, hacer = _lineas(te_afecta), _lineas(que_hacer)
    if not afecta or not hacer:
        raise HTTPException(422, "Completá '¿Te afecta?' y '¿Qué hacer ahora?' (una línea por punto).")
    nivel = calcular_nivel(explotacion_activa=explotacion_activa, categoria=categoria, cvss=cvss_v,
                           epss=epss_v, filtracion_masiva=filtracion_masiva)
    ts = ahora_iso()
    id_evento = f"man-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3)}"
    conn.execute(
        """INSERT INTO eventos (id_evento, origen, cve, titulo, categoria, tecnologias_afectadas,
           fecha_deteccion, fecha_parche, explotacion_activa, estado_verificacion, cvss, epss, nivel, pais,
           fuente_oficial_url, referencias, que_paso, te_afecta, que_hacer, publicado, creado_en, actualizado_en)
           VALUES (?, 'manual', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""",
        (id_evento, cve or None, titulo.strip(), categoria, tecnologias_afectadas.strip(), ts[:10],
         fecha_parche or None, explotacion_activa, estado_verificacion, cvss_v, epss_v, nivel, pais_cod,
         fuente_oficial_url.strip(), json.dumps(refs), que_paso.strip(),
         json.dumps(afecta, ensure_ascii=False), json.dumps(hacer, ensure_ascii=False), ts, ts),
    )
    return redirigir("/admin", f"Ficha publicada con nivel {ETIQUETAS_NIVEL[nivel]} ({id_evento}).")


@app.post("/admin/eventos/{id_evento}/publicacion", dependencies=[Depends(verificar_origen)])
def admin_publicacion(id_evento: str, publicado: bool = Form(...), _: str = Depends(requiere_admin),
                      conn: sqlite3.Connection = Depends(get_conn)):
    cur = conn.execute("UPDATE eventos SET publicado=?, actualizado_en=? WHERE id_evento=? AND origen='manual'",
                       (int(publicado), ahora_iso(), id_evento))
    if cur.rowcount == 0:
        raise HTTPException(404, "Ficha manual no encontrada")
    return redirigir("/admin", "Ficha publicada." if publicado else "Ficha retirada del portal.")


# ------------------------------------------------------------------ área privada: análisis propios
@app.get("/analisis", response_class=HTMLResponse)
def analisis_panel(request: Request, msg: str = "", activo: int | None = None, estado: str = "",
                   _: str = Depends(requiere_admin), conn: sqlite3.Connection = Depends(get_conn)):
    activos = conn.execute(
        """SELECT a.*, COUNT(h.id) total,
                  SUM(CASE WHEN h.estado IN ('nuevo','en_revisión') THEN 1 ELSE 0 END) abiertos
           FROM activos a LEFT JOIN hallazgos h ON h.activo_id = a.id GROUP BY a.id ORDER BY a.nombre""").fetchall()
    where, params = [], []
    if activo:
        where.append("h.activo_id = ?")
        params.append(activo)
    if estado in analisis.ESTADOS:
        where.append("h.estado = ?")
        params.append(estado)
    clausula = ("WHERE " + " AND ".join(where)) if where else ""
    hallazgos = conn.execute(
        f"""SELECT h.*, a.nombre activo FROM hallazgos h JOIN activos a ON a.id = h.activo_id {clausula}
            ORDER BY CASE h.severidad WHEN 'CRÍTICA' THEN 0 WHEN 'ALTA' THEN 1 WHEN 'MEDIA' THEN 2
                     WHEN 'BAJA' THEN 3 ELSE 4 END, h.ultima_vez DESC LIMIT 500""", params).fetchall()
    return templates.TemplateResponse(request, "analisis.html", {
        "activos": activos, "hallazgos": hallazgos, "msg": msg, "activo_sel": activo, "estado_sel": estado})


@app.post("/analisis/activos", dependencies=[Depends(verificar_origen)])
def analisis_crear_activo(
    _: str = Depends(requiere_admin), conn: sqlite3.Connection = Depends(get_conn),
    nombre: str = Form(..., max_length=200), tipo: str = Form(...),
    autorizacion_ref: str = Form(..., min_length=3, max_length=500),
    autorizado_por: str = Form(..., min_length=2, max_length=200),
    confirmo_autorizacion: bool = Form(False),
):
    if not confirmo_autorizacion:
        raise HTTPException(422, "Debés confirmar que el activo es propio o que tenés autorización escrita.")
    if tipo not in ("repositorio", "dominio", "contenedor", "aplicacion", "otro"):
        raise HTTPException(422, "Tipo de activo inválido.")
    try:
        conn.execute("INSERT INTO activos (nombre, tipo, autorizacion_ref, autorizado_por, creado_en) "
                     "VALUES (?, ?, ?, ?, ?)",
                     (nombre.strip(), tipo, autorizacion_ref.strip(), autorizado_por.strip(), ahora_iso()))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Ya existe un activo con ese nombre.")
    return redirigir("/analisis", f"Activo '{nombre.strip()}' registrado.")


@app.post("/analisis/importar", dependencies=[Depends(verificar_origen)])
async def analisis_importar(
    _: str = Depends(requiere_admin), activo_id: int = Form(...), herramienta: str = Form(...),
    archivo: UploadFile = File(...),
):
    crudo = await archivo.read(config.MAX_REPORTE_BYTES + 1)
    if len(crudo) > config.MAX_REPORTE_BYTES:
        raise HTTPException(413, "El reporte supera el tamaño máximo permitido.")
    try:
        hallazgos = analisis.parsear(herramienta, crudo)
    except analisis.ReporteInvalido as exc:
        raise HTTPException(422, str(exc))
    with db.sesion() as conn:
        if not conn.execute("SELECT 1 FROM activos WHERE id=?", (activo_id,)).fetchone():
            raise HTTPException(404, "Activo no registrado: registralo con su autorización antes de importar.")
        r = analisis.guardar_hallazgos(conn, activo_id, hallazgos)
    return redirigir(f"/analisis?activo={activo_id}",
                     f"{herramienta}: {r['total']} hallazgos ({r['nuevos']} nuevos, {r['repetidos']} ya conocidos).")


@app.post("/analisis/hallazgos/{hallazgo_id}/estado", dependencies=[Depends(verificar_origen)])
def analisis_estado(hallazgo_id: int, estado: str = Form(...), volver: str = Form("/analisis"),
                    _: str = Depends(requiere_admin), conn: sqlite3.Connection = Depends(get_conn)):
    if estado not in analisis.ESTADOS:
        raise HTTPException(422, "Estado inválido.")
    cur = conn.execute("UPDATE hallazgos SET estado=? WHERE id=?", (estado, hallazgo_id))
    if cur.rowcount == 0:
        raise HTTPException(404, "Hallazgo no encontrado")
    if not volver.startswith("/analisis"):
        volver = "/analisis"
    return redirigir(volver)


@app.get("/api/analisis/hallazgos")
def api_hallazgos(_: str = Depends(requiere_admin), conn: sqlite3.Connection = Depends(get_conn)):
    filas = conn.execute("SELECT h.*, a.nombre activo FROM hallazgos h JOIN activos a ON a.id=h.activo_id "
                         "ORDER BY h.ultima_vez DESC LIMIT 1000").fetchall()
    return JSONResponse([dict(f) for f in filas])


@app.get("/api/analisis/export-defectdojo")
def api_export_defectdojo(_: str = Depends(requiere_admin), conn: sqlite3.Connection = Depends(get_conn)):
    filas = [dict(f) for f in conn.execute(
        "SELECT h.*, a.nombre activo FROM hallazgos h JOIN activos a ON a.id=h.activo_id "
        "ORDER BY h.ultima_vez DESC LIMIT 1000"
    ).fetchall()]
    return JSONResponse(
        analisis.exportar_defectdojo(filas),
        headers={"Content-Disposition": 'attachment; filename="defectdojo-generic-findings.json"'},
    )
