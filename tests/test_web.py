import json

from app import db
from app.ingesta import actualizar_feeds

from .conftest import ADMIN, ORIGEN
from .test_nucleo import GITLEAKS


def _cargar(cliente_http):
    with db.sesion() as conn:
        actualizar_feeds(conn, cliente_http, incluir_extra=False)


def test_paginas_publicas(app_client, cliente_http):
    _cargar(cliente_http)
    for ruta in ("/", "/alertas?nivel=ACTUAR_HOY", "/deepweb", "/autoauditoria",
                 "/concientizacion", "/resumen-semanal", "/ecosistema", "/fuentes", "/metodologia"):
        r = app_client.get(ruta)
        assert r.status_code == 200, f"Falló {ruta}"
        assert "Content-Security-Policy" in r.headers
        assert "http://testserver/static/" not in r.text, f"Estático con http:// en {ruta}"
        assert "/static/styles.css" in r.text and "/static/portal.js" in r.text
    home = app_client.get("/").text
    assert 'id="hero-slider"' in home and "<svg" in home
    assert app_client.get("/manifest.webmanifest").status_code == 200
    assert app_client.get("/sw.js").status_code == 200
    assert app_client.get("/api/v1/resumen").json()["total_alertas"] == 2
    assert app_client.get("/api/v1/deepweb").status_code == 200
    fuentes = app_client.get("/api/v1/fuentes").json()
    assert len(fuentes["fuentes_primarias"]) >= 8 and len(fuentes["top_10_github"]) == 10
    stix_r = app_client.get("/api/v1/stix")
    assert stix_r.status_code == 200 and stix_r.json()["type"] == "bundle"
    tipos_stix = {o["type"] for o in stix_r.json()["objects"]}
    assert {"identity", "vulnerability"}.issubset(tipos_stix)
    assert app_client.get("/api/v1/cve/INVALIDO").status_code == 422
    assert "BaaRai/ARTEX" in app_client.get("/ecosistema").text and "qybaihe/bla" in app_client.get("/ecosistema").text
    assert app_client.post("/api/autoauditoria/cabeceras", json={"url": "https://ejemplo.org", "autorizado": False}).status_code == 422
    r = app_client.get("/alertas/kev-CVE-2026-0001")
    assert r.status_code == 200 and "¿Qué hacer ahora?" in r.text
    assert app_client.get("/alertas/no-existe").status_code == 404
    api = app_client.get("/api/alertas?q=chromium").json()
    assert api["total"] == 1 and api["alertas"][0]["nivel"] == "ACTUAR_HOY"
    assert "<feed" in app_client.get("/feed.xml").text
    assert app_client.get("/api/autoauditoria/password-range/ZZZZZ").status_code == 422
    assert app_client.get("/api/autoauditoria/exposicion?q=ejemplo").status_code == 200


def test_area_privada_requiere_credenciales(app_client):
    assert app_client.get("/admin").status_code == 401
    assert app_client.get("/analisis", auth=("admin", "mal")).status_code == 401
    assert app_client.get("/api/analisis/export-defectdojo").status_code == 401
    assert app_client.get("/admin", auth=ADMIN).status_code == 200


def test_post_sin_origen_rechazado(app_client):
    r = app_client.post("/analisis/activos", auth=ADMIN, data={})
    assert r.status_code == 403


def test_ficha_manual_valida_fuente(app_client):
    base = {"titulo": "Campaña de smishing", "categoria": "finanzas", "estado_verificacion": "en_investigacion",
            "explotacion_activa": "no", "que_paso": "SMS falsos.", "te_afecta": "Clientes",
            "que_hacer": "No tocar enlaces"}
    r = app_client.post("/admin/eventos", auth=ADMIN, headers=ORIGEN,
                        data={**base, "fuente_oficial_url": "http://no-oficial.example"})
    assert r.status_code == 422
    r = app_client.post("/admin/eventos", auth=ADMIN, headers=ORIGEN, follow_redirects=False,
                        data={**base, "fuente_oficial_url": "https://www.argentina.gob.ar/aviso"})
    assert r.status_code == 303
    api = app_client.get("/api/alertas?nivel=INFORMATIVO").json()
    assert api["total"] == 1


def test_flujo_analisis_y_defectdojo(app_client):
    r = app_client.post("/analisis/activos", auth=ADMIN, headers=ORIGEN,
                        data={"nombre": "mi-repo", "tipo": "repositorio", "autorizacion_ref": "repo propio",
                              "autorizado_por": "Yo"})
    assert r.status_code == 422
    r = app_client.post("/analisis/activos", auth=ADMIN, headers=ORIGEN, follow_redirects=False,
                        data={"nombre": "mi-repo", "tipo": "repositorio", "autorizacion_ref": "repo propio",
                              "autorizado_por": "Yo", "confirmo_autorizacion": "true"})
    assert r.status_code == 303
    r = app_client.post("/analisis/importar", auth=ADMIN, headers=ORIGEN, follow_redirects=False,
                        data={"activo_id": "1", "herramienta": "gitleaks"},
                        files={"archivo": ("g.json", json.dumps(GITLEAKS), "application/json")})
    assert r.status_code == 303
    hallazgos = app_client.get("/api/analisis/hallazgos", auth=ADMIN).json()
    assert len(hallazgos) == 1 and "AKIASECRETO123" not in json.dumps(hallazgos)
    dd = app_client.get("/api/analisis/export-defectdojo", auth=ADMIN)
    assert dd.status_code == 200 and len(dd.json()["findings"]) == 1
    r = app_client.post(f"/analisis/hallazgos/{hallazgos[0]['id']}/estado", auth=ADMIN, headers=ORIGEN,
                        data={"estado": "parcheado"}, follow_redirects=False)
    assert r.status_code == 303
    assert app_client.get("/api/analisis/hallazgos", auth=ADMIN).json()[0]["estado"] == "parcheado"
