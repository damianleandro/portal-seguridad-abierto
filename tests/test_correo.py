from app import correo


def test_analizador_correo_phishing_alto_riesgo():
    cabeceras = (
        "From: Soporte Banco <soporte@banco-alerta.xyz>\n"
        "Reply-To: cobros@otro-dominio.top\n"
        "Authentication-Results: mx.ejemplo.es; spf=fail; dkim=fail; dmarc=fail\n"
        "Subject: Urgente: tu cuenta sera bloqueada en 24h\n\n"
        "Verifique su identidad hoy mismo en http://bit.ly/12345 o abra factura.html"
    )
    res = correo.analizar_correo(cabeceras_raw=cabeceras)
    assert res["veredicto"] == "ALTO_RIESGO"
    assert res["puntaje_riesgo"] >= 80
    assert res["autenticacion"] == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    assert len(res["senales"]) >= 5


def test_analizador_correo_legitimo_bajo_riesgo():
    cabeceras = (
        "From: Boletin <noticias@organizacion.org>\n"
        "Authentication-Results: mx.ejemplo.es; spf=pass; dkim=pass; dmarc=pass\n"
        "Subject: Resumen mensual de actividades\n\n"
        "Hola, compartimos el calendario del mes en https://organizacion.org/agenda."
    )
    res = correo.analizar_correo(cabeceras_raw=cabeceras)
    assert res["veredicto"] == "BAJO_RIESGO"
    assert res["puntaje_riesgo"] == 0
    assert res["autenticacion"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def test_endpoints_correo_y_herramientas(app_client):
    assert app_client.get("/herramientas").status_code == 200
    assert "BaaRai/ARTEX" in app_client.get("/herramientas").text
    assert app_client.post("/api/v1/verificar/correo-sospechoso", json={}).status_code == 422
    r = app_client.post("/api/v1/verificar/correo-sospechoso", json={
        "remitente": "alerta@xn--bnco-123.xyz",
        "asunto": "Urgente: cuenta bloqueada",
        "cuerpo": "Entre en http://192.0.2.1/login",
    })
    assert r.status_code == 200 and r.json()["veredicto"] == "ALTO_RIESGO"


def test_deteccion_y_filtro_por_pais(app_client):
    from app import db, ingesta
    from app.clasificacion import detectar_pais

    assert detectar_pais("tienda.es", "") == "ES"
    assert detectar_pais("ccijp.fr", "") == "FR"
    assert detectar_pais("example.com", "Breach affecting users in Argentina") == "AR"
    assert detectar_pais("example.com", "Global service") == "GLOBAL"

    with db.sesion() as conn:
        ingesta.guardar_hibp(conn, [
            {"Name": "SitioES", "Title": "Sitio España", "Domain": "sitio.es", "BreachDate": "2026-12-20",
             "PwnCount": 10000, "DataClasses": ["Email addresses"], "IsVerified": True,
             "IsFabricated": False, "IsSpamList": False, "IsRetired": False},
            {"Name": "SitioAR", "Title": "Sitio Argentina", "Domain": "sitio.ar", "BreachDate": "2026-12-20",
             "PwnCount": 10000, "DataClasses": ["Email addresses"], "IsVerified": True,
             "IsFabricated": False, "IsSpamList": False, "IsRetired": False},
        ])
    es = app_client.get("/api/alertas?pais=ES").json()
    assert es["total"] == 1 and es["alertas"][0]["pais"] == "ES"
    latam = app_client.get("/api/alertas?pais=LATAM").json()
    assert latam["total"] == 1 and latam["alertas"][0]["pais"] == "AR"
    assert app_client.get("/alertas?pais=LATAM").status_code == 200


def test_sync_repos_github(app_client):
    import httpx
    from app import db, repos_sync

    def fake_gh(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "stargazers_count": 53000, "forks_count": 19100,
            "license": {"spdx_id": "AGPL-3.0"}, "pushed_at": "2026-12-26T10:00:00Z",
            "description": "ARTEX",
        })

    c = httpx.Client(transport=httpx.MockTransport(fake_gh))
    with db.sesion() as conn:
        r = repos_sync.sincronizar_repos_github(conn, client=c, repos=["BaaRai/ARTEX"])
        assert r["actualizados"] == 1
    api = app_client.get("/api/v1/repos").json()
    assert len(api["top_10"]) == 10 and len(api["nuevas_10"]) == 10
    artex = next(x for x in api["top_10"] if x["nombre"] == "BaaRai/ARTEX")
    assert artex["estrellas"] == "53.0k ★" and artex["ultimo_push"] == "2026-12-26"


