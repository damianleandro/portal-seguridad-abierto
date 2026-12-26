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
