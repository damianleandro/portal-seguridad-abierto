"""Pruebas para mega-contadores, línea de tiempo HIBP, Preguntale a tu IA y Pausa ciber."""

from fastapi.testclient import TestClient

from app import chistes, config, db, ingesta
from app.main import app


def test_guardar_hibp_guarda_cuentas_y_datos(tmp_path, monkeypatch):
    ruta_db = tmp_path / "test_hibp.db"
    monkeypatch.setattr(config, "DB_PATH", ruta_db)
    db.inicializar()

    brechas = [
        {
            "Name": "DemoBreach",
            "Title": "Demo Breach",
            "Domain": "demo.example",
            "BreachDate": "2024-07-15",
            "PwnCount": 12500000,
            "DataClasses": ["Email addresses", "Passwords", "Phone numbers"],
            "IsVerified": True,
            "Description": "Brecha de prueba para validar cronología.",
        }
    ]
    with db.sesion() as conn:
        n = ingesta.guardar_hibp(conn, brechas)
        assert n == 1
        row = conn.execute(
            "SELECT cuentas_expuestas, datos_comprometidos FROM eventos WHERE origen = 'hibp' LIMIT 1"
        ).fetchone()
    assert row is not None
    assert row["cuentas_expuestas"] == 12500000
    assert "correos electrónicos" in row["datos_comprometidos"]
    assert "contraseñas" in row["datos_comprometidos"]


def test_chistes_rutas_y_api(tmp_path, monkeypatch):
    ruta_db = tmp_path / "test_chistes.db"
    monkeypatch.setattr(config, "DB_PATH", ruta_db)
    db.inicializar()
    with db.sesion() as conn:
        chistes.asegurar_semilla(conn)

    client = TestClient(app)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "mega-banda" in r_home.text
    assert "Preguntale a tu IA" in r_home.text
    assert "pausa-ciber" in r_home.text

    r_dw = client.get("/deepweb")
    assert r_dw.status_code == 200
    assert "mega-banda" in r_dw.text

    r_page = client.get("/chistes")
    assert r_page.status_code == 200
    assert "Pausa ciber" in r_page.text
    assert 'style="display:none"' not in r_page.text

    r_uno = client.get("/api/v1/chiste")
    assert r_uno.status_code == 200
    c1 = r_uno.json()
    assert c1["id"] > 0 and c1["texto"]

    r_otro = client.get(f"/api/v1/chiste?excluir={c1['id']}")
    assert r_otro.status_code == 200
    c2 = r_otro.json()
    assert c2["id"] != c1["id"]

    r_lista = client.get("/api/v1/chistes")
    assert r_lista.status_code == 200
    assert r_lista.json()["total"] >= 18
