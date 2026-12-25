import json
from pathlib import Path

from app import verificadores
from scripts.orquestar_verificacion import orquestar


def test_auditor_codigo_estatico_y_ocultamiento_secretos():
    codigo = (
        'DEBUG = True\n'
        'api_key = "mi_token_secreto_ultra_999"\n'
        'subprocess.run(cmd, shell=True)\n'
        'requests.get(url, verify=False)\n'
    )
    res = verificadores.auditar_codigo_estatico(codigo, "demo.py")
    assert res["total_hallazgos"] == 4
    assert res["puntaje"] < 50
    assert "mi_token_secreto_ultra_999" not in json.dumps(res)
    assert res["sarif"]["version"] == "2.1.0"
    assert len(res["sarif"]["runs"][0]["results"]) == 4


def test_hardening_blueteam_electron_y_dockerfile():
    pkg = json.dumps({
        "scripts": {"start": "node --inspect app.js", "build": "vite build --sourcemap"},
        "dependencies": {"electron": "33.0.0"},
    })
    res_pkg = verificadores.verificar_hardening_blueteam(pkg, "package_json")
    assert res_pkg["puntaje"] == 0 and res_pkg["total_controles"] == 4

    df = "FROM python:3.13-slim\nUSER appuser\nRUN pip install --no-cache-dir fastapi\n"
    res_df = verificadores.verificar_hardening_blueteam(df, "dockerfile")
    assert res_df["puntaje"] == 100


def test_generador_pipeline_ci():
    yml = verificadores.generar_pipeline_ci("python", ["osv", "gitleaks", "bla", "staging"])
    assert "osv-scanner" in yml and "gitleaks" in yml and "qybaihe/bla" in yml and "STAGING_URL" in yml


def test_endpoints_verificacion(app_client):
    assert app_client.get("/verificacion").status_code == 200
    r_cod = app_client.post("/api/v1/verificar/codigo", json={"archivo": "a.py", "codigo": "eval(x)"})
    assert r_cod.status_code == 200 and r_cod.json()["total_hallazgos"] == 1
    r_hard = app_client.post("/api/v1/verificar/hardening", json={"tipo": "dockerfile", "contenido": "FROM python:latest\nUSER root\n"})
    assert r_hard.status_code == 200 and r_hard.json()["puntaje"] < 100
    r_pipe = app_client.post("/api/v1/verificar/pipeline", json={"stack": "node", "herramientas": ["osv", "trivy"]})
    assert r_pipe.status_code == 200 and "trivy" in r_pipe.json()["yaml"]


def test_orquestador_cli(tmp_path: Path):
    repo = tmp_path / "mi_repo"
    repo.mkdir()
    (repo / "app.py").write_text("eval(user_input)\n", encoding="utf-8")
    salida = tmp_path / "out"
    res = orquestar(repo, salida)
    assert res["total"] >= 1
    assert (salida / "informe_verificacion.md").exists()
    assert (salida / "resultados.sarif.json").exists()
    assert (salida / "defectdojo_findings.json").exists()


def test_artex_lab_y_reporte(app_client):
    assert app_client.post("/api/v1/verificar/artex-lab", json={"entorno": "juice_shop", "autorizado": False}).status_code == 422
    r_lab = app_client.post("/api/v1/verificar/artex-lab", json={"entorno": "juice_shop", "autorizado": True})
    assert r_lab.status_code == 200
    assert "127.0.0.1:3000" in r_lab.json()["comandos"]
    assert r_lab.json()["scope_json"]["frenos"]["human_in_the_loop_approval"] is True

    rep = json.dumps({"findings": [{
        "id": "ARTEX-001", "title": "IDOR pedidos", "severity": "high", "cwe": "CWE-639",
        "asset": "http://127.0.0.1:3000/api/orders/42",
        "summary": "Con Authorization: Bearer secreto_jwt_123 y Cookie: sid=xyz",
        "remediation": "Validar propiedad del recurso.",
    }]})
    r_rep = app_client.post("/api/v1/verificar/artex-reporte", json={"contenido": rep})
    assert r_rep.status_code == 200
    body = r_rep.json()
    assert body["total"] == 1 and len(body["defectdojo"]["findings"]) == 1
    assert "secreto_jwt_123" not in json.dumps(body) and "sid=xyz" not in json.dumps(body)

