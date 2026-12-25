import json

from app import analisis, autoauditoria, db, ingesta
from app.clasificacion import calcular_nivel, detectar_categoria
from app.ingesta import actualizar_feeds


def test_categorias():
    assert detectar_categoria("Google", "Chromium V8").clave == "navegador"
    assert detectar_categoria("Microsoft", "Windows").clave == "sistema_operativo"
    assert detectar_categoria("Meta Platforms", "WhatsApp").clave == "mensajeria_oficina"
    assert detectar_categoria("TP-Link", "Multiple Routers").clave == "router_iot_vpn"
    assert detectar_categoria("WordPress", "Core").clave == "ecosistema_software"
    assert detectar_categoria("Quantum", "CatDV").clave == "otro"


def test_matriz_de_impacto():
    assert calcular_nivel(explotacion_activa="sí", categoria="navegador") == "ACTUAR_HOY"
    assert calcular_nivel(explotacion_activa="sí", categoria="otro") == "ACTUALIZAR_PRONTO"
    assert calcular_nivel(explotacion_activa="no", categoria="otro", cvss=7.5) == "ACTUALIZAR_PRONTO"
    assert calcular_nivel(explotacion_activa="no", categoria="navegador", epss=0.5) == "ACTUALIZAR_PRONTO"
    assert calcular_nivel(explotacion_activa="no", categoria="otro", cvss=5.0) == "INFORMATIVO"
    assert calcular_nivel(explotacion_activa="no", categoria="otro", filtracion_masiva=True) == "ACTUAR_HOY"


def test_ingesta_kev_epss(cliente_http):
    with db.sesion() as conn:
        r = actualizar_feeds(conn, cliente_http, incluir_extra=False)
        assert r["ok"] and r["procesados"] == 2
        chrome = conn.execute("SELECT * FROM eventos WHERE cve='CVE-2026-0001'").fetchone()
        assert chrome["nivel"] == "ACTUAR_HOY"
        assert chrome["epss"] == 0.91
        refs = json.loads(chrome["referencias"])
        assert all(u.startswith("https://") for u in refs)
        nicho = conn.execute("SELECT * FROM eventos WHERE cve='CVE-2026-0002'").fetchone()
        assert nicho["nivel"] == "ACTUALIZAR_PRONTO" and nicho["ransomware"] == 1
        assert actualizar_feeds(conn, cliente_http, incluir_extra=False)["ok"]
        assert conn.execute("SELECT COUNT(*) FROM eventos").fetchone()[0] == 2


def test_ingesta_euvd_hibp_y_deepweb(cliente_http):
    with db.sesion() as conn:
        actualizar_feeds(conn, cliente_http, incluir_extra=False)
        res_euvd = ingesta.guardar_euvd(conn, [
            {"id": "EUVD-2026-100", "aliases": "CVE-2026-0001", "baseScore": 8.8},
            {"id": "EUVD-2026-200", "aliases": "CVE-2026-9999", "baseScore": 9.8,
             "description": "Critical bug in router firmware.", "exploitedSince": "Dec 23, 2026, 12:00:00 AM",
             "enisaIdVendor": [{"vendor": {"name": "TP-Link"}}], "enisaIdProduct": [{"product": {"name": "Router"}}]},
        ])
        assert res_euvd == {"enriquecidos": 1, "nuevos": 1}
        assert conn.execute("SELECT cvss FROM eventos WHERE cve='CVE-2026-0001'").fetchone()[0] == 8.8
        assert conn.execute("SELECT nivel FROM eventos WHERE id_evento='euvd-EUVD-2026-200'").fetchone()[0] == "ACTUAR_HOY"

        n_hibp = ingesta.guardar_hibp(conn, [
            {"Name": "TiendaEjemplo", "Title": "Tienda Ejemplo", "Domain": "tienda.example",
             "BreachDate": "2026-12-20", "PwnCount": 250000, "DataClasses": ["Email addresses", "Passwords"],
             "IsVerified": True, "IsFabricated": False, "IsSpamList": False, "IsRetired": False,
             "DisclosureUrl": "https://tienda.example/aviso"},
        ])
        assert n_hibp == 1
        assert conn.execute("SELECT nivel FROM eventos WHERE id_evento='hibp-TiendaEjemplo'").fetchone()[0] == "ACTUAR_HOY"

        n_rw = ingesta.guardar_ransomware_live(conn, [
            {"victim": "Industrias Sur SA", "group": "lockbit", "country": "ES", "activity": "Manufacturing",
             "domain": "industriassur.es", "attackdate": "2026-12-24", "discovered": "2026-12-24T12:00:00",
             "url": "https://www.ransomware.live/id/test123"},
        ])
        assert n_rw == 1
        exp = autoauditoria.buscar_exposicion_brechas(conn, "industriassur")
        assert len(exp["deepweb"]) == 1 and exp["deepweb"][0]["pais"] == "ES"


OSV = {"results": [{"source": {"path": "/repo/package-lock.json"}, "packages": [{
    "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
    "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command injection",
                         "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}],
    "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "max_severity": "7.2"}]}]}]}

GITLEAKS = [{"RuleID": "aws-access-token", "Description": "AWS Access Key", "File": "config.py", "StartLine": 3,
             "Commit": "abcdef1234567890", "Secret": "AKIASECRETO123", "Match": "key=AKIASECRETO123",
             "Fingerprint": "abcdef:config.py:aws-access-token:3"}]

NUCLEI = ('{"template-id":"CVE-2021-41773","info":{"name":"Apache path traversal","severity":"critical",'
          '"classification":{"cve-id":["cve-2021-41773"]}},"host":"https://mio.example","matched-at":"https://mio.example/cgi-bin"}\n')

TRIVY = {"Results": [{"Target": "Dockerfile", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2024-1111", "PkgName": "openssl", "InstalledVersion": "3.0.1",
     "FixedVersion": "3.0.2", "Severity": "HIGH", "Title": "OpenSSL bug"}],
    "Secrets": [{"RuleID": "github-pat", "Title": "GitHub PAT", "Severity": "CRITICAL",
                 "StartLine": 9, "Match": "ghp_SECRETO_REAL_999"}]}]}

TRUFFLEHOG = '{"DetectorName":"AWS","Verified":true,"Raw":"AKIA_TRUFFLE_SECRET","SourceMetadata":{"Data":{"Git":{"file":"a.env","line":2}}}}\n'

SEMGREP = {"results": [{"check_id": "python.lang.security.audit.eval", "path": "app.py",
                        "start": {"line": 12}, "extra": {"severity": "ERROR", "message": "Avoid eval"}}]}


def test_parsers_y_no_filtrar_secretos():
    h_osv = analisis.parsear("osv-scanner", json.dumps(OSV).encode())
    assert h_osv[0].cve_o_regla == "CVE-2021-23337" and "4.17.21" in h_osv[0].remediacion

    h_gl = analisis.parsear("gitleaks", json.dumps(GITLEAKS).encode())
    assert "AKIASECRETO123" not in json.dumps(h_gl[0].__dict__)

    h_nuc = analisis.parsear("nuclei", NUCLEI.encode())
    assert h_nuc[0].cve_o_regla == "CVE-2021-41773" and h_nuc[0].severidad == "CRÍTICA"

    h_trivy = analisis.parsear("trivy", json.dumps(TRIVY).encode())
    assert len(h_trivy) == 2 and "ghp_SECRETO_REAL_999" not in json.dumps([x.__dict__ for x in h_trivy])

    h_th = analisis.parsear("trufflehog", TRUFFLEHOG.encode())
    assert h_th[0].severidad == "CRÍTICA" and "AKIA_TRUFFLE_SECRET" not in json.dumps(h_th[0].__dict__)

    h_sg = analisis.parsear("semgrep", json.dumps(SEMGREP).encode())
    assert h_sg[0].severidad == "ALTA" and h_sg[0].cve_o_regla == "python.lang.security.audit.eval"


def test_deduplicacion_y_export_defectdojo():
    with db.sesion() as conn:
        conn.execute("INSERT INTO activos (nombre, tipo, autorizacion_ref, autorizado_por, creado_en) "
                     "VALUES ('repo', 'repositorio', 'propio', 'yo', 'x')")
        h = analisis.parsear("osv-scanner", json.dumps(OSV).encode())
        assert analisis.guardar_hallazgos(conn, 1, h)["nuevos"] == 1
        assert analisis.guardar_hallazgos(conn, 1, h)["repetidos"] == 1
        filas = [dict(r) for r in conn.execute(
            "SELECT h.*, a.nombre activo FROM hallazgos h JOIN activos a ON a.id=h.activo_id"
        ).fetchall()]
        dd = analisis.exportar_defectdojo(filas)
        assert len(dd["findings"]) == 1 and dd["findings"][0]["cve"] == "CVE-2021-23337"


def test_parsear_manifiestos_autoauditoria():
    reqs = autoauditoria.parsear_manifiesto("requirements", "requests==2.25.0\n# comment\ndjango==3.2.0\n")
    assert len(reqs) == 2 and reqs[0] == {"ecosystem": "PyPI", "name": "requests", "version": "2.25.0"}
    pkg = autoauditoria.parsear_manifiesto("package_json", '{"dependencies":{"lodash":"^4.17.15"}}')
    assert pkg == [{"ecosystem": "npm", "name": "lodash", "version": "4.17.15"}]
    gm = autoauditoria.parsear_manifiesto("go_mod", "module x\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)")
    assert gm == [{"ecosystem": "Go", "name": "github.com/gin-gonic/gin", "version": "v1.9.0"}]


def test_sarif_cabeceras_y_correo():
    import httpx
    import pytest

    sarif = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/sql-injection", "help": {"text": "Usar consultas parametrizadas."}}]}},
                       "results": [{"ruleId": "py/sql-injection", "level": "error", "message": {"text": "SQLi"},
                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "db.py"}, "region": {"startLine": 10}}}]}]}]}
    h = analisis.parsear("sarif", json.dumps(sarif).encode())
    assert len(h) == 1 and h[0].severidad == "ALTA" and "CodeQL" in h[0].evidencia_resumida

    with pytest.raises(ValueError):
        autoauditoria.validar_host_publico("localhost")

    def fake_web(req: httpx.Request) -> httpx.Response:
        if "dns.google" in str(req.url):
            name = req.url.params.get("name", "")
            if name.startswith("_dmarc."):
                return httpx.Response(200, json={"Answer": [{"type": 16, "data": '"v=DMARC1; p=reject;"'}]})
            return httpx.Response(200, json={"Answer": [{"type": 16, "data": '"v=spf1 include:_spf.example -all"'}]})
        return httpx.Response(200, headers={
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        })

    c = httpx.Client(transport=httpx.MockTransport(fake_web))
    hdr = autoauditoria.auditar_cabeceras_http("https://ejemplo.org", client=c, validar_dns=False)
    assert hdr["nota"] == "A+" and hdr["puntaje"] == 90
    mail = autoauditoria.auditar_correo_dominio("ejemplo.org", client=c)
    assert mail["nota"] == "A+" and mail["puntaje"] == 100

