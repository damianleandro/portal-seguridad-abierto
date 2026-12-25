import os

os.environ.setdefault("PORTAL_ADMIN_PASSWORD", "clave-de-prueba")

import httpx  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import config, db  # noqa: E402

KEV_EJEMPLO = {
    "catalogVersion": "2026.12.23",
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-0001", "vendorProject": "Google", "product": "Chromium V8",
            "vulnerabilityName": "Google Chromium V8 Type Confusion", "dateAdded": "2026-12-20",
            "shortDescription": "Type confusion in V8.", "requiredAction": "Apply updates.",
            "dueDate": "2027-01-10", "knownRansomwareCampaignUse": "Unknown",
            "notes": "https://chromereleases.googleblog.com/2026/12/x.html ; http://inseguro.example ; https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
        },
        {
            "cveID": "CVE-2026-0002", "vendorProject": "Quantum", "product": "CatDV",
            "vulnerabilityName": "SQLi", "dateAdded": "2026-12-21", "shortDescription": "SQL injection.",
            "requiredAction": "Apply mitigations.", "dueDate": "2027-01-11",
            "knownRansomwareCampaignUse": "Known", "notes": "",
        },
    ],
}


def transporte_falso(request: httpx.Request) -> httpx.Response:
    if "known_exploited" in str(request.url):
        return httpx.Response(200, json=KEV_EJEMPLO)
    if "epss" in str(request.url):
        return httpx.Response(200, json={"data": [
            {"cve": "CVE-2026-0001", "epss": "0.91", "percentile": "0.99", "date": "2026-12-25"},
            {"cve": "CVE-2026-0002", "epss": "0.02", "percentile": "0.50", "date": "2026-12-25"},
        ]})
    return httpx.Response(404)


@pytest.fixture
def cliente_http():
    return httpx.Client(transport=httpx.MockTransport(transporte_falso))


@pytest.fixture(autouse=True)
def base_temporal(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test.db")
    db.inicializar()
    yield


@pytest.fixture
def app_client():
    from app.main import app
    with TestClient(app, base_url="http://testserver") as c:
        yield c


ADMIN = ("admin", "clave-de-prueba")
ORIGEN = {"Origin": "http://testserver"}
