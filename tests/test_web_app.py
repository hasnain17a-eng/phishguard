"""Offline tests for the Flask web frontend and API (web_app.py)."""

from web_app import app


def test_index_page_loads():
    client = app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"PhishGuard" in resp.data


def test_api_metrics_returns_real_summary():
    client = app.test_client()
    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "best_model_name" in data
    assert data["domain_overlap"] == 0


def test_api_analyze_rejects_empty_url():
    client = app.test_client()
    resp = client.post("/api/analyze", json={"url": "   "})
    assert resp.status_code == 400


def test_api_analyze_layer1_only_works():
    client = app.test_client()
    resp = client.post(
        "/api/analyze",
        json={"url": "https://www.python.org", "use_layer2": False, "use_layer3": False},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert "risk" in data
    assert 0 <= data["risk"]["score"] <= 100
    assert data["domain_check"] is None
    assert data["page_check"] is None


def test_api_analyze_blocks_localhost_safely():
    client = app.test_client()
    resp = client.post(
        "/api/analyze",
        json={"url": "http://127.0.0.1:8000/secret", "use_layer2": True, "use_layer3": True},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["domain_check"]["status"] == "unknown"
    assert data["page_check"]["status"] == "unknown"
    assert len(data["risk"]["skipped_checks"]) >= 2
