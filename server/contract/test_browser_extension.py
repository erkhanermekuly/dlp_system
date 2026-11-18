"""WB-01: the browser extension is handed out by the DLP server for installation by group policy: the update
manifest Chrome and Edge read and the signed package."""

import json

from test_system import client  # noqa: F401


def test_update_manifest_and_package(client, monkeypatch, tmp_path):
    monkeypatch.setenv("DLP_EXTENSION_DIR", str(tmp_path))
    monkeypatch.setenv("DLP_PUBLIC_URL", "https://dlp.kaztbu.example")
    assert client.get("/api/v1/browser-extension/update.xml").status_code == 404
    assert client.get("/api/v1/browser-extension").json() == {"packed": False}
    (tmp_path / "extension.json").write_text(json.dumps({"id": "aloodcjdfpnakhepappgokflfgkggfcc", "version": "0.5.0"}), encoding="utf-8")
    (tmp_path / "university-dlp.crx").write_bytes(b"Cr24\x03\x00\x00\x00synthetic")
    manifest = client.get("/api/v1/browser-extension/update.xml")
    assert manifest.status_code == 200 and manifest.headers["content-type"].startswith("application/xml")
    assert "appid='aloodcjdfpnakhepappgokflfgkggfcc'" in manifest.text and "version='0.5.0'" in manifest.text
    assert "codebase='https://dlp.kaztbu.example/api/v1/browser-extension/university-dlp.crx'" in manifest.text
    package = client.get("/api/v1/browser-extension/university-dlp.crx")
    assert package.status_code == 200 and package.content.startswith(b"Cr24") and package.headers["content-type"] == "application/x-chrome-extension"
    status = client.get("/api/v1/browser-extension").json()
    assert status["packed"] is True and status["id"] == "aloodcjdfpnakhepappgokflfgkggfcc"
    # A damaged description is not handed out.
    (tmp_path / "extension.json").write_text(json.dumps({"id": "../../etc", "version": "1"}), encoding="utf-8")
    assert client.get("/api/v1/browser-extension/update.xml").status_code == 404
