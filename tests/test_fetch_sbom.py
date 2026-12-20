"""Tests for scripts/ci/fetch_sbom.py and the updated async SBOM step in release.yml."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import json
import threading
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FETCH_SBOM_PATH = ROOT / "scripts" / "ci" / "fetch_sbom.py"
RELEASE_FILES_PATH = ROOT / "scripts" / "ci" / "release_files.py"

spec = importlib.util.spec_from_file_location("fetch_sbom", FETCH_SBOM_PATH)
fetch_sbom = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(fetch_sbom)

rf_spec = importlib.util.spec_from_file_location("release_files", RELEASE_FILES_PATH)
release_files = importlib.util.module_from_spec(rf_spec)
assert rf_spec.loader is not None
rf_spec.loader.exec_module(release_files)


SAMPLE_SPDX = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "com.github.sivaloyal/freefall",
    "packages": [
        {"name": "freefall", "SPDXID": "SPDXRef-pkg", "versionInfo": "0.2.0"},
    ],
}


def test_async_sbom_end_to_end_201_202_302_and_release_files_gate(tmp_path, monkeypatch):
    state = {"polls": 0, "blob_auth": "unset"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            pass

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/repos/sivaloyal/freefall/dependency-graph/sbom/generate-report":
                self.send_error(404)
                return
            assert self.headers.get("Authorization") == "Bearer test-token-only"
            port = self.server.server_address[1]
            body = json.dumps(
                {
                    "sbom_url": f"http://127.0.0.1:{port}/repos/sivaloyal/freefall/dependency-graph/sbom/fetch-report/uuid-abc-123"
                }
            ).encode()
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            port = self.server.server_address[1]
            if self.path == "/repos/sivaloyal/freefall/dependency-graph/sbom/fetch-report/uuid-abc-123":
                state["polls"] += 1
                if state["polls"] < 3:
                    self.send_response(202)
                    self.end_headers()
                else:
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{port}/presigned/freefall.spdx.json?sig=1")
                    self.end_headers()
                return
            if self.path == "/presigned/freefall.spdx.json?sig=1":
                state["blob_auth"] = self.headers.get("Authorization")
                payload = json.dumps(SAMPLE_SPDX).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_error(404)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        dist = tmp_path / "dist"
        dist.mkdir()
        msi = dist / "Freefall-windows-x64.msi"
        msi.write_bytes(b"msi-stub")
        sbom_out = dist / "freefall-sbom.spdx.json"
        monkeypatch.setenv("GH_TOKEN", "test-token-only")

        rc = fetch_sbom.main(
            [
                "--repo",
                "sivaloyal/freefall",
                "--output",
                str(sbom_out),
                "--api-base",
                f"http://127.0.0.1:{port}",
                "--timeout-seconds",
                "10",
                "--poll-interval-seconds",
                "0.01",
            ]
        )
        assert rc == 0
        assert state["polls"] == 3
        assert state["blob_auth"] is None, "GitHub Authorization header must not leak to presigned download URL"
        loaded = json.loads(sbom_out.read_text(encoding="utf-8"))
        assert loaded["spdxVersion"] == "SPDX-2.3"

        sums = "".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in (msi, sbom_out)
        )
        (dist / "SHA256SUMS").write_text(sums, encoding="utf-8")
        assert release_files.problems(dist) == []
    finally:
        srv.shutdown()
        srv.server_close()


class _FakeResponse:
    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._fp = io.BytesIO(body)
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._fp.read(n)

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args) -> None:
        return None


class _FakeOpener:
    def __init__(self, handler) -> None:
        self._handler = handler

    def open(self, req, timeout=None):  # noqa: ANN001
        res = self._handler(req)
        if isinstance(res, Exception):
            raise res
        return res


def test_poll_timeout_on_repeated_202():
    clock = [0.0]

    def adv_sleep(sec: float) -> None:
        clock[0] += sec

    api = _FakeOpener(
        lambda req: (
            _FakeResponse(
                201,
                json.dumps(
                    {
                        "sbom_url": "https://api.github.com/repos/owner/repo/dependency-graph/sbom/fetch-report/rep-1"
                    }
                ).encode(),
            )
            if req.get_method() == "POST"
            else _FakeResponse(202)
        )
    )

    with pytest.raises(fetch_sbom.SbomError, match="timed out"):
        fetch_sbom.fetch_repository_sbom(
            "owner/repo",
            "tok-123",
            timeout_s=5.0,
            poll_interval_s=2.0,
            api_opener=api,
            sleep_fn=adv_sleep,
            monotonic_fn=lambda: clock[0],
        )


def test_api_failure_scrubs_token_and_reports_dependency_graph_hint():
    secret = "tok-secret-echo-999"

    def fail_post(req):
        return urllib.error.HTTPError(
            req.full_url,
            404,
            "Not Found",
            None,
            io.BytesIO(f"Not Found with {secret}".encode()),
        )

    with pytest.raises(fetch_sbom.SbomError) as exc_info:
        fetch_sbom.request_sbom_report("owner/repo", secret, opener=_FakeOpener(fail_post))
    msg = str(exc_info.value)
    assert "HTTP 404" in msg
    assert "Dependency Graph" in msg
    assert secret not in msg
    assert "[REDACTED]" in msg


def test_missing_urls_invalid_redirect_and_invalid_spdx_rejected(tmp_path, monkeypatch):
    # Missing sbom_url / sbom_uuid
    bad_gen = _FakeOpener(lambda req: _FakeResponse(201, b'{"status":"started"}'))
    with pytest.raises(fetch_sbom.SbomError, match="missing"):
        fetch_sbom.request_sbom_report("owner/repo", "tok", opener=bad_gen)

    # Unexpected sbom_url origin
    evil_gen = _FakeOpener(
        lambda req: _FakeResponse(
            201, b'{"sbom_url":"https://evil.example/repos/owner/repo/dependency-graph/sbom/fetch-report/1"}'
        )
    )
    with pytest.raises(fetch_sbom.SbomError, match="unexpected sbom_url origin"):
        fetch_sbom.request_sbom_report("owner/repo", "tok", opener=evil_gen)

    # 302 missing Location
    no_loc = _FakeOpener(lambda req: _FakeResponse(302, b"", {}))
    with pytest.raises(fetch_sbom.SbomError, match="Location"):
        fetch_sbom.poll_sbom_report("owner/repo", "uuid1", "tok", opener=no_loc)

    # 302 non-HTTPS remote URL refused
    http_loc = _FakeOpener(lambda req: _FakeResponse(302, b"", {"Location": "http://storage.example/sbom.json"}))
    with pytest.raises(fetch_sbom.SbomError, match="non-HTTPS"):
        fetch_sbom.poll_sbom_report("owner/repo", "uuid1", "tok", opener=http_loc)

    # Invalid SPDX payloads
    for bad in (b"", b"not-json", b"[]", b"{}", b'{"spdxVersion":"1.0"}', b'{"spdxVersion":"SPDX-2.3","SPDXID":"x","name":"n"}'):
        with pytest.raises(fetch_sbom.SbomError):
            fetch_sbom.validate_spdx_payload(bad)

    # Wrapped {"sbom": {...}} still accepted if valid SPDX
    wrapped = json.dumps({"sbom": SAMPLE_SPDX}).encode()
    assert fetch_sbom.validate_spdx_payload(wrapped)["spdxVersion"] == "SPDX-2.3"

    # Missing GH_TOKEN / GITHUB_TOKEN fails closed in CLI main
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert fetch_sbom.main(["--repo", "owner/repo", "--output", str(tmp_path / "sbom.json")]) == 1


def test_release_workflow_uses_async_sbom_script_and_preserves_permissions():
    yml = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert 'gh api "repos/$GITHUB_REPOSITORY/dependency-graph/sbom"' not in yml
    assert "python3 scripts/ci/fetch_sbom.py --repo \"$GITHUB_REPOSITORY\" --output dist/freefall-sbom.spdx.json" in yml
    assert "contents: write" in yml
    assert "id-token: write" in yml
    assert "attestations: write" in yml


def test_download_spdx_https_redirects_strip_auth_and_reject_unsafe_targets():
    seen_headers: list[tuple[str, dict[str, str]]] = []

    def https_hop_handler(req):
        seen_headers.append((req.full_url, {k.lower(): v for k, v in req.header_items()}))
        if req.full_url == "https://objects.githubusercontent.com/part1":
            return _FakeResponse(302, b"", {"Location": "https://cdn.githubusercontent.com/part2"})
        if req.full_url == "https://cdn.githubusercontent.com/part2":
            return _FakeResponse(200, json.dumps(SAMPLE_SPDX).encode())
        return urllib.error.HTTPError(req.full_url, 404, "Not Found", None, io.BytesIO(b""))

    api_ok = _FakeOpener(
        lambda req: (
            _FakeResponse(
                201,
                json.dumps(
                    {
                        "sbom_url": "https://api.github.com/repos/sivaloyal/freefall/dependency-graph/sbom/fetch-report/rep-ok"
                    }
                ).encode(),
            )
            if req.get_method() == "POST"
            else _FakeResponse(302, b"", {"Location": "https://objects.githubusercontent.com/part1"})
        )
    )
    doc = fetch_sbom.fetch_repository_sbom(
        "sivaloyal/freefall",
        "ghs_secret_token_never_forward",
        api_opener=api_ok,
        download_opener=_FakeOpener(https_hop_handler),
    )
    assert doc["spdxVersion"] == "SPDX-2.3"
    assert len(seen_headers) == 2
    for url, hdrs in seen_headers:
        assert "authorization" not in hdrs, f"Authorization leaked on redirect hop {url}"

    # HTTP downgrade on a secondary redirect hop during download must fail closed.
    downgrade_opener = _FakeOpener(
        lambda req: _FakeResponse(302, b"", {"Location": "http://downgrade.example/sbom.json"})
    )
    with pytest.raises(fetch_sbom.SbomError, match="non-HTTPS"):
        fetch_sbom.download_spdx_json("https://objects.githubusercontent.com/part1", opener=downgrade_opener)

    # Unexpected schemes and unsafe hosts / metadata IPs / embedded credentials must fail closed.
    unsafe_targets = [
        ("file:///etc/passwd", "non-HTTPS|invalid"),
        ("ftp://objects.githubusercontent.com/sbom.json", "non-HTTPS"),
        ("https://user:pass@objects.githubusercontent.com/sbom.json", "embedded credentials"),
        ("https://169.254.169.254/latest/meta-data", "unsafe SBOM download host"),
        ("https://127.0.0.1/internal", "unsafe SBOM download host"),
        ("https://10.0.0.5/internal", "unsafe SBOM download host"),
        ("https://localhost/internal", "unsafe SBOM download host"),
        ("/relative/path", "invalid SBOM download Location URL"),
    ]
    for bad_url, pattern in unsafe_targets:
        bad_hop = _FakeOpener(lambda req, u=bad_url: _FakeResponse(302, b"", {"Location": u}))
        with pytest.raises(fetch_sbom.SbomError, match=pattern):
            fetch_sbom.download_spdx_json("https://objects.githubusercontent.com/part1", opener=bad_hop)

    # Exceeding redirect cap must fail closed.
    loop_opener = _FakeOpener(
        lambda req: _FakeResponse(302, b"", {"Location": "https://objects.githubusercontent.com/loop"})
    )
    with pytest.raises(fetch_sbom.SbomError, match="maximum redirect limit"):
        fetch_sbom.download_spdx_json("https://objects.githubusercontent.com/loop", opener=loop_opener)

