#!/usr/bin/env python3
"""Fetch a repository's SPDX SBOM via GitHub's asynchronous dependency-graph API.

Stdlib-only helper replacing the retired synchronous `GET .../dependency-graph/sbom`
endpoint with:
  1. POST /repos/{owner}/{repo}/dependency-graph/sbom/generate-report
  2. Poll GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}
     until HTTP 302 (or 200) or bounded timeout.
  3. Download the SPDX JSON from the redirect Location without leaking tokens,
     validate SPDX fields, and write the output file atomically.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

DEFAULT_API_BASE = "https://api.github.com"
API_VERSION = "2026-03-10"
DEFAULT_TIMEOUT_S = 120.0
DEFAULT_POLL_INTERVAL_S = 3.0
HTTP_TIMEOUT_S = 30.0
MAX_DOWNLOAD_REDIRECTS = 5
MAX_SPDX_BYTES = 50 * 1024 * 1024

_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_UUID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class SbomError(RuntimeError):
    """Raised when asynchronous SBOM generation, polling, or validation fails."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:  # noqa: D401
        return None


def _scrub(text: str, token: str | None) -> str:
    if token and token in text:
        return text.replace(token, "[REDACTED]")
    return text


def validate_repo(repo: str) -> str:
    cleaned = repo.strip()
    if not _REPO_RE.fullmatch(cleaned) or ".." in cleaned:
        raise SbomError(f"invalid GitHub repository slug: {repo!r}")
    return cleaned


def validate_api_base(api_base: str) -> str:
    parsed = urllib.parse.urlparse(api_base.strip().rstrip("/"))
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise SbomError(f"invalid GitHub API base URL: {api_base!r}")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost"):
        raise SbomError(f"refusing non-HTTPS remote GitHub API URL: {api_base!r}")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def _extract_sbom_uuid(payload: dict[str, Any], repo: str, api_base: str) -> str:
    raw_uuid = payload.get("sbom_uuid")
    raw_url = payload.get("sbom_url")
    if isinstance(raw_url, str) and raw_url.strip():
        parsed = urllib.parse.urlparse(raw_url.strip())
        base_parsed = urllib.parse.urlparse(api_base)
        if parsed.scheme != base_parsed.scheme or parsed.netloc != base_parsed.netloc:
            raise SbomError(f"unexpected sbom_url origin in generate-report response: {raw_url!r}")
        expected_prefix = f"{base_parsed.path.rstrip('/')}/repos/{repo}/dependency-graph/sbom/fetch-report/"
        if not parsed.path.startswith(expected_prefix):
            raise SbomError(f"unexpected sbom_url path in generate-report response: {parsed.path!r}")
        candidate = parsed.path[len(expected_prefix) :]
        if not _UUID_RE.fullmatch(candidate) or ".." in candidate:
            raise SbomError(f"invalid sbom_uuid in sbom_url: {candidate!r}")
        return candidate
    if isinstance(raw_uuid, str) and raw_uuid.strip():
        candidate = raw_uuid.strip()
        if not _UUID_RE.fullmatch(candidate) or ".." in candidate:
            raise SbomError(f"invalid sbom_uuid in generate-report response: {candidate!r}")
        return candidate
    raise SbomError("generate-report response missing 'sbom_url' or 'sbom_uuid'")


def _build_api_headers(token: str) -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "freefall-release-ci",
    }


def _http_error_hint(status: int) -> str:
    if status in (403, 404):
        return (
            " (verify GITHUB_TOKEN has contents:read and that GitHub Dependency Graph "
            "is enabled in Repository Settings -> Code security)"
        )
    return ""


def _read_limited(fp: Any, limit: int = MAX_SPDX_BYTES) -> bytes:
    data = fp.read(limit + 1)
    if len(data) > limit:
        raise SbomError(f"SBOM response exceeded {limit} byte limit")
    return bytes(data)


def request_sbom_report(
    repo: str,
    token: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    opener: urllib.request.OpenerDirector | None = None,
) -> str:
    repo = validate_repo(repo)
    base = validate_api_base(api_base)
    url = f"{base}/repos/{repo}/dependency-graph/sbom/generate-report"
    req = urllib.request.Request(url, data=b"", headers=_build_api_headers(token), method="POST")
    open_fn = (opener or urllib.request.build_opener(_NoRedirectHandler())).open
    try:
        with open_fn(req, timeout=HTTP_TIMEOUT_S) as resp:
            status = getattr(resp, "status", resp.getcode())
            raw = _read_limited(resp, limit=1024 * 1024)
    except urllib.error.HTTPError as exc:
        body = _scrub(exc.read().decode("utf-8", errors="replace").strip(), token)
        raise SbomError(
            f"POST generate-report failed with HTTP {exc.code}{_http_error_hint(exc.code)}: {body[:300]}"
        ) from None
    except urllib.error.URLError as exc:
        raise SbomError(_scrub(f"POST generate-report failed: {exc.reason}", token)) from None

    if status not in (200, 201, 202):
        raise SbomError(f"POST generate-report returned unexpected HTTP {status}")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SbomError(f"POST generate-report returned invalid JSON: {exc}") from None
    if not isinstance(payload, dict):
        raise SbomError("POST generate-report JSON root must be an object")
    return _extract_sbom_uuid(payload, repo, base)


def poll_sbom_report(
    repo: str,
    sbom_uuid: str,
    token: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    opener: urllib.request.OpenerDirector | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> tuple[str | None, bytes | None]:
    repo = validate_repo(repo)
    base = validate_api_base(api_base)
    if not _UUID_RE.fullmatch(sbom_uuid) or ".." in sbom_uuid:
        raise SbomError(f"invalid sbom_uuid: {sbom_uuid!r}")
    if timeout_s <= 0:
        raise SbomError("timeout_s must be positive")
    if poll_interval_s < 0:
        raise SbomError("poll_interval_s cannot be negative")

    fetch_url = f"{base}/repos/{repo}/dependency-graph/sbom/fetch-report/{sbom_uuid}"
    open_fn = (opener or urllib.request.build_opener(_NoRedirectHandler())).open
    deadline = monotonic_fn() + timeout_s

    while True:
        req = urllib.request.Request(fetch_url, headers=_build_api_headers(token), method="GET")
        try:
            with open_fn(req, timeout=HTTP_TIMEOUT_S) as resp:
                status = getattr(resp, "status", resp.getcode())
                if status == 202:
                    pass
                elif status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location")
                    return _validate_download_location(location, base), None
                elif status == 200:
                    return None, _read_limited(resp)
                else:
                    raise SbomError(f"GET fetch-report returned unexpected HTTP {status}")
        except urllib.error.HTTPError as exc:
            if exc.code == 202:
                pass
            elif exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                return _validate_download_location(location, base), None
            else:
                body = _scrub(exc.read().decode("utf-8", errors="replace").strip(), token)
                raise SbomError(
                    f"GET fetch-report failed with HTTP {exc.code}{_http_error_hint(exc.code)}: {body[:300]}"
                ) from None
        except urllib.error.URLError as exc:
            raise SbomError(_scrub(f"GET fetch-report failed: {exc.reason}", token)) from None

        remaining = deadline - monotonic_fn()
        if remaining <= 0:
            raise SbomError(f"timed out after {timeout_s:.1f}s waiting for SBOM report {sbom_uuid}")
        sleep_fn(min(poll_interval_s, remaining))


def _is_unsafe_download_host(hostname: str) -> bool:
    host = hostname.strip().rstrip(".").lower()
    if not host or host in ("localhost", "ip6-localhost") or host.endswith((".local", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified


def _validate_download_location(location: str | None, api_base: str) -> str:
    if not location or not location.strip():
        raise SbomError("SBOM download URL missing Location header")
    cleaned = location.strip()
    if any(c.isspace() or ord(c) < 0x20 for c in cleaned):
        raise SbomError(f"invalid control or whitespace characters in SBOM download URL: {cleaned!r}")
    parsed = urllib.parse.urlparse(cleaned)
    if not parsed.scheme or not parsed.netloc or not parsed.hostname:
        raise SbomError(f"invalid SBOM download Location URL: {cleaned!r}")
    if parsed.username is not None or parsed.password is not None:
        raise SbomError("refusing SBOM download URL containing embedded credentials")
    api_parsed = urllib.parse.urlparse(api_base)
    is_local_test = (
        api_parsed.scheme == "http"
        and api_parsed.hostname in ("127.0.0.1", "localhost")
        and parsed.scheme == "http"
        and parsed.hostname in ("127.0.0.1", "localhost")
    )
    if parsed.scheme != "https" and not is_local_test:
        raise SbomError(f"refusing non-HTTPS SBOM download URL: {cleaned!r}")
    if not is_local_test and _is_unsafe_download_host(parsed.hostname):
        raise SbomError(f"refusing unsafe SBOM download host: {parsed.hostname!r}")
    return cleaned


def download_spdx_json(
    download_url: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    opener: urllib.request.OpenerDirector | None = None,
) -> bytes:
    current_url = _validate_download_location(download_url, api_base)
    open_fn = (opener or urllib.request.build_opener(_NoRedirectHandler())).open
    for _ in range(MAX_DOWNLOAD_REDIRECTS + 1):
        # Presigned blob URLs must NOT receive GitHub Authorization headers on any hop.
        req = urllib.request.Request(
            current_url,
            headers={"Accept": "application/json", "User-Agent": "freefall-release-ci"},
            method="GET",
        )
        try:
            with open_fn(req, timeout=HTTP_TIMEOUT_S) as resp:
                status = getattr(resp, "status", resp.getcode())
                if status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location")
                    current_url = _validate_download_location(location, api_base)
                    continue
                if status != 200:
                    raise SbomError(f"SBOM download returned unexpected HTTP {status}")
                return _read_limited(resp)
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                current_url = _validate_download_location(location, api_base)
                continue
            body = exc.read().decode("utf-8", errors="replace").strip()
            raise SbomError(f"SBOM download failed with HTTP {exc.code}: {body[:300]}") from None
        except urllib.error.URLError as exc:
            raise SbomError(f"SBOM download failed: {exc.reason}") from None
    raise SbomError(f"SBOM download exceeded maximum redirect limit ({MAX_DOWNLOAD_REDIRECTS})")


def validate_spdx_payload(raw_bytes: bytes) -> dict[str, Any]:
    if not raw_bytes or not raw_bytes.strip():
        raise SbomError("downloaded SBOM payload is empty")
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SbomError(f"downloaded SBOM payload is not valid UTF-8 JSON: {exc}") from None
    if not isinstance(parsed, dict):
        raise SbomError("downloaded SBOM JSON root must be an object")
    if "spdxVersion" not in parsed and isinstance(parsed.get("sbom"), dict):
        parsed = parsed["sbom"]
    spdx_ver = parsed.get("spdxVersion")
    spdx_id = parsed.get("SPDXID")
    name = parsed.get("name")
    packages = parsed.get("packages")
    if not isinstance(spdx_ver, str) or not spdx_ver.startswith("SPDX-"):
        raise SbomError(f"downloaded SBOM missing valid 'spdxVersion': {spdx_ver!r}")
    if not isinstance(spdx_id, str) or not spdx_id.strip():
        raise SbomError("downloaded SBOM missing valid 'SPDXID'")
    if not isinstance(name, str) or not name.strip():
        raise SbomError("downloaded SBOM missing valid 'name'")
    if not isinstance(packages, list):
        raise SbomError("downloaded SBOM missing 'packages' list")
    return parsed


def fetch_repository_sbom(
    repo: str,
    token: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    api_opener: urllib.request.OpenerDirector | None = None,
    download_opener: urllib.request.OpenerDirector | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    if not token or not token.strip():
        raise SbomError("missing GitHub token (set GH_TOKEN or GITHUB_TOKEN)")
    sbom_uuid = request_sbom_report(repo, token, api_base=api_base, opener=api_opener)
    download_url, direct_bytes = poll_sbom_report(
        repo,
        sbom_uuid,
        token,
        api_base=api_base,
        timeout_s=timeout_s,
        poll_interval_s=poll_interval_s,
        opener=api_opener,
        sleep_fn=sleep_fn,
        monotonic_fn=monotonic_fn,
    )
    raw = direct_bytes if direct_bytes is not None else download_spdx_json(
        download_url or "",
        api_base=api_base,
        opener=download_opener,
    )
    return validate_spdx_payload(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch repository SPDX SBOM via GitHub async dependency-graph API")
    parser.add_argument("--repo", required=True, help="Repository slug in OWNER/REPO format")
    parser.add_argument("--output", required=True, help="Destination file path for validated SPDX JSON")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="GitHub REST API base URL")
    parser.add_argument("--timeout-seconds", type=float, default=DEFAULT_TIMEOUT_S, help="Max polling timeout (s)")
    parser.add_argument("--poll-interval-seconds", type=float, default=DEFAULT_POLL_INTERVAL_S, help="Poll delay (s)")
    args = parser.parse_args(argv)

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    try:
        doc = fetch_repository_sbom(
            args.repo,
            token,
            api_base=args.api_base,
            timeout_s=args.timeout_seconds,
            poll_interval_s=args.poll_interval_seconds,
        )
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = out_path.with_name(f".{out_path.name}.tmp.{os.getpid()}")
        tmp_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        tmp_path.replace(out_path)
    except SbomError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"sbom: wrote {args.output} ({len(doc.get('packages', []))} packages, {doc.get('spdxVersion')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
