#!/usr/bin/env python3
"""Atomic App Scanner: scan an APK from CI and gate the build on the result.

Creates a scan, uploads the APK straight to object storage, starts it, follows
the findings until the scan ends, and exits non-zero when a vulnerability meets
the `fail-on` severity. Optionally writes SARIF for GitHub code scanning.

One file, standard library only: it runs as a GitHub Action (see action.yml)
and in any other CI that has Python 3.9 or newer:

    ATOMIC_API_KEY=ask_live_... ATOMIC_APK_PATH=app-release.apk python3 atomic_scan.py

Environment: ATOMIC_API_KEY, ATOMIC_APK_PATH (required); ATOMIC_API_URL
(default https://atomicsecurity.app/api), ATOMIC_FAIL_ON (default critical),
ATOMIC_WAIT_TIMEOUT (seconds, default 1800), ATOMIC_SARIF_OUTPUT (a path),
ATOMIC_MAPPING_PATH (the build's R8 mapping.txt, optional).

Exit codes: 0 passed; 1 the gate failed; 2 the scan could not be started (key,
credits, upload, inputs); 3 the scan did not finish or did not succeed.
"""

from __future__ import annotations

import gzip
import http.client
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

DEFAULT_API_URL = "https://atomicsecurity.app/api"

# Low to high. Used for the fail-on threshold comparison.
_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
_TERMINAL = {"succeeded", "failed", "timeout", "cancelled"}

_GZIP_MAGIC = b"\x1f\x8b"

EXIT_PASSED, EXIT_GATE, EXIT_NOT_STARTED, EXIT_NOT_FINISHED = 0, 1, 2, 3

_POLL_SECONDS = 5
_PAGE = 200  # findings per request
_BUSY_SECONDS = 30  # between tries while the workspace or the queue is full
_RETRY_AFTER_CAP = 60
_MAX_BAD_POLLS = 5  # bad answers in a row before giving up on a running scan
_START_TRIES = 3

# The upload URL is presigned for exactly this content type (and length); the
# API names it in `upload_headers`, this is the fallback for one that does not.
_APK_CONTENT_TYPE = "application/vnd.android.package-archive"
# The same for the R8 mapping file (`mapping_upload_headers`).
_MAPPING_CONTENT_TYPE = "text/plain"
_OVERVIEW_RULE = "code.app_overview.summary"
_REASON_CHARS = 200
_NOTE_CHARS = 2000  # one paragraph of the scan's limits, as printed
# What the two notes about an uploaded mapping file share: `_mapping_outcome` already says it.
_MAPPING_NOTE = "R8 mapping file uploaded with this scan"
# Our own name on every request: the CDN in front of the API refuses urllib's
# default `Python-urllib/3.x` (HTTP 403, "error code: 1010").
_USER_AGENT = "atomic-scan-action/1 (+https://github.com/atomicsecurity/scan-action)"


class ApiError(Exception):
    """The API answered with an error status."""

    def __init__(self, status: int, detail: str, retry_after: int | None = None) -> None:
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail
        self.retry_after = retry_after


class TransientError(Exception):
    """No usable answer: the connection failed, timed out or was cut."""


class UploadError(Exception):
    def __init__(self, status: int, text: str) -> None:
        super().__init__(text)
        self.status = status
        self.text = text


# --------------------------------------------------------------------------- #
# Decisions (no I/O)
# --------------------------------------------------------------------------- #


def _severity_rank(sev: str) -> int:
    """Rank a severity (higher = worse); -1 for an unknown value."""
    try:
        return _SEVERITY_ORDER.index(sev.lower())
    except ValueError:
        return -1


def is_terminal(status: str) -> bool:
    """True once the scan has reached a terminal state (stop polling)."""
    return status.lower() in _TERMINAL


def gate_result(findings: list[dict[str, Any]], fail_on: str) -> tuple[bool, dict[str, int], int]:
    """Decide pass/fail from the collected findings.

    Counts only non-suppressed VULNERABILITY findings (observations are app
    inventory, not security issues; false-positive-marked findings are excluded).
    Returns (failed, counts_by_severity, blocking_count). `failed` is True when
    any counted finding is at or above `fail_on`."""
    threshold = _severity_rank(fail_on)
    counts = {s: 0 for s in _SEVERITY_ORDER}
    blocking = 0
    for f in findings:
        if f.get("kind") != "vulnerability":
            continue
        if f.get("false_positive"):  # suppressed: not build-blocking
            continue
        sev = str(f.get("severity", "")).lower()
        if sev in counts:
            counts[sev] += 1
        if threshold >= 0 and _severity_rank(sev) >= threshold:
            blocking += 1
    return blocking > 0, counts, blocking


def dashboard_url(api_url: str, scan_id: str) -> str:
    """The scan's page in the web app. The public API lives under `<app>/api`."""
    base = api_url.rstrip("/")
    if base.endswith("/api"):
        base = base[: -len("/api")]
    return f"{base}/dashboard/scans/{scan_id}"


def explain(status: int, detail: str, app_url: str) -> str:
    """What an API error means for the person reading the CI log."""
    if status == 401:
        return (
            f"Atomic rejected the API key ({detail or 'not authenticated'}). Create a key at "
            f"{app_url}/dashboard/settings/api-keys and pass it from a secret."
        )
    if status == 402:
        return (
            f"This workspace has no scan credits left ({detail or 'payment required'}). "
            f"Buy a scan or subscribe at {app_url}/dashboard/billing"
        )
    if status == 403:
        return detail or "Atomic refused the request (403)."
    if status == 404:
        return (
            f"Atomic answered 404 ({detail or 'not found'}). Check the api-url input: "
            f"it is {DEFAULT_API_URL} unless you were given another one."
        )
    if status == 429:
        return f"Too many scans in progress for this workspace: {detail}"
    if status == 503:
        return f"The scan queue is full right now: {detail}"
    return f"HTTP {status}: {detail}" if detail else f"HTTP {status}"


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #


def _detail_of(body: bytes) -> str:
    """The API's `detail`, whatever shape it has, as one line."""
    text = body.decode("utf-8", "replace").strip()
    try:
        detail = json.loads(text).get("detail")
    except (ValueError, AttributeError):
        return text[:300]
    if isinstance(detail, str):
        return detail
    if isinstance(detail, list):  # FastAPI validation errors
        parts = []
        for item in detail:
            if isinstance(item, dict):
                loc = ".".join(str(p) for p in item.get("loc", []) if p != "body")
                parts.append(f"{loc}: {item.get('msg', '')}" if loc else str(item.get("msg", "")))
            else:
                parts.append(str(item))
        return "; ".join(parts)
    return text[:300]


def _retry_after(headers: Any) -> int | None:
    try:
        return max(0, int(headers.get("Retry-After", "")))
    except (TypeError, ValueError):
        return None


def _open(req: urllib.request.Request, timeout: float) -> bytes:
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise ApiError(exc.code, _detail_of(exc.read()), _retry_after(exc.headers)) from None
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        raise TransientError(str(getattr(exc, "reason", exc)) or type(exc).__name__) from None


def _api(method: str, url: str, token: str, payload: dict | None = None) -> dict:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": _USER_AGENT,
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, method=method, headers=headers, data=data)  # noqa: S310
    body = _open(req, timeout=60)
    if not body:
        return {}
    try:
        parsed = json.loads(body)
    except ValueError:
        raise TransientError("the answer was not JSON") from None
    return parsed if isinstance(parsed, dict) else {}


def _download(url: str, token: str) -> bytes:
    req = urllib.request.Request(  # noqa: S310
        url, headers={"Authorization": f"Bearer {token}", "User-Agent": _USER_AGENT}
    )
    return _open(req, timeout=180)


def _upload(path: str, url: str, size: int, headers: Mapping[str, str]) -> None:
    """PUT the file to the presigned URL, streamed. No Authorization header:
    the URL is the credential, and it is signed for these headers."""
    send = {"User-Agent": _USER_AGENT, **headers, "Content-Length": str(size)}
    last = ""
    for _attempt in range(2):  # a cut connection is worth one more try
        with open(path, "rb") as fh:
            req = urllib.request.Request(url, data=fh, method="PUT", headers=send)  # noqa: S310
            try:
                with urllib.request.urlopen(req, timeout=900) as resp:  # noqa: S310
                    resp.read()
                return
            except urllib.error.HTTPError as exc:
                text = exc.read(2000).decode("utf-8", "replace").strip()
                raise UploadError(exc.code, text) from None
            except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                last = str(getattr(exc, "reason", exc)) or type(exc).__name__
    raise UploadError(0, last)


# --------------------------------------------------------------------------- #
# The run
# --------------------------------------------------------------------------- #


def _log(line: str) -> None:
    print(line, flush=True)


def _one_line(text: str) -> str:
    """Text from the API made safe for a workflow command: one line, bounded (a newline in it
    would start a command of its own)."""
    return "".join(c if c.isprintable() else " " for c in text[:_REASON_CHARS])


def _classes(status: dict[str, Any]) -> str:
    classes = status.get("classes")
    known = isinstance(classes, int) and not isinstance(classes, bool)
    return f" ({classes:,} classes)" if known else ""


def _mapping_outcome(findings: list[dict[str, Any]]) -> None:
    """Say whether the scan used the R8 mapping file sent with it, from the app overview's
    evidence (`r8_map_upload`). When nothing says so (an older scanner ignores the file, or the
    overview did not run), warn: the run must not read as if the map was used."""
    for f in findings:
        if f.get("rule_id") != _OVERVIEW_RULE:
            continue
        evidence = f.get("evidence")
        evidence = evidence if isinstance(evidence, dict) else {}
        status = evidence.get("r8_map_upload")
        if not isinstance(status, dict):
            break
        if status.get("used") is True:
            _log(f"::notice::The R8 mapping file was used{_classes(status)}")
            return
        artifact = evidence.get("artifact")
        metadata = artifact.get("bundle_metadata") if isinstance(artifact, dict) else None
        bundle_map = metadata.get("r8_map") if isinstance(metadata, dict) else None
        if isinstance(bundle_map, dict) and bundle_map.get("used") is True:
            # A map WAS applied: the bundle's own, which came from the build itself.
            _log(f"::notice::The App Bundle's own R8 map was used{_classes(bundle_map)}")
            return
        reason = status.get("reason")
        why = _one_line(reason) if isinstance(reason, str) and reason else "no reason given"
        _log(
            f"::warning::The R8 mapping file was not used ({why}): findings show R8's "
            "renamed names. Send the mapping.txt of this exact build."
        )
        return
    _log(
        "::warning::Could not tell whether the scan used the R8 mapping file: the scan's "
        "overview does not say. Findings may show R8's renamed names."
    )


def _limits(page: Mapping[str, Any]) -> list[str]:
    """The scan's "Limits of these results" (`coverage_note`: one paragraph per cause, a blank
    line between), each made one printable, bounded line."""
    note = page.get("coverage_note")
    if not isinstance(note, str):
        return []
    lines = (
        "".join(c if c.isprintable() else " " for c in part.strip()[:_NOTE_CHARS])
        for part in note.split("\n\n")
    )
    return [line for line in lines if line.strip()]


def _warn_limits(limits: list[str], mapping_sent: bool) -> None:
    """One warning per limit. A note about the mapping file sent with the scan is left to
    `_mapping_outcome`, which already said what became of it."""
    for line in limits:
        if mapping_sent and _MAPPING_NOTE in line:
            continue
        # `%` is the workflow command escape character: keep the text as written
        _log(f"::warning title=Limits of these results::{line.replace('%', '%25')}")


def _write_github(env: Mapping[str, str], scan_id: str, url: str, blocking: int) -> None:
    out = env.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"scan-id={scan_id}\nscan-url={url}\nblocking-findings={blocking}\n")


def _write_summary(
    env: Mapping[str, str],
    url: str,
    counts: dict[str, int],
    verdict: str,
    limits: list[str] | None = None,
) -> None:
    path = env.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    rows = "".join(f"| {s.capitalize()} | {counts[s]} |\n" for s in reversed(_SEVERITY_ORDER))
    notes = "".join(f"{line}\n\n" for line in limits or [])
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(
            "### Atomic App Scanner\n\n"
            f"{verdict}\n\n"
            "| Severity | Vulnerabilities |\n|---|---|\n"
            f"{rows}\n"
            + (f"**Limits of these results**\n\n{notes}" if notes else "")
            + f"[Open the full report]({url})\n"
        )


def _gzip_copy(path: str, directory: str) -> str:
    """The file to upload for the mapping file: a gzip copy written into `directory` (about a
    tenth of the text), or the file itself when it is gzip already. The scanner reads either."""
    with open(path, "rb") as src:
        if src.read(2) == _GZIP_MAGIC:
            return path
        src.seek(0)
        out = os.path.join(directory, "mapping.txt.gz")
        with open(out, "wb") as raw:
            with gzip.GzipFile(
                filename="", mode="wb", compresslevel=6, fileobj=raw, mtime=0
            ) as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
    return out


def main(
    env: Mapping[str, str] = os.environ,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
) -> int:
    """Run the Action. Its gzip copy of the mapping file lives in a directory of its own under
    RUNNER_TEMP (the system's temporary directory elsewhere), removed when the run ends."""
    base = env.get("RUNNER_TEMP") or None
    if base is not None and not os.path.isdir(base):
        base = None
    with tempfile.TemporaryDirectory(prefix="atomic-scan-", dir=base) as work:
        return _main(env, sleep, clock, work)


def _main(
    env: Mapping[str, str], sleep: Callable[[float], None], clock: Callable[[], float], work: str
) -> int:
    api_url = (env.get("ATOMIC_API_URL") or DEFAULT_API_URL).rstrip("/")
    app_url = dashboard_url(api_url, "").rsplit("/dashboard/", 1)[0]
    token = (env.get("ATOMIC_API_KEY") or "").strip()
    apk_path = env.get("ATOMIC_APK_PATH") or ""
    fail_on = (env.get("ATOMIC_FAIL_ON") or "critical").strip().lower()
    sarif_out = (env.get("ATOMIC_SARIF_OUTPUT") or "").strip()
    mapping_path = (env.get("ATOMIC_MAPPING_PATH") or "").strip()

    # Inputs first: nothing is uploaded for a run that cannot be judged.
    if fail_on not in _SEVERITY_ORDER:
        _log(f"::error::fail-on must be one of {', '.join(_SEVERITY_ORDER)}; got '{fail_on}'")
        return EXIT_NOT_STARTED
    try:
        wait_timeout = int(env.get("ATOMIC_WAIT_TIMEOUT") or "1800")
    except ValueError:
        _log("::error::wait-timeout must be a number of seconds")
        return EXIT_NOT_STARTED
    if not token:
        _log(
            "::error::The api-key input is empty. Store an Atomic API key as a secret; "
            "note that secrets are not passed to workflows triggered from forks."
        )
        return EXIT_NOT_STARTED
    if not os.path.isfile(apk_path):
        _log(f"::error::No APK at apk-path '{apk_path}'")
        return EXIT_NOT_STARTED
    if mapping_path and not os.path.isfile(mapping_path):
        _log(f"::error::No mapping file at mapping-path '{mapping_path}'")
        return EXIT_NOT_STARTED

    size = os.path.getsize(apk_path)
    filename = os.path.basename(apk_path)
    deadline = clock() + wait_timeout
    request: dict[str, Any] = {"filename": filename, "size_bytes": size}
    mapping_upload = ""
    if mapping_path:
        try:
            mapping_upload = _gzip_copy(mapping_path, work)
        except OSError as exc:
            _log(f"::error::Could not prepare the mapping file for upload ({exc})")
            return EXIT_NOT_STARTED
    mapping_size = os.path.getsize(mapping_upload) if mapping_upload else 0
    if mapping_upload:
        request["mapping_size_bytes"] = mapping_size

    # 1. Create. A full workspace or queue is waited out, not failed on: two
    #    pipelines that run at once should queue.
    while True:
        try:
            created = _api("POST", f"{api_url}/v1/scans", token, request)
            break
        except ApiError as exc:
            if exc.status not in (429, 503):
                _log(f"::error::{explain(exc.status, exc.detail, app_url)}")
                return EXIT_NOT_STARTED
            wait = min(exc.retry_after or _BUSY_SECONDS, _RETRY_AFTER_CAP)
            why = explain(exc.status, exc.detail, app_url)
        except TransientError as exc:
            wait = _BUSY_SECONDS
            why = f"Atomic could not be reached ({exc})"
        if clock() + wait > deadline:
            _log(f"::error::{why}. Gave up after {wait_timeout}s.")
            return EXIT_NOT_FINISHED
        _log(f"::notice::{why}; waiting {wait}s")
        sleep(wait)

    scan_id = str(created["scan_id"])
    scan_url = dashboard_url(api_url, scan_id)
    _log(f"::notice::Atomic scan {scan_id} created, uploading {filename} ({size} bytes)")

    # 2. Upload, straight to storage: the mapping file first (when there is one), then the APK.
    mapping_sent = False
    if mapping_path:
        mapping_url = created.get("mapping_upload_url")
        if not mapping_url:
            _log("::warning::The API did not take the mapping file; scanning without it")
        else:
            headers = created.get("mapping_upload_headers") or {
                "Content-Type": _MAPPING_CONTENT_TYPE
            }
            try:
                _upload(mapping_upload, mapping_url, mapping_size, headers)
            except UploadError as exc:
                what = f"HTTP {exc.status}: {exc.text}" if exc.status else exc.text
                _log(f"::error::The mapping file upload failed ({what})")
                return EXIT_NOT_STARTED
            mapping_sent = True
    upload_headers = created.get("upload_headers") or {"Content-Type": _APK_CONTENT_TYPE}
    try:
        _upload(apk_path, created["upload_url"], size, upload_headers)
    except UploadError as exc:
        what = f"HTTP {exc.status}: {exc.text}" if exc.status else exc.text
        _log(f"::error::The APK upload failed ({what})")
        return EXIT_NOT_STARTED

    # 3. Start. If the answer to a first try is lost, the scan may be queued
    #    all the same; the next try then says 409, which is fine.
    for attempt in range(_START_TRIES):
        try:
            _api("POST", f"{api_url}/v1/scans/{scan_id}/start", token)
            break
        except ApiError as exc:
            if exc.status == 409 and attempt > 0:
                break
            _log(f"::error::{explain(exc.status, exc.detail, app_url)}")
            return EXIT_NOT_STARTED
        except TransientError as exc:
            if attempt == _START_TRIES - 1:
                _log(f"::error::Atomic could not be reached to start the scan ({exc})")
                return EXIT_NOT_STARTED
            sleep(_POLL_SECONDS)
    _log(f"::notice::Atomic scan started: {scan_url}")

    # 4. Follow the findings until the scan ends.
    cursor = 0
    findings: dict[int, dict] = {}
    page: dict[str, Any] = {}
    status = "queued"
    bad = 0
    while True:
        if clock() >= deadline:
            _log(f"::error::The scan did not finish within {wait_timeout}s: {scan_url}")
            return EXIT_NOT_FINISHED
        try:
            page = _api(
                "GET",
                f"{api_url}/v1/scans/{scan_id}/findings?since={cursor}&limit={_PAGE}",
                token,
            )
        except ApiError as exc:
            if exc.status not in (502, 503, 504):
                _log(f"::error::{explain(exc.status, exc.detail, app_url)}")
                return EXIT_NOT_FINISHED
            bad += 1
        except TransientError:
            bad += 1
        else:
            bad = 0
            items = page.get("items", [])
            for f in items:
                findings[f["seq"]] = f
            seen_up_to = cursor
            cursor = page.get("next_cursor", cursor)
            status = str(page.get("scan_status", status))
            if is_terminal(status):
                # The scan is over, but a full page may have more behind it: read
                # on at once until a page comes back short. (Judging the build on
                # the first page alone let a finding beyond it pass the gate.)
                if len(items) >= _PAGE and cursor != seen_up_to:
                    continue
                break
        if bad >= _MAX_BAD_POLLS:
            _log(f"::error::Lost contact with Atomic while the scan ran: {scan_url}")
            return EXIT_NOT_FINISHED
        sleep(_POLL_SECONDS)

    if status != "succeeded":
        _log(f"::error::The scan ended '{status}': {page.get('error') or 'no detail'}")
        _write_github(env, scan_id, scan_url, 0)
        return EXIT_NOT_FINISHED

    # 5. SARIF, before the verdict: a failing build still gets its alerts.
    if sarif_out:
        try:
            sarif = _download(
                f"{api_url}/v1/scans/{scan_id}/export?format=sarif&profile=code-scanning", token
            )
        except (ApiError, TransientError) as exc:
            _log(f"::warning::Could not fetch SARIF ({exc})")
        else:
            with open(sarif_out, "wb") as fh:
                fh.write(sarif)
            _log(f"::notice::SARIF written to {sarif_out}")

    if mapping_sent:
        _mapping_outcome(list(findings.values()))
    limits = _limits(page)
    _warn_limits(limits, mapping_sent)

    # 6. The verdict.
    failed, counts, blocking = gate_result(list(findings.values()), fail_on)
    summary = ", ".join(f"{counts[s]} {s}" for s in reversed(_SEVERITY_ORDER) if counts[s])
    _log(f"::notice::Atomic found {summary or 'no vulnerabilities'}: {scan_url}")
    _write_github(env, scan_id, scan_url, blocking)
    if failed:
        verdict = f"{blocking} finding(s) at or above '{fail_on}'"
        _write_summary(env, scan_url, counts, f"**Failed:** {verdict}.", limits)
        _log(f"::error::{verdict}, failing the build")
        return EXIT_GATE
    _write_summary(env, scan_url, counts, f"**Passed:** nothing at or above '{fail_on}'.", limits)
    _log(f"Atomic scan passed: no findings at or above '{fail_on}'.")
    return EXIT_PASSED


if __name__ == "__main__":
    sys.exit(main())
