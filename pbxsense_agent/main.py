from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timedelta
from html import escape
from pathlib import Path
from urllib.parse import urlencode, urlparse

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.responses import Response, StreamingResponse

from .connectors import connector_for_settings
from .collected_state import CollectedHomeState
from .daily_summary import DailySummaryTracker
from .credentials import AppCredentials, CredentialStorageError
from .browser_icon import favicon_ico
from .diagnostics_page import diagnostics_sections
from .page_status import capability_statuses, push_pairing_status, readable_timestamp, readable_iso_timestamp, page_timezone
from .endpoint_roles import role_store
from .browser_access import BrowserAccessGrants
from .history_collection import (
    HistoryCollector, file_signature as _file_signature,
    voicemail_signature as _voicemail_signature, history_paths, security_log_path,
)
from .signal_collection import SignalCollector
from .diagnostics import connector_diagnostic_statuses
from .history import (
    cucm_history_diagnostics,
    history_diagnostics,
    security_diagnostics,
)
from .internet_relay import SecureInternetRelay
from .live import home_live_events
from .mock import mock_snapshot
from .network import is_loopback_host, is_private_or_loopback_host, is_trusted_lan_host
from .pulse import (
    ActivityTracker,
    EndpointAvailabilitySignalTracker,
    EndpointAggregateTipTracker,
    SignalNotificationEpisodeTracker,
    _now,
    build_home_payload,
)
from .presence_history import EndpointLastActiveTracker
from .recordings import RecordingResponse, find_recording
from .relay import AgentRelay
from .relay import PRESENCE_HEARTBEAT_INTERVAL_SECONDS
from .settings import AgentSettings
from .version import AGENT_RELEASE_CHANNEL, AGENT_VERSION
from .snapshot_runtime import SnapshotRuntime

settings = AgentSettings.from_env()
logger = logging.getLogger("pbxsense_agent.runtime")
connector = connector_for_settings(settings)
activity_tracker = ActivityTracker(
    phone_outage_confirmation=timedelta(
        seconds=settings.endpoint_outage_confirmation_seconds
    ),
    phone_recovery_confirmation=timedelta(
        seconds=settings.endpoint_recovery_confirmation_seconds
    )
)
endpoint_availability_tracker = EndpointAvailabilitySignalTracker(
    outage_confirmation=timedelta(
        seconds=settings.endpoint_outage_confirmation_seconds
    ),
    recovery_confirmation=timedelta(
        seconds=settings.endpoint_recovery_confirmation_seconds
    ),
)
trunk_availability_tracker = EndpointAvailabilitySignalTracker(
    outage_confirmation=timedelta(
        seconds=settings.trunk_outage_confirmation_seconds
    ),
    recovery_confirmation=timedelta(0),
    role="trunk",
)
endpoint_aggregate_tip_tracker = EndpointAggregateTipTracker(
    timedelta(seconds=max(0, settings.quality_frequency_seconds))
)
endpoint_last_active_tracker = EndpointLastActiveTracker(settings.endpoint_activity_path)
_signal_collector = SignalCollector(
    activity=activity_tracker, endpoints=endpoint_availability_tracker,
    trunks=trunk_availability_tracker, aggregate_tip=endpoint_aggregate_tip_tracker,
    last_active=endpoint_last_active_tracker,
    daily=DailySummaryTracker(settings.daily_summary_path,
        history_seconds=settings.history_poll_seconds,
        queue_gap_seconds=max(10, settings.snapshot_poll_seconds * 3 + settings.timeout_seconds),
        identity=f"{settings.pbx_type}|{settings.host}|{settings.freeswitch_host}|{settings.yeastar_base_url}|{settings.cucm_host}|{settings.grandstream_ami_host}|{settings.timezone}") if settings.pbx_type != "mock" else None,
)
signal_notification_episode_tracker = SignalNotificationEpisodeTracker()
push_relay = AgentRelay(
    url=settings.relay_url,
    identity_path=settings.relay_identity_path,
    display_name=settings.display_name,
    timeout_seconds=settings.relay_timeout_seconds,
    enrollment_ticket=settings.relay_enrollment_ticket,
    storage_secret=settings.relay_state_key or settings.token,
    legacy_storage_secrets=(settings.token,) if settings.relay_state_key else (),
    device_observer=lambda devices: _credentials().sync_devices(devices),
)
internet_relay = SecureInternetRelay(
    enabled=settings.internet_relay_enabled,
    exchange=push_relay.secure_exchange,
    agent_version=AGENT_VERSION,
    snapshot_provider=lambda: _home_payload(),
    snapshot_publisher=push_relay.publish_secure_snapshot,
)
app = FastAPI(title="PBXSense Agent", version=AGENT_VERSION)
AGENT_STARTED_AT = time.time()
LOCAL_WEB_COOKIE = "pbxsense_agent_local_web"
LOCAL_WEB_COOKIE_MAX_AGE_SECONDS = 8 * 60 * 60
LIVE_INTERVAL_SECONDS = 1
LIVE_HEARTBEAT_INTERVAL_SECONDS = 10
SNAPSHOT_POLL_INTERVAL_SECONDS = settings.snapshot_poll_seconds
HISTORY_POLL_INTERVAL_SECONDS = settings.history_poll_seconds
RELAY_PUBLISH_INTERVAL_SECONDS = 5
_snapshot_task: asyncio.Task[None] | None = None
_relay_publish_task: asyncio.Task[None] | None = None
_relay_heartbeat_task: asyncio.Task[None] | None = None
_internet_relay_task: asyncio.Task[None] | None = None
_watchdog_task: asyncio.Task[None] | None = None
_snapshot_runtime: SnapshotRuntime[CollectedHomeState] = SnapshotRuntime(
    collect=lambda: _collect_home_state(),
    build_payload=lambda state, hours: _home_payload_from_state(state, moment_hours=hours),
    stale_after=max(10.0, settings.snapshot_poll_seconds * 3 + settings.timeout_seconds),
    stall_after=max(30.0, settings.timeout_seconds * 20),
)
_browser_bootstrap_lock = threading.Lock()
_browser_access_grants = BrowserAccessGrants()
_app_credentials: AppCredentials | None = None
_app_credentials_lock = threading.Lock()
_history_collector = HistoryCollector(poll_interval=HISTORY_POLL_INTERVAL_SECONDS)
_runtime_lock = threading.Lock()
_runtime_state: dict[str, dict[str, object]] = {}
RUNTIME_ERROR_LOG_INTERVAL_SECONDS = 60
WATCHDOG_INTERVAL_SECONDS = 5


@app.middleware("http")
async def protect_agent_responses(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    return response


@app.exception_handler(CredentialStorageError)
async def credential_storage_error(request: Request, exc: CredentialStorageError):
    return JSONResponse({"detail": "App credential changes could not be saved. Retry after checking storage."},
                        status_code=503)


@app.exception_handler(HTTPException)
async def browser_authorization_error(request: Request, exc: HTTPException):
    if request.method == "GET" and _wants_html(request) and exc.status_code in {401, 403}:
        return HTMLResponse(_browser_access_page(request), status_code=exc.status_code)
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


@app.on_event("startup")
async def start_relay_publisher() -> None:
    global _internet_relay_task, _relay_heartbeat_task, _relay_publish_task, _snapshot_task, _watchdog_task
    if settings.mode != "mock" and not settings.token:
        raise RuntimeError(
            "PBXSENSE_AGENT_TOKEN is required outside mock mode; run the installer "
            "or generate a token before starting the Agent"
        )
    _snapshot_task = asyncio.create_task(_snapshot_loop())
    if settings.relay_url:
        _relay_publish_task = asyncio.create_task(_relay_publish_loop())
        _relay_heartbeat_task = asyncio.create_task(_relay_heartbeat_loop())
        if settings.internet_relay_enabled:
            _internet_relay_task = asyncio.create_task(_internet_relay_loop())
    _watchdog_task = asyncio.create_task(_background_task_watchdog())


@app.on_event("shutdown")
async def stop_relay_publisher() -> None:
    tasks = [
        task
        for task in (
            _snapshot_task,
            _relay_publish_task,
            _relay_heartbeat_task,
            _internet_relay_task,
            _watchdog_task,
        )
        if task is not None
    ]
    for task in tasks:
        task.cancel()
    for task in tasks:
        try:
            await task
        except asyncio.CancelledError:
            pass


async def _snapshot_loop() -> None:
    while True:
        try:
            state = await asyncio.to_thread(_refresh_home_state)
            snapshot = state.snapshot
            _record_runtime_result(
                "snapshot",
                ok=bool(snapshot.reachable),
                error=str(snapshot.error or "") if not snapshot.reachable else "",
            )
        except Exception:
            # Connector failures normally produce an unreachable snapshot. An
            # unexpected parser/filesystem failure must not stop later polls.
            _record_runtime_result(
                "snapshot", ok=False,
                error="The snapshot loop failed unexpectedly.", log_exception=True,
            )
        await asyncio.sleep(SNAPSHOT_POLL_INTERVAL_SECONDS)


async def _relay_publish_loop() -> None:
    while True:
        try:
            payload = await asyncio.to_thread(_home_payload)
            people = payload.get("people", [])
            connection = payload.get("connection", {})
            publish_ok = await asyncio.to_thread(
                push_relay.observe,
                payload.get("signals", []),
                total_phones=len(people) if isinstance(people, list) else 0,
                connection_ok=(
                    isinstance(connection, dict)
                    and connection.get("kind") != "reconnecting"
                ),
            )
            if publish_ok is not None:
                _record_runtime_result("pushRelayPublisher", ok=publish_ok,
                                       error="Relay delivery failed." if not publish_ok else "")
        except Exception:
            _record_runtime_result(
                "pushRelayPublisher", ok=False,
                error="The push relay publisher is temporarily unavailable.",
                log_exception=True,
            )
        await asyncio.sleep(RELAY_PUBLISH_INTERVAL_SECONDS)


async def _relay_heartbeat_loop() -> None:
    """Keep presence independent from PBX polling and signal generation."""
    while True:
        try:
            heartbeat_ok = await asyncio.to_thread(push_relay.heartbeat)
            if heartbeat_ok is not None:
                _record_runtime_result(
                    "pushRelayHeartbeat", ok=heartbeat_ok,
                    error="Relay heartbeat was not accepted." if not heartbeat_ok else "",
                )
        except Exception:
            # Network and enrollment failures are retried on the next cadence.
            _record_runtime_result(
                "pushRelayHeartbeat", ok=False,
                error="The push relay heartbeat is temporarily unavailable.",
                log_exception=True,
            )
        await asyncio.sleep(PRESENCE_HEARTBEAT_INTERVAL_SECONDS)


async def _internet_relay_loop() -> None:
    while True:
        try:
            relay_ok = await asyncio.to_thread(internet_relay.poll)
            if relay_ok is not None:
                _record_runtime_result("internetRelay", ok=relay_ok,
                                       error="The secure relay exchange failed." if not relay_ok else "")
        except Exception:
            _record_runtime_result(
                "internetRelay", ok=False,
                error="The Internet Relay poll is temporarily unavailable.",
                log_exception=True,
            )
        await asyncio.sleep(settings.internet_relay_poll_seconds)


async def _background_task_watchdog() -> None:
    global _internet_relay_task, _relay_heartbeat_task, _relay_publish_task, _snapshot_task
    while True:
        await asyncio.sleep(WATCHDOG_INTERVAL_SECONDS)
        tasks: list[tuple[str, str, object]] = [
            ("snapshot", "_snapshot_task", _snapshot_loop),
        ]
        if settings.relay_url:
            tasks.extend([
                ("pushRelayPublisher", "_relay_publish_task", _relay_publish_loop),
                ("pushRelayHeartbeat", "_relay_heartbeat_task", _relay_heartbeat_loop),
            ])
            if settings.internet_relay_enabled:
                tasks.append(("internetRelay", "_internet_relay_task", _internet_relay_loop))
        for name, variable, factory in tasks:
            task = globals().get(variable)
            if isinstance(task, asyncio.Task) and not task.done():
                continue
            error = "Background task stopped unexpectedly and was restarted."
            if isinstance(task, asyncio.Task) and not task.cancelled():
                try:
                    task.exception()
                except (asyncio.CancelledError, asyncio.InvalidStateError):
                    pass
            _record_runtime_result(name, ok=False, error=error, log_exception=True)
            globals()[variable] = asyncio.create_task(factory())


def _record_runtime_result(
    name: str,
    *,
    ok: bool,
    error: str = "",
    log_exception: bool = False,
) -> None:
    now_wall = time.time()
    now_monotonic = time.monotonic()
    should_log = False
    with _runtime_lock:
        state = _runtime_state.setdefault(name, {})
        state["lastCompletedAt"] = now_wall
        if ok:
            state["lastSuccessAt"] = now_wall
            state["consecutiveFailures"] = 0
            state["lastError"] = ""
        else:
            state["lastFailureAt"] = now_wall
            state["consecutiveFailures"] = int(state.get("consecutiveFailures", 0)) + 1
            state["lastError"] = error[:500] or "Unknown background-task failure."
            last_log_at = float(state.get("lastLogAtMonotonic", 0.0))
            should_log = now_monotonic - last_log_at >= RUNTIME_ERROR_LOG_INTERVAL_SECONDS
            if should_log:
                state["lastLogAtMonotonic"] = now_monotonic
    if should_log:
        logger.error("%s loop failure: %s", name, error or "unknown error", exc_info=log_exception)


def _runtime_diagnostics() -> dict[str, object]:
    with _runtime_lock:
        result = {name: dict(value) for name, value in _runtime_state.items()}
    result.setdefault("snapshot", {}).update(_snapshot_runtime.diagnostics())
    return result


def _readiness() -> tuple[bool, str]:
    with _runtime_lock:
        snapshot = dict(_runtime_state.get("snapshot", {}))
    last_completed = float(snapshot.get("lastCompletedAt", 0.0))
    stale_after = max(
        10.0,
        settings.snapshot_poll_seconds * 3 + settings.timeout_seconds,
    )
    if last_completed <= 0:
        return False, "The first PBX snapshot has not completed."
    if time.time() - last_completed > stale_after:
        return False, "The PBX snapshot loop is stale."
    if int(snapshot.get("consecutiveFailures", 0)) > 0:
        return False, str(snapshot.get("lastError") or "The PBX connector is unavailable.")
    return True, "The Agent is polling the PBX normally."


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    _require_token(request)
    diagnostics = _agent_status()
    ok = diagnostics["ok"]
    status_text = "Connected" if ok else "Needs attention"
    status_detail = (
        f"The Agent can talk to {settings.display_name} and PBXSense can use live snapshots."
        if ok
        else f"The Agent is running, but {settings.display_name} still needs a little attention."
    )
    state = _refresh_home_state(only_if_missing=True)
    stale = (time.time() - state.observed_at.timestamp()) > max(10, settings.snapshot_poll_seconds * 3 + settings.timeout_seconds)
    if stale or not state.snapshot.reachable:
        ok = False
        status_text = "Needs attention"
        status_detail = "PBX updates are unavailable or stale. Open Diagnostics for the detailed checks."
    capabilities = ''.join(
        f'<div class="capability"><span>{label}</span><span class="capability-state {style}">{text}</span></div>'
        for label, text, style in capability_statuses(state.snapshot, stale=stale, pbx_type=settings.pbx_type)
    )
    unknown_count = sum(e.role == "unknown" for e in state.snapshot.endpoints)
    if unknown_count:
        roles_html = (f'<section class="panel"><div class="status attention"><span class="dot"></span>'
                      f'<span>{unknown_count} endpoint{"s need" if unknown_count != 1 else " needs"} classification</span></div>'
                      '<a class="button" href="/endpoints">Manage endpoint roles</a></section>')
    else:
        roles_html = ('<section class="panel"><div class="section-heading">Endpoint roles</div>'
                      '<p>Review how endpoints are classified as phones or trunks.</p>'
                      '<a class="button" href="/endpoints">Manage endpoint roles</a></section>')
    with _runtime_lock:
        last_success = _runtime_state.get("snapshot", {}).get("lastSuccessAt", 0)
    if state.snapshot.reachable and not stale:
        last_success = state.observed_at.timestamp()
    def timestamp(value):
        return readable_timestamp(value, settings.timezone)

    return _page(
        title="PBXSense Agent",
        body=f"""
          <section class="hero-card">
            {_brand_html()}
            <div class="status {'ok' if ok else 'attention'}">
              <span class="dot"></span>
              <span>{status_text}<small>{status_detail}</small></span>
            </div>
            {_agent_navigation_html(request, current="home", primary="pair")}
            <section class="panel"><div class="section-heading">PBX capabilities</div>{capabilities}
              <p class="status-note">Available means the data source works, not that every phone or trunk is healthy. Empty call or queue lists can still be available. Detailed checks are in Diagnostics.</p>
              <dl class="diagnostics"><div><dt>Last successful PBX update</dt><dd>{escape(timestamp(last_success))}</dd></div>
              <div><dt>Agent running since</dt><dd>{escape(timestamp(AGENT_STARTED_AT))}</dd></div>
              <div><dt>Time basis</dt><dd>{escape(page_timezone(settings.timezone)[1])}</dd></div></dl></section>
            {roles_html}
            {_agent_footer_html()}
          </section>
        """,
    )


def _browser_access_page(request: Request) -> str:
    protected = _browser_session_transport_allowed(request)
    instruction = (
        '<form id="browser-access-form"><label for="access-code">Single-use access code</label>'
        '<p><input id="access-code" type="password" autocomplete="off" maxlength="256" required></p>'
        '<button type="submit">Authorize this browser</button></form>'
        if protected else
        '<p>For your safety, access codes cannot be entered over plain LAN HTTP. '
        'Use the Agent\'s private HTTPS address, or an SSH tunnel and open '
        '<code>http://localhost:8765/session</code>. Alternatively, the server administrator '
        'can explicitly enable trusted-LAN HTTP, accepting its interception risk. '
        'Do not paste permanent credentials into the address bar.</p>'
    )
    return _page(title="Authorize PBXSense Agent", body=f"""
      <section class="hero-card">
        <style>#access-code {{ max-width:100%; padding:12px; border:1px solid #6d604b;
        border-radius:10px; background:#151310; color:#fff; font:inherit; }}
        button {{ padding:12px 18px; border:0; border-radius:10px; background:#b8c48d;
        color:#151310; font:inherit; cursor:pointer; }}</style>
        <h1>Authorize this browser</h1>
        <p class="subtitle">This PC does not have administrator access yet.</p>
        <p>On an already-authorized PC, open the Agent home page and choose
        <strong>Authorize a browser</strong>. Share its single-use code with this PC.
        Codes expire after 15 minutes and stop working after use or an Agent restart.</p>
        {instruction}
        <p>If no browser is authorized, the server administrator can rerun the installer
        or Docker setup to obtain a fresh secure setup link. The Agent token is not needed here.</p>
        <p id="session-status" role="status"></p>
        <script>
        const form = document.getElementById('browser-access-form');
        if (!form) window.history.replaceState(null, '', window.location.pathname);
        if (form) form.addEventListener('submit', async (event) => {{
          event.preventDefault();
          const input = document.getElementById('access-code');
          const token = input.value.trim(); input.value = '';
          try {{
            const response = await fetch('/session', {{method:'POST', credentials:'same-origin',
              headers:{{Authorization:`Bearer ${{token}}`}}}});
            if (!response.ok) throw new Error();
            window.location.replace('/');
          }} catch (_) {{ document.getElementById('session-status').textContent =
            'The code was not accepted. It may have expired or already been used. Request a new code.'; }}
        }});
        </script>
      </section>""")


@app.get("/browser-access", response_class=HTMLResponse, include_in_schema=False)
def browser_access(request: Request):
    _require_token(request)
    return HTMLResponse(_page(title="Authorize a browser", body="""
      <section class="hero-card"><h1>Authorize a browser</h1>
      <style>#access-code {overflow-wrap:anywhere;user-select:all;}</style>
      <p>Only share this code with someone who should have full administrator access.
      It works once, expires after 15 minutes, and is invalidated by an Agent restart.</p>
      <div class="actions">
        <button id="create-code" class="button primary" type="button">Create access code</button>
        <a class="button" href="/">Agent status</a>
      </div>
      <p><output id="access-code"></output></p><p id="access-status" role="status"></p>
      <script>document.getElementById('create-code').addEventListener('click', async () => {
        document.getElementById('access-code').textContent = '';
        try {
          const response = await fetch('/browser-access', {method:'POST', credentials:'same-origin'});
          if (!response.ok) throw new Error();
          const result = await response.json();
          document.getElementById('access-code').textContent = result.code;
          document.getElementById('access-status').textContent = 'Enter this code on the new PC over private HTTPS or an SSH tunnel.';
        } catch (_) {document.getElementById('access-status').textContent = 'Could not create a code. Refresh this authorized browser or wait for pending codes to expire.';}
      });</script></section>"""))


@app.post("/browser-access", include_in_schema=False)
def create_browser_access(request: Request):
    if not settings.token or not _has_valid_local_web_cookie(request):
        raise HTTPException(status_code=403, detail="Administrator browser session required")
    _require_safe_cookie_mutation(request)
    try:
        code = _browser_access_grants.issue()
    except ValueError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return JSONResponse({"code": code, "expiresInSeconds": 900})


def _browser_session_fragment_script() -> str:
    return """
      <script>
      (() => {
        const token = new URLSearchParams(window.location.hash.slice(1)).get('token') || '';
        window.history.replaceState(null, '', window.location.pathname);
        if (!token) return;
        const status = document.getElementById('session-status');
        status.textContent = 'Authorizing this browser...';
        fetch('/session', {method:'POST', credentials:'same-origin',
          headers:{Authorization:`Bearer ${token}`}})
          .then(response => {
            if (!response.ok) throw new Error();
            window.location.replace('/');
          }).catch(() => {
            status.textContent = 'The setup link has expired or already been used. Request a new code or setup link.';
          });
      })();
      </script>
    """


def _page(*, title: str, body: str) -> str:
    warning = (
        '<div class="status attention" role="note" style="margin:0 0 8px">'
        'Trusted-LAN HTTP is enabled. HTTP administrator sessions are not encrypted; '
        'use only on a trusted private network and never expose this Agent publicly.</div>'
        if settings.trusted_lan_http else ""
    )
    return f"""<!doctype html>
    <html lang="en">
      <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <link rel="icon" href="/favicon.svg" type="image/svg+xml">
          <link rel="alternate icon" href="/favicon.ico" type="image/x-icon">
        <title>{escape(title)}</title>
        <style>
          :root {{
            color-scheme: dark;
            --bg: #151310;
            --panel: #211d18;
            --panel-soft: #2a241e;
            --ink: #f8efe0;
            --muted: #c1ad93;
            --line: #493c2f;
            --sage: #8eb486;
            --sage-dark: #263b2b;
            --coral: #f09a83;
            --gold: #d8ae62;
          }}
          * {{ box-sizing: border-box; }}
          body {{
            margin: 0;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            background:
              radial-gradient(circle at top left, rgba(216, 174, 98, 0.16), transparent 30rem),
              radial-gradient(circle at bottom right, rgba(142, 180, 134, 0.12), transparent 34rem),
              linear-gradient(180deg, #18140f 0%, var(--bg) 100%);
            color: var(--ink);
          }}
          main {{
            min-height: 100vh;
            width: 100%;
            max-width: 920px;
            margin: 0 auto;
            padding: 42px 20px;
            display: grid;
            align-items: center;
            grid-template-columns: minmax(0, 1fr);
          }}
          .page-content {{ width: 100%; min-width: 0; }}
          .hero-card, .json-card {{
            width: 100%;
            min-width: 0;
            overflow-wrap: anywhere;
            background: rgba(33, 29, 24, 0.94);
            border: 1px solid var(--line);
            border-radius: 26px;
            padding: 28px;
            box-shadow: 0 18px 46px rgba(0, 0, 0, 0.34);
          }}
          .brand {{
            display: flex;
            align-items: center;
            gap: 14px;
            margin-bottom: 24px;
          }}
          .mark {{
            width: 52px;
            height: 52px;
            display: grid;
            place-items: center;
            border-radius: 18px;
            background: #152d26;
            color: #75d49b;
            box-shadow: inset 0 0 0 1px rgba(117, 212, 155, 0.24);
          }}
          .mark svg {{ width: 30px; height: 30px; }}
          h1 {{ margin: 0; font-size: clamp(30px, 6vw, 44px); letter-spacing: 0; }}
          .subtitle {{ margin: 4px 0 0; color: var(--muted); font-weight: 650; }}
          .status {{
            display: flex;
            align-items: center;
            gap: 14px;
            margin: 18px 0 22px;
            padding: 16px;
            border-radius: 20px;
            font-weight: 750;
          }}
          .status.ok {{ background: rgba(142, 180, 134, 0.17); color: #b7d6af; }}
          .status.empty {{ background: rgba(216, 174, 98, 0.17); color: #efd08d; }}
          .status.attention {{ background: rgba(240, 154, 131, 0.17); color: #ffb29f; }}
          .dot {{
            width: 14px;
            height: 14px;
            border-radius: 50%;
            background: currentColor;
            box-shadow: 0 0 0 7px rgba(142, 180, 134, 0.14);
            flex: 0 0 auto;
          }}
          .status small {{
            display: block;
            margin-top: 2px;
            color: var(--muted);
            font-weight: 600;
          }}
          .actions {{
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            margin-top: 18px;
          }}
          .button {{
            font-family: inherit;
            font-size: inherit;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            min-height: 42px;
            padding: 0 16px;
            border-radius: 999px;
            background: #30281f;
            color: #d9c8ad;
            text-decoration: none;
            font-weight: 800;
            border: 1px solid var(--line);
          }}
          .button.primary {{
            background: var(--sage);
            color: #11170f;
            border-color: transparent;
          }}
          .panel {{
            min-width: 0;
            margin-top: 24px;
            padding: 18px;
            border: 1px solid var(--line);
            border-radius: 20px;
            background: var(--panel-soft);
          }}
          .pairing-code {{
            padding: 14px;
            border-radius: 16px;
            background: #191612;
            border: 1px solid var(--line);
            color: var(--muted);
            overflow-wrap: anywhere;
            font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
            font-size: 12px;
          }}
          button.button {{ cursor: pointer; }}
          .button.danger {{
            background: rgba(240, 154, 131, 0.12);
            color: #ffb29f;
            border-color: rgba(240, 154, 131, 0.34);
          }}
          .pairing-text-row {{
            display: grid;
            grid-template-columns: minmax(0, 1fr) 44px;
            gap: 10px;
            align-items: stretch;
            margin-top: 18px;
          }}
          .pairing-text-toggle summary {{ cursor: pointer; margin: 12px 0; }}
          .endpoint-heading {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }}
          .endpoint-heading h3 {{ margin: 0; overflow-wrap: anywhere; min-width: 0; }}
          .endpoint-role {{ display: inline-flex; align-items: center; gap: 7px; padding: 5px 10px; border-radius: 999px; border: 1px solid; font-size: 12px; font-weight: 600; white-space: nowrap; }}
          .endpoint-role::before {{ content: ''; width: 6px; height: 6px; border-radius: 50%; background: currentColor; }}
          .endpoint-role-phone {{ color: #a9d6f5; background: rgba(89, 168, 224, .10); border-color: rgba(89, 168, 224, .28); }}
          .endpoint-role-trunk {{ color: #a8dcc0; background: rgba(102, 190, 143, .10); border-color: rgba(102, 190, 143, .28); }}
          .endpoint-role-unknown {{ color: #e9ca91; background: rgba(211, 167, 85, .10); border-color: rgba(211, 167, 85, .28); }}
          .capability {{ display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 10px 0; flex-wrap: wrap; }}
          .capability-state {{ font-size: 12px; padding: 4px 9px; border-radius: 999px; background: rgba(255,255,255,.05); }}
          .capability-state.ok {{ color: #a8dcc0; }}
          .capability-state.attention {{ color: #e9ca91; }}
          .capability-state.neutral, .status-note, .secondary-link {{ color: #b7aca1; }}
          .status-note {{ font-size: 12px; line-height: 1.6; }}
          .button.selected {{ background: #443c2e; border-color: #c4a76b; box-shadow: inset 0 0 0 1px #c4a76b; color: #f4dfb5; }}
          .copy-button {{
            position: relative;
            display: grid;
            place-items: center;
            padding: 0;
            border: 1px solid var(--line);
            border-radius: 16px;
            background: #30281f;
            color: var(--ink);
            cursor: pointer;
          }}
          .copy-button:hover {{ background: #3a3026; }}
          .copy-button svg {{ width: 19px; height: 19px; }}
          .copy-feedback {{
            position: absolute;
            right: -2px;
            bottom: calc(100% + 10px);
            padding: 7px 10px;
            border: 1px solid var(--line);
            border-radius: 10px;
            background: #30281f;
            color: var(--ink);
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
            font-size: 12px;
            font-weight: 750;
            line-height: 1;
            white-space: nowrap;
            opacity: 0;
            pointer-events: none;
            transform: translateY(4px) scale(0.96);
            transition: opacity 150ms ease, transform 150ms ease;
          }}
          .copy-feedback::after {{
            content: "";
            position: absolute;
            top: 100%;
            right: 14px;
            border: 6px solid transparent;
            border-top-color: #30281f;
          }}
          .copy-feedback.visible {{
            opacity: 1;
            transform: translateY(0) scale(1);
          }}
          .qr {{
            width: min(280px, 100%);
            margin-top: 18px;
            padding: 12px;
            border-radius: 20px;
            background: #fffaf1;
            border: 1px solid #6a5742;
          }}
          .qr svg {{ width: 100%; height: auto; display: block; }}
          .section-heading {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 8px;
            font-weight: 850;
          }}
          .section-heading small {{
            color: var(--muted);
            font-weight: 750;
          }}
          .diagnostics {{ margin: 0; }}
          .diagnostic-section > summary {{ cursor: pointer; font-size: 18px; font-weight: 750; }}
          .diagnostic-section[open] > summary {{ margin-bottom: 14px; }}
          .diagnostics div {{
            display: grid;
            grid-template-columns: minmax(86px, 0.45fr) minmax(0, 1fr);
            gap: 16px;
            padding: 10px 0;
            border-bottom: 1px solid #3d3228;
          }}
          .diagnostics div:last-child {{ border-bottom: 0; }}
          .device-list {{ display: grid; gap: 12px; margin-top: 24px; }}
          .device-card {{
            padding: 16px;
            border: 1px solid var(--line);
            border-radius: 18px;
            background: #191612;
          }}
          .device-card-header {{
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 14px;
            margin-bottom: 12px;
          }}
          .device-card-title {{ min-width: 0; }}
          .device-card h2 {{ margin: 0 0 4px; font-size: 18px; }}
          .device-card p {{ margin: 0; color: var(--muted); }}
          .device-card .diagnostics div {{ grid-template-columns: minmax(100px, 0.4fr) 1fr; }}
          .device-actions {{ flex: 0 0 auto; margin: 0; }}
          .device-actions .button {{ min-height: 36px; padding: 0 13px; }}
          dt {{ color: var(--muted); }}
          dd {{ margin: 0; font-weight: 650; overflow-wrap: anywhere; }}
          .footer {{
            display: flex;
            align-items: end;
            justify-content: space-between;
            gap: 16px;
            margin-top: 18px;
            color: var(--muted);
            font-size: 13px;
          }}
          .footer-meta {{ display: grid; gap: 3px; }}
          .footer small {{ font-size: inherit; }}
          .footer-actions {{
            display: inline-flex;
            align-items: center;
            gap: 10px;
            flex: 0 0 auto;
          }}
          .discord-badge {{
            display: inline-flex;
            align-items: center;
            gap: 7px;
            min-height: 40px;
            padding: 0 14px;
            border: 1px solid rgba(255, 255, 255, 0.14);
            border-radius: 999px;
            background: #5865f2;
            color: #fff;
            text-decoration: none;
            font-size: 13px;
            font-weight: 800;
            box-shadow: 0 8px 22px rgba(88, 101, 242, 0.22);
            transition: background-color 180ms ease, border-color 180ms ease, transform 180ms ease;
          }}
          .discord-badge svg {{ width: 18px; height: 18px; fill: currentColor; }}
          .discord-badge:hover {{
            border-color: rgba(255, 255, 255, 0.28);
            background: #6875f5;
            color: #fff;
            transform: translateY(-1px);
          }}
          pre {{
            margin: 24px 0 0;
            padding: 18px;
            border-radius: 18px;
            background: #100d0a;
            color: #f8efe0;
            overflow: auto;
            line-height: 1.55;
            font-size: 13px;
          }}
          code {{ font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace; }}
          @media (max-width: 520px) {{
            main {{ align-items: start; padding-top: 24px; }}
            .hero-card, .json-card {{ padding: 22px; border-radius: 22px; }}
            .footer {{ align-items: start; }}
            .footer-actions {{ flex-wrap: wrap; justify-content: end; }}
            .diagnostics div {{ grid-template-columns: 1fr; gap: 3px; }}
            .footer {{ align-items: center; }}
          }}
        </style>
      </head>
      <body>
        <main>
          <div class="page-content">{warning}{body}</div>
        </main>
      </body>
    </html>"""


@app.get("/health")
def health() -> dict[str, str]:
    """Backward-compatible process liveness probe."""
    return {
        "status": "ok",
        "service": "pbxsense-agent",
    }


@app.get("/health/live")
def health_live() -> dict[str, str]:
    """Unauthenticated process liveness probe without operational details."""
    return {"status": "ok", "service": "pbxsense-agent"}


@app.get("/health/ready")
def health_ready() -> JSONResponse:
    """Report whether the PBX polling path is current and usable."""
    ready, detail = _readiness()
    return JSONResponse(
        {"status": "ready" if ready else "not_ready", "service": "pbxsense-agent", "detail": detail},
        status_code=200 if ready else 503,
    )


@app.get("/favicon.svg", include_in_schema=False)
def favicon() -> Response:
    return Response(_beacon_svg(), media_type="image/svg+xml")


@app.get("/favicon.ico", include_in_schema=False)
def browser_favicon() -> Response:
    return Response(favicon_ico(), media_type="image/x-icon", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/session", response_class=HTMLResponse, include_in_schema=False)
def browser_session(request: Request):
    """Render a token-free browser bootstrap page on a protected transport."""
    if not settings.token:
        return RedirectResponse("/", status_code=303)
    if not _browser_session_transport_allowed(request):
        return HTMLResponse(_browser_access_page(request), status_code=403)
    # Fragments never reach the server. A setup link auto-submits client-side;
    # without one, the same page offers manual short-lived code entry.
    return HTMLResponse(_browser_access_page(request).replace(
        "</section>", _browser_session_fragment_script() + "</section>", 1,
    ))


@app.post("/session", include_in_schema=False)
async def authorize_browser_session(request: Request) -> JSONResponse:
    """Exchange a fragment-supplied bearer token for the local admin cookie."""
    if not settings.token:
        return JSONResponse({"authorized": True})
    if not _browser_session_transport_allowed(request):
        raise HTTPException(
            status_code=403,
            detail="Browser setup requires loopback HTTP, private HTTPS, or explicitly enabled trusted-LAN HTTP",
        )
    authorization = request.headers.get("authorization", "")
    bootstrap_token = (
        authorization[7:].strip()
        if authorization.lower().startswith("bearer ")
        else ""
    )
    try:
        authorized = _browser_access_grants.consume(bootstrap_token) or _consume_browser_bootstrap(bootstrap_token)
    except OSError as exc:
        raise HTTPException(
            status_code=503, detail="Browser setup state could not be saved"
        ) from exc
    if not authorized:
        raise HTTPException(
            status_code=401, detail="Browser setup credential is invalid or expired"
        )
    response = JSONResponse({"authorized": True})
    response.set_cookie(
        LOCAL_WEB_COOKIE,
        _local_web_cookie_value(),
        max_age=LOCAL_WEB_COOKIE_MAX_AGE_SECONDS,
        httponly=True,
        secure=_local_web_cookie_secure(request),
        samesite="strict",
    )
    return response


@app.get("/home")
def home(request: Request):
    _require_token(request)
    payload = _home_payload(moment_hours=_moment_hours(request))
    if _wants_html(request):
        return HTMLResponse(_json_page(request, "PBXSense home snapshot", payload))
    return JSONResponse(payload)


@app.get("/pair", response_class=HTMLResponse)
def pair(request: Request):
    _require_token(request)
    payload = _pairing_payload(request)
    qr_svg = _qr_svg(payload)
    relay_status = push_relay.status()
    registration_attempt_revision = int(
        relay_status.get("deviceRegistrationAttemptRevision", 0)
    )
    registration_revision = int(relay_status.get("deviceRegistrationRevision", 0))
    initial_device_revision = _registered_device_revision(push_relay.devices())
    apps_query = {"waitForDevice": "1"}
    paired_apps_url = "/apps?" + urlencode(apps_query)
    relay_degraded = (
        relay_status.get("configured") is True
        and "activation=" not in payload
    )
    pairing_attention = relay_degraded
    if relay_status.get("enrolled") is True:
        pairing_status = "Pair another app"
        pairing_detail = (
            "Scan this QR on the additional phone. It will register its own push-notification device with this Agent."
            if not relay_degraded
            else "This QR supports local pairing only. Refresh before scanning to include closed-app push setup."
        )
    elif relay_degraded:
        pairing_status = "Local pairing ready"
        pairing_detail = (
            "The push relay is temporarily unavailable. Local pairing still works; refresh before pairing to include closed-app push."
        )
    else:
        pairing_status = "Pairing ready"
        pairing_detail = "Scan this QR with PBXSense setup, or paste the pairing text."
    return _page(
        title="Pair PBXSense",
        body=f"""
          <section class="hero-card">
            {_brand_html()}
            <div id="pairing-status" class="status {'attention' if pairing_attention else 'ok'}">
              <span class="dot"></span>
              <span>{pairing_status}<small>{pairing_detail}</small></span>
            </div>
            {_agent_navigation_html(
                request,
                current="pair",
                primary="apps",
                excluded=("diagnostics",),
            )}
            <div class="qr">{qr_svg}</div>
            <details class="pairing-text-toggle">
              <summary>QR text</summary>
            <div class="pairing-text-row">
              <div id="pairing-text" class="pairing-code">{escape(payload)}</div>
              <button id="copy-pairing-text" class="copy-button" type="button" title="Copy pairing text" aria-label="Copy pairing text">
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <rect x="8" y="8" width="11" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="2"/>
                  <path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>
                </svg>
                <span id="copy-feedback" class="copy-feedback" role="status" aria-live="polite">Copied</span>
              </button>
            </div>
            </details>
            <script>
              (() => {{
                const copyButton = document.getElementById('copy-pairing-text');
                const copyFeedback = document.getElementById('copy-feedback');
                let feedbackTimer;
                copyButton.addEventListener('click', async () => {{
                  const value = document.getElementById('pairing-text').textContent;
                  try {{
                    await navigator.clipboard.writeText(value);
                  }} catch (_) {{
                    const field = document.createElement('textarea');
                    field.value = value;
                    field.style.position = 'fixed';
                    field.style.opacity = '0';
                    document.body.appendChild(field);
                    field.select();
                    document.execCommand('copy');
                    field.remove();
                  }}
                  copyButton.title = 'Copied';
                  copyButton.setAttribute('aria-label', 'Pairing text copied');
                  copyFeedback.classList.add('visible');
                  window.clearTimeout(feedbackTimer);
                  feedbackTimer = window.setTimeout(() => {{
                    copyFeedback.classList.remove('visible');
                    copyButton.title = 'Copy pairing text';
                    copyButton.setAttribute('aria-label', 'Copy pairing text');
                  }}, 1600);
                }});
                const initialRevision = {registration_revision};
                const initialAttemptRevision = {registration_attempt_revision};
                const initialDeviceRevision = {json.dumps(initial_device_revision)};
                const statusUrl = "/push/devices/status";
                const appsUrl = {json.dumps(paired_apps_url)};
                const poll = async () => {{
                  try {{
                    const response = await fetch(statusUrl, {{ cache: 'no-store' }});
                    if (response.ok) {{
                      const status = await response.json();
                      if (Number(status.attemptRevision) > initialAttemptRevision) {{
                        const card = document.getElementById('pairing-status');
                        card.className = 'status ok';
                        card.innerHTML = '<span class="dot"></span><span>Finishing pairing...<small>Waiting for the registered app details.</small></span>';
                      }}
                      if (Number(status.registrationRevision) > initialRevision) {{
                        window.location.replace(appsUrl);
                        return;
                      }}
                      if (status.deviceRevision && status.deviceRevision !== initialDeviceRevision) {{
                        window.location.replace(appsUrl);
                        return;
                      }}
                    }}
                  }} catch (_) {{
                    // Pairing remains usable while the browser or Agent reconnects.
                  }}
                  window.setTimeout(poll, 1500);
                }};
                window.setTimeout(poll, 1500);
              }})();
            </script>
            {_agent_footer_html()}
          </section>
        """,
    )


@app.get("/apps", response_class=HTMLResponse)
def paired_apps(request: Request):
    _require_token(request)
    result = push_relay.devices()
    devices = result.get("devices", [])
    wait_for_device = request.query_params.get("waitForDevice") == "1"
    details = ""
    if result.get("state") == "notEnrolled" and wait_for_device:
        summary = _waiting_for_registered_app()
    elif result.get("state") == "notEnrolled":
        summary = """
          <div class="status empty">
            <span class="dot"></span>
            <span>No registered apps<small>Pair your first app. If this Agent was rebuilt and apps are missing, restore its previous relay identity or pair them again.</small></span>
          </div>
        """
    elif result.get("available") is not True:
        summary = f"""
          <div class="status attention">
            <span class="dot"></span>
            <span>Apps unavailable<small>{escape(str(result.get('error', 'The push relay is unavailable.')))}</small></span>
          </div>
        """
    elif (not isinstance(devices, list) or not devices) and wait_for_device:
        summary = _waiting_for_registered_app()
    elif not isinstance(devices, list) or not devices:
        summary = """
          <div class="status empty">
            <span class="dot"></span>
            <span>No registered apps<small>Pair an app to register it for push notifications.</small></span>
          </div>
        """
    else:
        summary = f"""
          <div class="status ok">
            <span class="dot"></span>
            <span>{len(devices)} registered {'app' if len(devices) == 1 else 'apps'}<small>Push registration details.</small></span>
          </div>
        """
        details = f"""
          <div class="device-list">{''.join(_device_card(device, request) for device in devices if isinstance(device, dict))}</div>
        """
    removal = request.query_params.get("removal", "")
    removal_notice = (
        '<div class="status ok"><span class="dot"></span><span>App removed'
        '<small>This app will no longer receive notifications from this Agent.</small></span></div>'
        if removal == "removed"
        else '<div class="status attention"><span class="dot"></span><span>App was not removed'
        '<small>The relay could not complete the request. Try again.</small></span></div>'
        if removal == "failed"
        else ""
    )
    return _page(
        title="Paired PBXSense apps",
        body=f"""
          <section class="hero-card">
            {_brand_html()}
            {removal_notice}
            {summary}
            {_agent_navigation_html(
                request,
                current="apps",
                primary="pair",
                excluded=("diagnostics",),
                label_overrides={"pair": "Pair another app"},
            )}
            {details}
            {_agent_footer_html()}
          </section>
        """,
    )


@app.post("/apps/remove")
def remove_paired_app(request: Request):
    _require_token(request)
    _require_safe_cookie_mutation(request)
    device_id = request.query_params.get("deviceId", "").strip()
    if device_id:
        listed = push_relay.devices()
        if listed.get("available"):
            _credentials().sync_devices(listed.get("devices", []))
        # Revoke LAN access even when cloud deletion cannot complete.
        _credentials().revoke(device_id)
    removed = bool(device_id) and push_relay.remove_device(
        fcm_token="", relay_device_id=device_id
    )
    query = {"removal": "removed" if removed else "failed"}
    return RedirectResponse("/apps?" + urlencode(query), status_code=303)


def _waiting_for_registered_app() -> str:
    return """
      <div class="status ok">
        <span class="dot"></span>
        <span>Finishing pairing...<small>Waiting for the registered app details.</small></span>
      </div>
      <script>window.setTimeout(() => window.location.reload(), 1500);</script>
    """


def _device_card(device: dict[str, object], request: Request) -> str:
    name = str(device.get("deviceName") or device.get("deviceModel") or "PBXSense app")
    model = str(device.get("deviceModel") or "").strip()
    app_version = str(device.get("appVersion") or "").strip()
    if app_version:
        app_version = app_version.split("+", 1)[0]
    platform = str(device.get("platform") or "Unknown platform")
    os_version = str(device.get("osVersion") or "")
    subtitle = f"{platform.title()}{f' {os_version}' if os_version else ''}"
    notifications = []
    if device.get("meaningfulEnabled", True):
        notifications.append("Meaningful signals")
    if device.get("activityEnabled", True):
        notifications.append("PBX activity")
    rows = {
        "Connection": "Connected now" if device.get("connectedNow") is True else "Not connected recently",
        "Model": model or "Not reported",
        "App version": app_version or "Not reported",
        "Notifications": ", ".join(notifications) if notifications else "Disabled",
        "Last registered": readable_iso_timestamp(device.get("updatedAt"), settings.timezone),
        "Registration ID": str(device.get("id") or "Unknown"),
    }
    revoke_id = str(device.get("revokeId") or "").strip()
    remove_query = {
        "deviceId": revoke_id,
        "csrf": _local_web_csrf_value(),
    }
    remove_action = (
        f'<form class="device-actions" method="post" action="/apps/remove?{urlencode(remove_query)}" '
        'onsubmit="return confirm(\'Remove this app? It will stop receiving notifications from this Agent.\')">'
        '<button class="button danger" type="submit">Remove app</button></form>'
        if revoke_id else ""
    )
    return f"""
      <article class="device-card">
        <div class="device-card-header">
          <div class="device-card-title">
            <h2>{escape(name)}</h2>
            <p>{escape(subtitle)}</p>
          </div>
          {remove_action}
        </div>
        <dl class="diagnostics">{''.join(f'<div><dt>{escape(label)}</dt><dd>{escape(value)}</dd></div>' for label, value in rows.items())}</dl>
      </article>
    """


@app.get("/diagnostics/ami")
def ami_diagnostics(request: Request):
    _require_token(request)
    return _diagnostics_response(request)


@app.get("/diagnostics")
def diagnostics(request: Request):
    _require_token(request)
    return _diagnostics_response(request)


@app.get("/recordings/{recording_id}")
def recording(recording_id: str, request: Request):
    _require_token(request)
    if settings.pbx_type == "yeastar":
        try:
            content, filename, media_type = connector.download_recording(recording_id)
        except OSError as exc:
            raise HTTPException(
                status_code=404,
                detail="The requested recording is unavailable.",
            ) from exc
        safe_filename = filename.replace('"', "'").replace("\r", "").replace("\n", "")
        return StreamingResponse(
            content=content,
            media_type=media_type if media_type != "application/octet-stream" else "audio/wav",
            headers={"Content-Disposition": f'inline; filename="{safe_filename}"'},
        )

    configured_root = _recordings_path()
    try:
        root = Path(configured_root).resolve(strict=True) if configured_root else None
    except (OSError, RuntimeError):
        root = None
    path = find_recording(str(root), recording_id) if root is not None else None
    if path is None:
        raise HTTPException(status_code=404, detail="Recording was not found in the configured root")
    return RecordingResponse(root, path)


def _public_diagnostics(value: object, *, field: str = "") -> object:
    """Remove exception details before diagnostics cross the HTTP boundary."""
    sensitive_fields = {"error", "exception", "traceback", "lastError"}
    if isinstance(value, dict):
        cleaned: dict[str, object] = {}
        for key, item in value.items():
            key_text = str(key)
            if key_text in sensitive_fields:
                cleaned[key_text] = (
                    "The check failed. Review the Agent service logs for details."
                    if item
                    else ""
                )
            else:
                cleaned[key_text] = _public_diagnostics(item, field=key_text)
        return cleaned
    if isinstance(value, list):
        return [_public_diagnostics(item, field=field) for item in value]
    if isinstance(value, tuple):
        return [_public_diagnostics(item, field=field) for item in value]
    return value


def _diagnostics_response(request: Request):
    payload = connector.diagnostics()
    payload["dataSources"] = {**payload.get("dataSources", {}), **_history_collector.source_status()}
    payload["internetRelay"] = internet_relay.status()
    ready, readiness_detail = _readiness()
    payload["runtime"] = {
        "ready": ready,
        "detail": readiness_detail,
        "loops": _runtime_diagnostics(),
    }
    if settings.pbx_type in {"asterisk", "grandstream"}:
        cdr_path, voicemail_path = _history_paths()
        payload["history"] = history_diagnostics(
            cdr_path,
            voicemail_path,
        )
        payload["security"] = security_diagnostics(_security_log_path())
    elif settings.pbx_type == "cucm":
        payload["history"] = cucm_history_diagnostics(
            settings.cucm_cdr_path, settings.cucm_cmr_path
        )
    payload = _public_diagnostics(payload)
    if _wants_html(request):
        return HTMLResponse(
            _json_page(
                request,
                "PBXSense diagnostics",
                payload,
                navigation_current="diagnostics",
                include_agent_footer=True,
            )
        )
    return JSONResponse(payload)


@app.websocket("/live")
async def live(websocket: WebSocket) -> None:
    if not _websocket_authorized(websocket):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    moment_hours = _websocket_moment_hours(websocket)
    try:
        previous_payload = await asyncio.to_thread(
            _home_payload,
            moment_hours=moment_hours,
        )
        await websocket.send_json({"type": "home_snapshot", "data": previous_payload})
        last_message_at = time.monotonic()
        while True:
            await asyncio.sleep(LIVE_INTERVAL_SECONDS)
            if not _websocket_authorized(websocket):
                await websocket.close(code=1008)
                return
            current_payload = await asyncio.to_thread(
                _home_payload,
                moment_hours=moment_hours,
            )
            if current_payload != previous_payload:
                events = home_live_events(previous_payload, current_payload)
                if events:
                    for event in events:
                        await websocket.send_json(event)
                    last_message_at = time.monotonic()
                else:
                    await websocket.send_json({"type": "home_snapshot", "data": current_payload})
                    last_message_at = time.monotonic()
                previous_payload = current_payload
                continue
            for event in home_live_events(previous_payload, current_payload):
                await websocket.send_json(event)
                last_message_at = time.monotonic()
            if time.monotonic() - last_message_at >= LIVE_HEARTBEAT_INTERVAL_SECONDS:
                await websocket.send_json({"type": "heartbeat", "data": {}})
                last_message_at = time.monotonic()
            previous_payload = current_payload
    except WebSocketDisconnect:
        return


def _home_payload(*, moment_hours: int = 24) -> dict:
    return _snapshot_runtime.home(moment_hours=moment_hours)


def _refresh_home_state(*, only_if_missing: bool = False) -> CollectedHomeState:
    return _snapshot_runtime.refresh(only_if_missing=only_if_missing)


def _pairing_readiness_html(status: dict, *, qr_has_activation: bool | None = None) -> str:
    text, detail, style = push_pairing_status(status, qr_has_activation=qr_has_activation)
    return ('<section class="panel"><div class="section-heading">Pairing and notifications</div>'
            '<div class="capability"><span>Local pairing</span><span class="capability-state ok">Available</span></div>'
            f'<div class="capability"><span>Closed-app notifications</span><span class="capability-state {style}">{text}</span></div>'
            f'<p class="status-note">{detail}</p></section>')


def _endpoint_role_store():
    return role_store(str(Path(settings.relay_identity_path).with_name("endpoint_roles.json")))


def _endpoint_role_scope() -> str:
    return hashlib.sha256(json.dumps([settings.pbx_type, _pbx_host(), _pbx_port()], separators=(",", ":")).encode()).hexdigest()


@app.get("/endpoints", response_class=HTMLResponse)
def endpoint_roles_page(request: Request):
    _require_token(request)
    state = _refresh_home_state(only_if_missing=True)
    choices = _endpoint_role_store().choices(_endpoint_role_scope())
    unknown = {e.extension for e in state.snapshot.endpoints if e.role == "unknown"}
    names = sorted(unknown | set(choices))
    rows = []
    for name in names:
        controls = "".join(
            f'<form method="post" action="/endpoints/role?{escape(urlencode({"endpoint": name, "role": role, "csrf": _local_web_csrf_value()}), quote=True)}" style="display:inline">'
            f'<button class="button{" selected" if choices.get(name, "auto") == role else ""}" '
            f'aria-pressed="{"true" if choices.get(name, "auto") == role else "false"}" type="submit">{label}</button></form>'
            for role, label in (("extension", "Phone"), ("trunk", "Trunk"), ("auto", "Automatic"))
        )
        rows.append(f'<section class="panel"><div class="endpoint-heading"><h3>{escape(name)}</h3>'
                    '</div>'
                    f'<div class="actions">{controls}</div></section>')
    content = "".join(rows) or '<p>No unclassified endpoints or saved role choices.</p>'
    return _page(title="Endpoint roles", body=f'<section class="hero-card">{_brand_html()}<h2>Endpoint roles</h2>'
        f'<p>Unclassified endpoints are not shown in People or Trunks and do not generate phone alerts. Choices apply to this configured PBX. Automatic removes your choice.</p>'
        f'<div class="actions"><a class="button" href="/">Home</a></div>{content}{_agent_footer_html()}</section>')


@app.post("/endpoints/role")
def set_endpoint_role(request: Request):
    if not _has_valid_local_web_cookie(request):
        raise HTTPException(status_code=403, detail="Administrator browser session required")
    _require_safe_cookie_mutation(request)
    endpoint = request.query_params.get("endpoint", "")
    role = request.query_params.get("role", "")
    store = _endpoint_role_store()
    state = _refresh_home_state(only_if_missing=True)
    known = {e.extension for e in state.snapshot.endpoints} | set(store.choices(_endpoint_role_scope()))
    if endpoint not in known:
        raise HTTPException(status_code=400, detail="Endpoint is not in the current inventory")
    try:
        store.set(_endpoint_role_scope(), endpoint, role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # The role page filters a published snapshot. Publish the new effective
    # roles before redirecting, especially when Automatic removes an override.
    _refresh_home_state()
    return RedirectResponse("/endpoints", status_code=303)


def _collect_home_state() -> CollectedHomeState:
    snapshot = _endpoint_role_store().apply(connector.snapshot(), _endpoint_role_scope())
    snapshot = _history_collector.enrich(snapshot, settings)
    return _signal_collector.collect(snapshot, _now(settings.timezone))


def _home_payload_from_state(state: CollectedHomeState, *, moment_hours: int) -> dict:
    payload = build_home_payload(
        state.snapshot,
        display_name=settings.display_name,
        extension_names=settings.extension_names,
        now=state.observed_at,
        timezone_name=settings.timezone,
        pbx_type=settings.pbx_type,
        pbx_host=_pbx_host(),
        pbx_port=_pbx_port(),
        moment_hours=moment_hours,
        moment_events=state.moment_events,
        endpoint_unavailability_signals=state.endpoint_unavailability_signals,
        endpoint_notification_ids=state.endpoint_notification_ids,
        endpoint_unavailability_evidence=state.endpoint_unavailability_evidence,
        endpoint_signal_lifecycle=state.endpoint_signal_lifecycle,
        trunk_unavailability_signals=state.trunk_unavailability_signals,
        endpoint_last_active=state.endpoint_last_active,
        daily_summaries=state.daily_summaries,
    )
    payload["snapshotObservedAt"] = state.observed_at.isoformat()
    payload["snapshotStale"] = False
    if not state.show_aggregate_tip:
        payload["signals"] = [
            signal for signal in payload["signals"]
            if signal.get("id") != "sig_tip_multiple_endpoints_unavailable"
        ]
    signal_notification_episode_tracker.observe(payload["signals"])
    payload["connection"]["releaseChannel"] = AGENT_RELEASE_CHANNEL
    payload["connection"]["pushRelayAgentId"] = str(
        push_relay.status().get("agentId", "")
    )
    payload["internetRelay"] = internet_relay.status()
    return payload


@app.post("/push/devices")
async def register_push_device(request: Request) -> dict[str, object]:
    """Forward this paired phone's FCM token to the enrolled relay Agent."""
    _require_token(request)
    _require_safe_cookie_mutation(request)
    payload = await _bounded_json_object(request)
    fcm_token = str(payload.get("fcmToken", "")).strip()
    _require_bounded_text(fcm_token, "fcmToken", 4096)
    for field, limit in (
        ("platform", 32),
        ("appVersion", 120),
        ("deviceModel", 120),
        ("deviceName", 120),
        ("osVersion", 120),
        ("relayDeviceId", 96),
        ("encryptionPublicKey", 100),
    ):
        value = str(payload.get(field, "")).strip()
        if value:
            _require_bounded_text(value, field, limit)
    muted_signal_ids = payload.get("mutedSignalIds", [])
    if not isinstance(muted_signal_ids, list) or len(muted_signal_ids) > 100:
        raise HTTPException(status_code=400, detail="mutedSignalIds must be a bounded list")
    normalized_muted_signal_ids: list[str] = []
    for value in muted_signal_ids:
        item = str(value).strip()
        _require_bounded_text(item, "mutedSignalIds", 160)
        if item:
            normalized_muted_signal_ids.append(item)
    device_id = str(payload.get("relayDeviceId", "")).strip() or hashlib.sha256(
        fcm_token.encode("utf-8")
    ).hexdigest()[:12]
    listed = await asyncio.to_thread(push_relay.devices)
    if listed.get("available"):
        _credentials().sync_devices(listed.get("devices", []))
    if not _has_valid_local_web_cookie(request) and not _credentials().bind(
        _request_token(request), device_id,
    ):
        raise HTTPException(status_code=403, detail="App credential belongs to another device")
    return await asyncio.to_thread(
        push_relay.register_device,
        fcm_token=fcm_token,
        meaningful=bool(payload.get("meaningfulEnabled", True)),
        activity=bool(payload.get("activityEnabled", True)),
        muted_signal_ids=normalized_muted_signal_ids,
        platform=str(payload.get("platform", "android")),
        app_version=str(payload.get("appVersion", "")),
        device_model=str(payload.get("deviceModel", "")),
        device_name=str(payload.get("deviceName", "")),
        os_version=str(payload.get("osVersion", "")),
        relay_device_id=str(payload.get("relayDeviceId", "")),
        encryption_public_key=str(payload.get("encryptionPublicKey", "")),
    )


@app.get("/push/devices/status")
def push_device_registration_status(request: Request) -> dict[str, int | str]:
    """Let the protected Pair page detect a completed app registration."""
    _require_token(request)
    status = push_relay.status()
    return {
        "attemptRevision": int(status.get("deviceRegistrationAttemptRevision", 0)),
        "registrationRevision": int(status.get("deviceRegistrationRevision", 0)),
        "deviceRevision": _registered_device_revision(push_relay.devices()),
    }


def _registered_device_revision(result: dict[str, object]) -> str:
    """Fingerprint the relay list so Internet-only pairing refreshes /pair."""
    if result.get("available") is not True:
        return ""
    devices = result.get("devices", [])
    if not isinstance(devices, list):
        return ""
    values = sorted(
        f"{device.get('id', '')}|{device.get('updatedAt', '')}"
        for device in devices
        if isinstance(device, dict)
    )
    return hashlib.sha256("\n".join(values).encode("utf-8")).hexdigest()[:20]


@app.post("/push/devices/revoke")
async def revoke_push_device(request: Request) -> dict[str, bool]:
    _require_token(request)
    _require_safe_cookie_mutation(request)
    payload = await _bounded_json_object(request)
    token = str(payload.get("fcmToken", "")).strip()
    relay_device_id = str(payload.get("relayDeviceId", "")).strip()
    if token:
        _require_bounded_text(token, "fcmToken", 4096)
    if relay_device_id:
        _require_bounded_text(relay_device_id, "relayDeviceId", 96)
    device_id = relay_device_id or hashlib.sha256(token.encode()).hexdigest()[:12]
    if not _has_valid_local_web_cookie(request) and not _credentials().bind(
        _request_token(request), device_id,
    ):
        raise HTTPException(status_code=403, detail="App credential belongs to another device")
    def revoke() -> bool:
        _credentials().revoke(device_id)
        return push_relay.remove_device(fcm_token=token, relay_device_id=relay_device_id)

    return {"revoked": await asyncio.to_thread(revoke)}


async def _bounded_json_object(
    request: Request, *, max_bytes: int = 64 * 1024
) -> dict[str, object]:
    content_length = request.headers.get("content-length", "")
    if content_length.isdigit() and int(content_length) > max_bytes:
        raise HTTPException(status_code=413, detail="Request body is too large")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > max_bytes:
            raise HTTPException(status_code=413, detail="Request body is too large")
    raw = bytes(body)
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="JSON body required") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON object required")
    return payload


def _require_bounded_text(value: str, field: str, limit: int) -> None:
    if not value:
        raise HTTPException(status_code=400, detail=f"{field} is required")
    if len(value) > limit:
        raise HTTPException(status_code=400, detail=f"{field} is too long")


def _moment_hours(request: Request) -> int:
    return _valid_moment_hours(request.query_params.get("momentHours", ""))


def _websocket_moment_hours(websocket: WebSocket) -> int:
    return _valid_moment_hours(websocket.query_params.get("momentHours", ""))


def _valid_moment_hours(value: object) -> int:
    try:
        hours = int(str(value))
    except (TypeError, ValueError):
        return 24
    return hours if hours in {1, 3, 6, 12, 24} else 24


def _pbx_host() -> str:
    if settings.pbx_type == "cucm":
        return settings.cucm_host
    if settings.pbx_type == "freeswitch":
        return settings.freeswitch_host
    if settings.pbx_type == "yeastar":
        return settings.yeastar_base_url
    if settings.pbx_type == "grandstream":
        return settings.grandstream_ami_host
    return settings.host


def _pbx_port() -> int | str:
    if settings.pbx_type == "cucm":
        return 8443
    if settings.pbx_type == "freeswitch":
        return settings.freeswitch_port
    if settings.pbx_type == "yeastar":
        return "https"
    if settings.pbx_type == "grandstream":
        return settings.grandstream_ami_port
    return settings.port


def _history_paths() -> tuple[str, str]:
    return history_paths(settings)


def _recordings_path() -> str:
    if settings.pbx_type == "freeswitch":
        return settings.freeswitch_recordings_path
    if settings.pbx_type == "grandstream":
        return settings.grandstream_recordings_path
    return settings.asterisk_recordings_path


def _security_log_path() -> str:
    return security_log_path(settings)


def _brand_html() -> str:
    return f"""
      <div class="brand">
        <div class="mark" aria-hidden="true">
          {_beacon_svg()}
        </div>
        <div>
          <h1>PBXSense Agent</h1>
          <p class="subtitle">{escape(settings.display_name)}</p>
        </div>
      </div>
    """


def _agent_navigation_html(
    request: Request,
    *,
    current: str,
    primary: str,
    excluded: tuple[str, ...] = (),
    label_overrides: dict[str, str] | None = None,
    extra_links: tuple[tuple[str, str, bool], ...] = (),
) -> str:
    labels = label_overrides or {}
    links = (
        ("pair", "Pair app", "/pair"),
        ("apps", "Paired apps", "/apps"),
        ("home", "Agent status", "/"),
    )
    rendered = "".join(
        f'<a class="button{" primary" if is_primary else ""}" '
        f'href="{href}">{label}</a>'
        for label, href, is_primary in extra_links
    )
    rendered += "".join(
        f'<a class="button{" primary" if key == primary else ""}" '
        f'href="{href}">{labels.get(key, label)}</a>'
        for key, label, href in links
        if key != current and key not in excluded
    )
    if current == "home":
        rendered += '<a class="button" href="/browser-access">Authorize a browser</a>'
    if current != "diagnostics" and "diagnostics" not in excluded:
        rendered += (
            f'<a class="button{" primary" if primary == "diagnostics" else ""}" '
            f'href="/diagnostics">{labels.get("diagnostics", "Diagnostics")}</a>'
        )
    return f'<div class="actions">{rendered}</div>'


def _agent_footer_html() -> str:
    return f"""
      <div class="footer">
        <span class="footer-meta">
          <span>PBX: {escape(settings.pbx_type)}</span>
          <small>Version {AGENT_VERSION} &middot; {AGENT_RELEASE_CHANNEL.title()}</small>
        </span>
        <span class="footer-actions">
          <a
            class="discord-badge"
            href="https://discord.gg/5GgsSRasQB"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="Join PBXSense on Discord"
          >
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M19.5 5.34A16.3 16.3 0 0 0 15.44 4l-.5 1.02a15.1 15.1 0 0 0-5.86 0L8.56 4A16.5 16.5 0 0 0 4.5 5.35C1.93 9.16 1.24 12.88 1.59 16.54a16.7 16.7 0 0 0 4.98 2.5l1.2-1.64c-.66-.25-1.3-.56-1.9-.92l.47-.36c3.66 1.7 7.63 1.7 11.25 0l.48.36c-.6.36-1.24.67-1.9.92l1.2 1.64a16.7 16.7 0 0 0 4.98-2.5c.42-4.24-.72-7.92-2.85-11.2ZM8.83 14.28c-1.1 0-2-1.02-2-2.27 0-1.25.88-2.27 2-2.27 1.13 0 2.03 1.03 2 2.27 0 1.25-.88 2.27-2 2.27Zm6.34 0c-1.1 0-2-1.02-2-2.27 0-1.25.88-2.27 2-2.27 1.13 0 2.03 1.03 2 2.27 0 1.25-.87 2.27-2 2.27Z"></path>
            </svg>
            <span>Discord</span>
          </a>
        </span>
      </div>
    """


def _beacon_svg() -> str:
    """Match the PBXBeaconIcon used by the companion Flutter app."""
    return """
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none" role="img" aria-label="PBXSense beacon" color="#75d49b">
        <circle cx="16" cy="16" r="8.8" stroke="currentColor" stroke-width="2.4"
          stroke-linecap="round" stroke-dasharray="44.6 10.7" transform="rotate(17 16 16)" opacity="0.68"/>
        <circle cx="16" cy="16" r="13.9" stroke="currentColor" stroke-width="2.4"
          stroke-linecap="round" stroke-dasharray="54.9 32.4" transform="rotate(123 16 16)" opacity="0.45"/>
        <circle cx="16" cy="16" r="3.7" fill="currentColor"/>
      </svg>
    """


def _json_page(
    request: Request,
    title: str,
    payload: dict,
    *,
    navigation_current: str | None = None,
    include_agent_footer: bool = False,
) -> str:
    formatted = escape(json.dumps(payload, indent=2, ensure_ascii=False))
    content = (diagnostics_sections(payload, settings.timezone) if navigation_current == "diagnostics"
               else f'<pre><code>{formatted}</code></pre>')
    raw_json_query = {"format": "json"}
    moment_hours = request.query_params.get("momentHours", "").strip()
    if moment_hours:
        raw_json_query["momentHours"] = moment_hours
    navigation = (
        _agent_navigation_html(
            request,
            current=navigation_current,
            primary="" if navigation_current == "diagnostics" else "home",
            excluded=("pair", "apps") if navigation_current == "diagnostics" else (),
            extra_links=(
                (
                    "Raw JSON",
                    f"?{urlencode(raw_json_query)}",
                    navigation_current == "diagnostics",
                ),
            ),
        )
        if navigation_current
        else f"""
            <div class="actions">
              <a class="button" href="/">Agent status</a>
              <a class="button primary" href="?{urlencode(raw_json_query)}">Raw JSON</a>
            </div>
        """
    )
    return _page(
        title=title,
        body=f"""
          <section class="hero-card">
            {_brand_html()}
            {navigation}
            {content}
            {_agent_footer_html() if include_agent_footer else ""}
          </section>
        """,
    )


def _wants_html(request: Request) -> bool:
    if request.query_params.get("format") == "json":
        return False
    return "text/html" in request.headers.get("accept", "")


def _agent_status() -> dict:
    diagnostics = _public_diagnostics(connector.diagnostics())
    relay_status = internet_relay.status()
    push_status = push_relay.status()
    diagnostics["internetRelayState"] = (
        "Disabled"
        if relay_status["enabled"] is not True
        else "Connected"
        if relay_status["connected"] is True
        else "Connecting securely"
    )
    diagnostics["internetRelayProtocol"] = f"v{relay_status['protocolVersion']}"
    diagnostics["pushRelayActivationError"] = str(
        push_status.get("lastActivationError", "")
    ) or "None"
    diagnostics["ok"] = diagnostics.get("ok") is True or diagnostics.get("loginAccepted") is True
    if diagnostics["ok"] and not diagnostics.get("message"):
        diagnostics["message"] = f"{connector.diagnostics_label} connection check succeeded."
    return diagnostics


def _yes_no(value: object) -> str:
    return "Yes" if value is True else "No"


def _diagnostic_rows(diagnostics: dict, message: object) -> str:
    connection_statuses = connector_diagnostic_statuses(diagnostics)
    fields = (
        ("host", "Host", False),
        ("port", "Port", False),
        ("baseUrl", "API URL", False),
        ("apiVersion", "API version", False),
        ("clientIdConfigured", "Client ID configured", True),
        ("clientSecretConfigured", "Client secret configured", True),
        ("tokenAccepted", "API token", True),
        ("apiReachable", "API", True),
        ("credentialsConfigured", "Credentials", True),
        ("axlReachable", "AXL inventory", True),
        ("risPortReachable", "Phone registration", True),
        ("jtapiConfigured", "JTAPI configured", True),
        ("jtapiCredentialsConfigured", "JTAPI credentials", True),
        ("jtapiProcessRunning", "JTAPI bridge", True),
        ("jtapiReachable", "JTAPI stream", True),
        ("jtapiActiveCalls", "JTAPI active calls", False),
        ("liveCallsAvailable", "Live calls", True),
        ("tlsEnabled", "TLS enabled", True),
        ("tlsVerification", "TLS verification", True),
        ("outboundRegistrationsReported", "Outbound registrations reported", False),
        ("outboundRegistrationWarning", "Outbound registration note", False),
        ("internetRelayState", "Internet relay", False),
        ("pushRelayActivationError", "Pairing relay error", False),
    )
    rows: list[str] = []
    for label, value in connection_statuses:
        rows.append(f"<div><dt>{label}</dt><dd>{value}</dd></div>")
    for key, label, boolean in fields:
        if key not in diagnostics:
            continue
        value = _yes_no(diagnostics[key]) if boolean else escape(str(diagnostics[key]))
        rows.append(f"<div><dt>{label}</dt><dd>{value}</dd></div>")
    rows.append(f"<div><dt>Message</dt><dd>{escape(str(message))}</dd></div>")
    return "".join(rows)


def _require_token(request: Request) -> None:
    if not settings.token:
        return
    if _has_valid_local_web_cookie(request):
        return
    token = _request_token(request)
    if not _credentials().accepts(token):
        raise HTTPException(status_code=401, detail="PBXSense Agent token required")
    if request.url.path not in {
        "/home", "/diagnostics", "/diagnostics/ami", "/push/devices",
        "/push/devices/status", "/push/devices/revoke",
    } and not request.url.path.startswith("/recordings/"):
        raise HTTPException(status_code=403, detail="Administrator browser session required")
    _credentials().activate(token)


def _credentials() -> AppCredentials:
    global _app_credentials
    with _app_credentials_lock:
        if _app_credentials is None:
            _app_credentials = AppCredentials(
                Path(settings.relay_identity_path).with_name("app_credentials.json"),
                settings.relay_state_key or settings.token,
                admin_secret=settings.token,
            )
        return _app_credentials


def _is_trusted_request(request: Request) -> bool:
    client_host = request.client.host if request.client else ""
    return is_private_or_loopback_host(client_host)


def _browser_session_transport_allowed(request: Request) -> bool:
    client_host = request.client.host if request.client else ""
    return _is_trusted_request(request) and (
        is_loopback_host(client_host) or _local_web_cookie_secure(request)
        or (settings.trusted_lan_http and request.url.scheme == "http" and is_trusted_lan_host(client_host))
    )


def _consume_browser_bootstrap(supplied: str) -> bool:
    configured = settings.browser_bootstrap_token
    if (
        not configured
        or not supplied
        or settings.browser_bootstrap_expires_at < int(time.time())
        or not hmac.compare_digest(supplied, configured)
    ):
        return False
    digest = hashlib.sha256(configured.encode("utf-8")).hexdigest()
    path = Path(settings.browser_bootstrap_state_path)
    with _browser_bootstrap_lock:
        try:
            if path.read_text(encoding="ascii").strip() == digest:
                return False
        except FileNotFoundError:
            pass
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        try:
            temporary.write_text(digest + "\n", encoding="ascii")
            try:
                temporary.chmod(0o600)
            except OSError:
                pass
            os.replace(temporary, path)
            try:
                path.chmod(0o600)
            except OSError:
                pass
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
    return True


def _local_web_cookie_secure(request: Request) -> bool:
    """Bind the browser session to HTTPS, including proxy TLS termination."""
    if settings.public_url:
        return urlparse(settings.public_url).scheme == "https"
    return request.url.scheme == "https"


def _has_valid_local_web_cookie(request: Request) -> bool:
    if not settings.token or not _is_trusted_request(request):
        return False
    cookie_value = request.cookies.get(LOCAL_WEB_COOKIE, "")
    return _valid_local_web_session(cookie_value)


def _local_web_cookie_value() -> str:
    expires = int(time.time()) + LOCAL_WEB_COOKIE_MAX_AGE_SECONDS
    session = f"{expires}.{secrets.token_urlsafe(24)}"
    return f"{session}.{_local_web_session_signature(session)}"


def _local_web_session_signature(session: str) -> str:
    return hmac.new(
        _credentials().cookie().encode("utf-8"),
        b"pbxsense-local-web-session-v1\0" + session.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def _valid_local_web_session(value: str) -> bool:
    if not value.isascii() or len(value) > 160:
        return False
    expires, sep, remainder = value.partition(".")
    nonce, signature_sep, signature = remainder.partition(".")
    if not sep or not signature_sep or not nonce or not expires.isdecimal():
        return False
    if int(expires) <= int(time.time()):
        return False
    return hmac.compare_digest(signature, _local_web_session_signature(f"{expires}.{nonce}"))


def _local_web_csrf_value() -> str:
    return hmac.new(
        _credentials().cookie().encode("utf-8"),
        b"pbxsense-local-web-csrf",
        hashlib.sha256,
    ).hexdigest()


def _request_token(request: Request) -> str:
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    if _has_valid_local_web_cookie(request):
        return settings.token
    return request.headers.get("x-pbxsense-token", "").strip()


def _require_safe_cookie_mutation(request: Request) -> None:
    """Reject cross-origin browser writes when the local admin cookie is auth."""
    authorization = request.headers.get("authorization", "")
    if (
        authorization.lower().startswith("bearer ")
        or request.headers.get("x-pbxsense-token", "").strip()
        or not _has_valid_local_web_cookie(request)
    ):
        return
    supplied_csrf = request.query_params.get("csrf", "").strip()
    if supplied_csrf and hmac.compare_digest(
        supplied_csrf,
        _local_web_csrf_value(),
    ):
        return
    expected = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
    origin = request.headers.get("origin", "").rstrip("/")
    if not origin:
        referer = request.headers.get("referer", "")
        parsed = urlparse(referer)
        origin = (
            f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
            if parsed.netloc else ""
        )
    if not origin or not hmac.compare_digest(origin, expected):
        raise HTTPException(status_code=403, detail="Same-origin request required")


def _websocket_authorized(websocket: WebSocket) -> bool:
    if not settings.token:
        return True
    authorization = websocket.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        accepted = _credentials().accepts(token)
        if accepted:
            _credentials().activate(token)
        return accepted
    cookie = websocket.cookies.get(LOCAL_WEB_COOKIE, "")
    client_host = websocket.client.host if websocket.client else ""
    return (
        is_private_or_loopback_host(client_host)
        and _valid_local_web_session(cookie)
        and _websocket_origin_allowed(websocket)
    )


def _websocket_origin_allowed(websocket: WebSocket) -> bool:
    """Require the browser cookie to come from the Agent's exact HTTP origin."""
    supplied = websocket.headers.get("origin", "")
    if not supplied:
        return False
    if settings.public_url:
        expected = settings.public_url
    else:
        scheme = "https" if websocket.url.scheme == "wss" else "http"
        expected = f"{scheme}://{websocket.url.netloc}"
    supplied_origin = _normalized_http_origin(supplied)
    expected_origin = _normalized_http_origin(expected)
    return supplied_origin is not None and supplied_origin == expected_origin


def _normalized_http_origin(value: str) -> tuple[str, str, int] | None:
    parsed = urlparse(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return (
        parsed.scheme,
        parsed.hostname.lower(),
        port or (443 if parsed.scheme == "https" else 80),
    )


def _pairing_payload(request: Request) -> str:
    agent_url = settings.public_url or str(request.base_url).rstrip("/")
    query = {"agent": agent_url}
    try:
        activation = push_relay.activation()
    except Exception:
        # Relay enrollment enriches the QR with cloud push support, but local
        # pairing must remain available if optional relay state is unhealthy.
        activation = {}
    if activation:
        query["relay"] = settings.relay_url
        query["activation"] = activation["id"]
        query["activationSecret"] = activation["secret"]
        query["agentSigningKey"] = push_relay.signing_public_key()
    if settings.token:
        listed = push_relay.devices() if activation else {}
        if listed.get("available"):
            _credentials().sync_devices(listed.get("devices", []))
        try:
            query["token"] = _credentials().issue(str(activation.get("id", "")))
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="Pairing unavailable. Request a fresh QR code.") from exc
    return "pbxsense://pair?" + urlencode(query)


def _qr_svg(payload: str) -> str:
    try:
        import qrcode
        import qrcode.image.svg

        image = qrcode.make(
            payload,
            image_factory=qrcode.image.svg.SvgPathImage,
            box_size=12,
            border=2,
        )
        return image.to_string(encoding="unicode")
    except Exception:
        return "<p>QR generation is unavailable in this Agent image.</p>"


def _status_background(ok: bool) -> str:
    return "#e5f0dc" if ok else "#ffe1d8"


def _status_color(ok: bool) -> str:
    return "#4f7549" if ok else "#aa4b3d"
