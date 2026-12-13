#!/usr/bin/env python3
"""
Fast local Home Assistant Supervisor API CLI helper (`ha-ctl`).

Zero third-party dependencies (Python 3.11+ stdlib only).
Uses persistent HTTP/1.1 keep-alive connection to http://supervisor/core/api
(overridable via HA_API_URL) with $SUPERVISOR_TOKEN (never printed).

Subcommands:
  status
  config
  states [domain]
  search <query...>
  get <entity_id>
  areas
  modes
  call <domain> <service> <entity_id> [json_extra] [--return-response]
  services <domain>
  errors [lines]
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
from typing import Any

DEFAULT_HA_API_URL = "http://supervisor/core/api"
DEFAULT_STATES_LIMIT = 300
DEFAULT_CALL_WAIT_SEC = 0.35

_TOKEN_REDACT_RE = re.compile(
    r"(?:\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    r"|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)"
)
_QUERY_TOKEN_RE = re.compile(
    r"([?&](?:access_)?token|api_key|password)=([^&\s\"'#]+)",
    re.IGNORECASE,
)
_SENSITIVE_ATTR_KEYS = frozenset({
    "access_token",
    "token",
    "password",
    "api_key",
    "secret",
    "refresh_token",
    "client_secret",
})
_SENSITIVE_ATTR_SUFFIXES = ("_token", "_password", "_secret", "_api_key")

_MODE_ENTITY_RE = re.compile(r"^select\..*operation_mode", re.IGNORECASE)


def redact_secrets(text: str, token: str = "") -> str:
    out = _TOKEN_REDACT_RE.sub("[REDACTED]", text)
    out = _QUERY_TOKEN_RE.sub(r"\1=[REDACTED]", out)
    if token and len(token) >= 6:
        out = out.replace(token, "[REDACTED]")
    return out


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    return low in _SENSITIVE_ATTR_KEYS or low.endswith(_SENSITIVE_ATTR_SUFFIXES)


def redact_attributes(obj: Any, token: str = "") -> Any:
    """Recursively redact sensitive HA entity attributes (camera access_token, entity_picture ?token=, etc.)."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _is_sensitive_key(ks):
                out[ks] = "[REDACTED]" if v else v
            else:
                out[ks] = redact_attributes(v, token)
        return out
    if isinstance(obj, list):
        return [redact_attributes(item, token) for item in obj]
    if isinstance(obj, str):
        return redact_secrets(obj, token)
    return obj


class HAAPIError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


class HAClient:
    """Persistent HTTP/1.1 keep-alive client for Home Assistant REST API."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        timeout: float = 15.0,
    ) -> None:
        raw_url = (base_url or os.environ.get("HA_API_URL") or DEFAULT_HA_API_URL).strip().rstrip("/")
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid HA_API_URL: {raw_url!r}")

        self.scheme = parsed.scheme
        self.host = parsed.hostname
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.timeout = timeout
        self.token = (
            token
            if token is not None
            else (os.environ.get("SUPERVISOR_TOKEN") or os.environ.get("HA_TOKEN") or "").strip()
        )
        if not self.token:
            raise RuntimeError("SUPERVISOR_TOKEN (or HA_TOKEN) environment variable is required.")

        self._conn: http.client.HTTPConnection | None = None

    def _connect(self) -> http.client.HTTPConnection:
        if self._conn is not None:
            return self._conn
        if self.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=self.timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        conn.connect()
        if conn.sock is not None:
            try:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        self._conn = conn
        return conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def __enter__(self) -> "HAClient":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def request(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        *,
        expect_json: bool = True,
    ) -> Any:
        upper_method = method.upper()
        path = f"{self.base_path}/{endpoint.lstrip('/')}" if endpoint else f"{self.base_path}/"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Connection": "keep-alive",
            "Accept": "application/json" if expect_json else "text/plain",
        }
        body_bytes: bytes | None = None
        if payload is not None:
            body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        # NEVER retry non-idempotent POST requests (prevents duplicate toggle/lock/restart calls).
        max_attempts = 2 if upper_method in ("GET", "HEAD", "OPTIONS") else 1
        last_exc: Exception | None = None
        for attempt in range(max_attempts):
            try:
                conn = self._connect()
                conn.request(upper_method, path, body=body_bytes, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                text = raw.decode("utf-8", errors="replace")
                if resp.status in (502, 503, 504):
                    raise HAAPIError(
                        resp.status,
                        "Home Assistant Core is restarting or temporarily unavailable; retry in ~30s.",
                    )
                if resp.status >= 400:
                    raise HAAPIError(resp.status, redact_secrets(text.strip()[:300], self.token))
                if not expect_json:
                    return text
                if not text.strip():
                    return {}
                try:
                    return json.loads(text)
                except json.JSONDecodeError as exc:
                    raise HAAPIError(
                        resp.status,
                        f"Unexpected non-JSON response from Home Assistant: {redact_secrets(text.strip()[:160], self.token)}",
                    ) from exc
            except (
                http.client.RemoteDisconnected,
                http.client.CannotSendRequest,
                http.client.BadStatusLine,
                BrokenPipeError,
                ConnectionResetError,
            ) as exc:
                last_exc = exc
                self.close()
                if attempt + 1 < max_attempts:
                    continue
                raise RuntimeError(f"Connection to Home Assistant failed: {exc}") from exc
        raise RuntimeError(f"Request failed: {last_exc}")


_NO_VERIFY_SERVICES = frozenset({
    ("homeassistant", "restart"),
    ("homeassistant", "stop"),
    ("homeassistant", "reload_all"),
    ("homeassistant", "reload_core_config"),
    ("homeassistant", "reload_custom_templates"),
})


def _format_entity_line(st: dict[str, Any], token: str = "") -> str:
    eid = st.get("entity_id", "")
    state = redact_secrets(str(st.get("state", "")), token)
    attrs = redact_attributes(st.get("attributes") or {}, token)
    fname = str(attrs.get("friendly_name", ""))

    extras: list[str] = []
    if "brightness" in attrs and attrs["brightness"] is not None:
        try:
            pct = round(int(attrs["brightness"]) * 100 / 255)
            extras.append(f"brightness={pct}%")
        except (TypeError, ValueError):
            pass
    if "temperature" in attrs and attrs["temperature"] is not None:
        extras.append(f"target={attrs['temperature']}")
    if "current_temperature" in attrs and attrs["current_temperature"] is not None:
        extras.append(f"current={attrs['current_temperature']}")
    if "hvac_action" in attrs and attrs["hvac_action"]:
        extras.append(f"action={attrs['hvac_action']}")
    if "current_position" in attrs and attrs["current_position"] is not None:
        extras.append(f"pos={attrs['current_position']}%")
    if "unit_of_measurement" in attrs and attrs["unit_of_measurement"]:
        state = f"{state} {attrs['unit_of_measurement']}"

    suffix = f" ({', '.join(extras)})" if extras else ""
    return f"{eid}\t{state}{suffix}\t{fname}"


def _cmd_status(client: HAClient) -> str:
    res = client.request("GET", "/")
    return json.dumps(redact_attributes(res, client.token), ensure_ascii=False)


def _cmd_config(client: HAClient) -> str:
    cfg = client.request("GET", "/config")
    slim = {
        k: cfg.get(k)
        for k in ("location_name", "version", "time_zone", "unit_system", "state")
        if k in cfg
    }
    return json.dumps(redact_attributes(slim, client.token), ensure_ascii=False)


def _cmd_states(
    client: HAClient,
    domain: str | None = None,
    *,
    limit: int = DEFAULT_STATES_LIMIT,
) -> str:
    states = client.request("GET", "/states")
    prefix = f"{domain.strip().lower()}." if domain else ""
    lines = sorted(
        _format_entity_line(st, client.token)
        for st in states
        if not prefix or str(st.get("entity_id", "")).lower().startswith(prefix)
    )
    if not lines:
        return "(no matching entities)"
    total = len(lines)
    if limit > 0 and total > limit:
        shown = lines[:limit]
        shown.append(
            f"... (showing {limit} of {total} entities — use 'ha-ctl search <query>' "
            "or 'ha-ctl states <domain>' to narrow results)"
        )
        return "\n".join(shown)
    return "\n".join(lines)


def _cmd_search(client: HAClient, query: str) -> str:
    terms = [t.lower() for t in query.strip().split() if t]
    if not terms:
        raise ValueError("search requires a non-empty query")
    states = client.request("GET", "/states")
    lines: list[str] = []
    for st in states:
        eid = str(st.get("entity_id", ""))
        fname = str((st.get("attributes") or {}).get("friendly_name", ""))
        hay = f"{eid} {fname}".lower()
        if all(t in hay for t in terms):
            lines.append(_format_entity_line(st, client.token))
    return "\n".join(sorted(lines)) if lines else "(no matching entities)"


def _cmd_get(client: HAClient, entity_id: str) -> str:
    eid = entity_id.strip()
    if not eid:
        raise ValueError("get requires an entity_id")
    st = client.request("GET", f"/states/{urllib.parse.quote(eid, safe='.')}")
    slim = {
        "entity_id": st.get("entity_id"),
        "state": redact_secrets(str(st.get("state", "")), client.token) if st.get("state") is not None else None,
        "last_changed": st.get("last_changed"),
        "attributes": redact_attributes(st.get("attributes", {}), client.token),
    }
    return json.dumps(slim, ensure_ascii=False, indent=2)


def _cmd_areas(client: HAClient) -> str:
    template = (
        "{% for a in areas() | sort %}"
        "{{ area_name(a) }}: {{ area_entities(a) | sort | join(', ') }}\n"
        "{% endfor %}"
    )
    out = client.request("POST", "/template", {"template": template}, expect_json=False)
    return redact_secrets(out.strip(), client.token) or "(no areas)"


def _cmd_modes(client: HAClient) -> str:
    states = client.request("GET", "/states")
    lines = [
        _format_entity_line(st, client.token)
        for st in states
        if _MODE_ENTITY_RE.match(str(st.get("entity_id", "")))
    ]
    return "\n".join(sorted(lines)) if lines else "(no operation_mode entities found)"


def _cmd_call(
    client: HAClient,
    domain: str,
    service: str,
    entity_id: str,
    json_extra: str | None = None,
    *,
    return_response: bool = False,
    wait_sec: float = DEFAULT_CALL_WAIT_SEC,
    explicit_wait: bool = False,
    no_verify: bool = False,
) -> str:
    dom = domain.strip().lower()
    svc = service.strip().lower()
    if not dom or not svc:
        raise ValueError("call requires <domain> and <service>")

    payload: dict[str, Any] = {}
    if json_extra:
        try:
            parsed = json.loads(json_extra)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid json_extra: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("json_extra must be a JSON object")
        payload.update(parsed)

    target_entities: list[str] = []
    eid_raw = (entity_id or "").strip()
    if eid_raw and eid_raw != "-":
        if "," in eid_raw:
            target_entities = [e.strip() for e in eid_raw.split(",") if e.strip()]
            payload.setdefault("entity_id", target_entities)
        else:
            target_entities = [eid_raw]
            payload.setdefault("entity_id", eid_raw)
    elif isinstance(payload.get("entity_id"), str):
        target_entities = [payload["entity_id"]]
    elif isinstance(payload.get("entity_id"), list):
        target_entities = [str(e) for e in payload["entity_id"]]

    endpoint = f"/services/{urllib.parse.quote(dom)}/{urllib.parse.quote(svc)}"
    if return_response:
        endpoint += "?return_response"

    service_resp = client.request("POST", endpoint, payload)

    if return_response:
        return json.dumps(redact_attributes(service_resp, client.token), ensure_ascii=False, indent=2)

    if no_verify or (dom, svc) in _NO_VERIFY_SERVICES:
        return f"OK {dom}.{svc}"

    # Map any already-updated entity states returned directly by Home Assistant's service response
    resp_states: dict[str, dict[str, Any]] = {}
    if isinstance(service_resp, list):
        for item in service_resp:
            if isinstance(item, dict) and item.get("entity_id"):
                resp_states[str(item["entity_id"])] = item

    # Wait briefly before reading back state if explicit --wait was given, OR if any target entity
    # was not returned directly in service_resp (typical for async Zigbee/Z-Wave/Wi-Fi devices).
    targets_to_verify = target_entities[:5]
    if targets_to_verify and wait_sec > 0:
        missing = [e for e in targets_to_verify if e not in resp_states]
        if explicit_wait or missing or not resp_states:
            time.sleep(wait_sec)

    # Verify updated entity states on the SAME persistent HTTP keep-alive connection!
    verified_lines: list[str] = []
    for eid in targets_to_verify:
        try:
            st = client.request("GET", f"/states/{urllib.parse.quote(eid, safe='.')}")
            verified_lines.append(_format_entity_line(st, client.token))
        except Exception as exc:
            if eid in resp_states:
                verified_lines.append(_format_entity_line(resp_states[eid], client.token))
            else:
                verified_lines.append(f"{eid}\t(verify failed: {redact_secrets(str(exc), client.token)})")

    if verified_lines:
        return f"OK {dom}.{svc}\n" + "\n".join(verified_lines)
    if resp_states:
        changed = [_format_entity_line(st, client.token) for st in list(resp_states.values())[:5]]
        if changed:
            return f"OK {dom}.{svc}\n" + "\n".join(changed)
    return f"OK {dom}.{svc}"


def _cmd_services(client: HAClient, domain: str) -> str:
    dom = domain.strip().lower()
    if not dom:
        raise ValueError("services requires <domain>")
    all_services = client.request("GET", "/services")
    for entry in all_services:
        if str(entry.get("domain", "")).lower() == dom:
            svcs = entry.get("services") or {}
            lines: list[str] = []
            for name, info in sorted(svcs.items()):
                desc = (info.get("description") or "").strip().splitlines()[0] if info.get("description") else ""
                fields = ", ".join(sorted((info.get("fields") or {}).keys()))
                fld_part = f" [{fields}]" if fields else ""
                lines.append(f"{dom}.{name}{fld_part}: {desc}".rstrip(": "))
            return "\n".join(lines) if lines else f"(no services for domain '{dom}')"
    return f"(domain '{dom}' not found)"


def _cmd_errors(client: HAClient, lines_count: int = 40) -> str:
    raw = client.request("GET", "/error_log", expect_json=False)
    redacted = redact_secrets(raw, client.token)
    lines = redacted.splitlines()
    n = max(1, min(500, int(lines_count)))
    tail = lines[-n:]
    return "\n".join(tail) if tail else "(error log empty)"


def _usage() -> str:
    return (
        "Usage: ha-ctl <command> [args...]\n"
        "Commands:\n"
        "  status\n"
        "  config\n"
        "  states [domain] [--limit N]\n"
        "  search <query...>\n"
        "  get <entity_id>\n"
        "  areas\n"
        "  modes\n"
        "  call <domain> <service> <entity_id|-> [json_extra] [--wait SEC|--no-wait] [--no-verify] [--return-response]\n"
        "  services <domain>\n"
        "  errors [lines]\n"
    )


def run_cli(
    argv: list[str],
    *,
    base_url: str | None = None,
    token: str | None = None,
) -> tuple[int, str, str]:
    """Execute ha-ctl command and return (exit_code, stdout, stderr)."""
    if not argv or argv[0] in ("-h", "--help", "help"):
        return (0, _usage(), "")

    cmd = argv[0].lower()
    rest = argv[1:]

    try:
        with HAClient(base_url=base_url, token=token) as client:
            if cmd == "status":
                out = _cmd_status(client)
            elif cmd == "config":
                out = _cmd_config(client)
            elif cmd == "states":
                domain_arg: str | None = None
                limit_val = DEFAULT_STATES_LIMIT
                i = 0
                while i < len(rest):
                    arg = rest[i]
                    if arg == "--limit":
                        if i + 1 >= len(rest):
                            return (2, "", "Usage: ha-ctl states [domain] [--limit N]\n")
                        try:
                            limit_val = max(0, int(rest[i + 1]))
                        except ValueError:
                            return (2, "", "Usage: ha-ctl states [domain] [--limit N]\n")
                        i += 2
                    elif arg.startswith("--limit="):
                        try:
                            limit_val = max(0, int(arg.split("=", 1)[1]))
                        except ValueError:
                            return (2, "", "Usage: ha-ctl states [domain] [--limit N]\n")
                        i += 1
                    elif domain_arg is None and not arg.startswith("--"):
                        domain_arg = arg
                        i += 1
                    else:
                        return (2, "", "Usage: ha-ctl states [domain] [--limit N]\n")
                out = _cmd_states(client, domain_arg, limit=limit_val)
            elif cmd == "search":
                if not rest:
                    return (2, "", "Usage: ha-ctl search <query...>\n")
                out = _cmd_search(client, " ".join(rest))
            elif cmd == "get":
                if len(rest) != 1:
                    return (2, "", "Usage: ha-ctl get <entity_id>\n")
                out = _cmd_get(client, rest[0])
            elif cmd == "areas":
                out = _cmd_areas(client)
            elif cmd == "modes":
                out = _cmd_modes(client)
            elif cmd == "call":
                return_response = False
                no_verify = False
                wait_sec = DEFAULT_CALL_WAIT_SEC
                explicit_wait = False
                pos: list[str] = []
                i = 0
                while i < len(rest):
                    arg = rest[i]
                    if arg == "--return-response":
                        return_response = True
                        i += 1
                    elif arg == "--no-wait":
                        wait_sec = 0.0
                        explicit_wait = True
                        i += 1
                    elif arg == "--no-verify":
                        no_verify = True
                        i += 1
                    elif arg == "--wait":
                        if i + 1 >= len(rest):
                            return (2, "", "Usage: ha-ctl call <domain> <service> <entity_id|-> [json_extra] [--wait SEC|--no-wait] [--no-verify] [--return-response]\n")
                        try:
                            wait_sec = max(0.0, min(10.0, float(rest[i + 1])))
                        except ValueError:
                            return (2, "", "Usage: --wait must be a number of seconds (0..10)\n")
                        explicit_wait = True
                        i += 2
                    elif arg.startswith("--wait="):
                        try:
                            wait_sec = max(0.0, min(10.0, float(arg.split("=", 1)[1])))
                        except ValueError:
                            return (2, "", "Usage: --wait must be a number of seconds (0..10)\n")
                        explicit_wait = True
                        i += 1
                    else:
                        pos.append(arg)
                        i += 1
                if len(pos) < 3 or len(pos) > 4:
                    return (
                        2,
                        "",
                        "Usage: ha-ctl call <domain> <service> <entity_id|-> [json_extra] [--wait SEC|--no-wait] [--no-verify] [--return-response]\n",
                    )
                out = _cmd_call(
                    client,
                    pos[0],
                    pos[1],
                    pos[2],
                    pos[3] if len(pos) == 4 else None,
                    return_response=return_response,
                    wait_sec=wait_sec,
                    explicit_wait=explicit_wait,
                    no_verify=no_verify,
                )
            elif cmd == "services":
                if len(rest) != 1:
                    return (2, "", "Usage: ha-ctl services <domain>\n")
                out = _cmd_services(client, rest[0])
            elif cmd == "errors":
                if len(rest) > 1:
                    return (2, "", "Usage: ha-ctl errors [lines]\n")
                if rest:
                    try:
                        n = int(rest[0])
                    except ValueError:
                        return (2, "", "Usage: ha-ctl errors [lines]\n")
                else:
                    n = 40
                out = _cmd_errors(client, n)
            else:
                return (2, "", f"Unknown command: {cmd}\n{_usage()}")
        return (0, out + ("\n" if out and not out.endswith("\n") else ""), "")
    except Exception as exc:
        safe_err = redact_secrets(str(exc), token or "")
        for env_key in ("SUPERVISOR_TOKEN", "HA_TOKEN"):
            safe_err = redact_secrets(safe_err, os.environ.get(env_key, ""))
        return (1, "", f"ha-ctl error: {safe_err}\n")


def main(argv: list[str] | None = None) -> int:
    code, out, err = run_cli(sys.argv[1:] if argv is None else argv)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
