---
name: home-assistant
description: 'Control the local Home Assistant instance via the Home Assistant Supervisor API. Use whenever the user asks about their smart home, lights, switches, climate/AC, blinds/covers, sensors, scenes, automations, media players, or home status.'
---
# Home Assistant (Local Supervisor API)

This agent runs inside a Home Assistant OS Add-on with `homeassistant_api: true`.
It talks to the local Supervisor API (`http://supervisor/core/api`) via auto-injected `$SUPERVISOR_TOKEN` — **never print or store `$SUPERVISOR_TOKEN`**.

## Fast Path: `ha-ctl` CLI (Preferred)

Use `/usr/local/bin/ha-ctl` for low-latency, single-call control and verification (reuses local HTTP keep-alive and returns compact output):

```bash
# Instance health & config (timezone, units, version)
ha-ctl status
ha-ctl config

# Discover entities, areas, and wall-switch operation modes (large `states` lists are capped; prefer `search`)
ha-ctl states light                      # list entities in a domain (or omit domain for capped summary)
ha-ctl search "living"                   # case-insensitive entity_id / friendly_name search
ha-ctl get light.example                 # full state & attributes (sensitive tokens auto-redacted)
ha-ctl areas                             # areas and their assigned entities
ha-ctl modes                             # check select.*operation_mode* (decoupled vs control_relay)

# Call a service AND get verified post-action state in one command (default settle wait; POST is never retried)
ha-ctl call light turn_on light.example '{"brightness_pct": 80}'
ha-ctl call climate set_temperature climate.example '{"temperature": 24, "hvac_mode": "cool"}'
ha-ctl call light turn_on light.example '{"brightness_pct": 50}' --wait 0.5   # custom settle wait (or --no-wait)
ha-ctl call homeassistant restart - --no-verify                              # skip post-call state read on restart

# Inspect available service schemas or recent HA error logs
ha-ctl services climate
ha-ctl errors 50
```

## Advanced Fallback: Raw Supervisor REST API (`curl`)

Use `curl` when `ha-ctl` does not cover an endpoint (custom Jinja2 templates, service responses via `?return_response`, history, or logbook). Check `ha-ctl config` first for the instance's `time_zone`.

```bash
HA_API="http://supervisor/core/api"

# Custom Jinja2 template query
curl -sS -X POST -H "Authorization: Bearer $SUPERVISOR_TOKEN" -H "Content-Type: application/json" \
  -d '{"template": "{{ states.light | selectattr(\"state\", \"eq\", \"on\") | map(attribute=\"entity_id\") | list }}"}' \
  "$HA_API/template"

# Service call that returns data (e.g. weather forecast, todo items)
curl -sS -X POST -H "Authorization: Bearer $SUPERVISOR_TOKEN" -H "Content-Type: application/json" \
  -d '{"entity_id": "weather.example", "type": "daily"}' \
  "$HA_API/services/weather/get_forecasts?return_response"

# Entity history (use instance timezone offset from `ha-ctl config`)
curl -sS -H "Authorization: Bearer $SUPERVISOR_TOKEN" \
  "$HA_API/history/period/2026-01-01T00:00:00Z?filter_entity_id=sensor.example&minimal_response&no_attributes" | jq .
```

## Operating Guidelines

1. **Check local household memory first:** Before toggling switches or executing broad commands (like "all lights off"), check workspace household notes (`memory/topics/home.md` or `.agents/rules/` if present) for residence-specific quirks — such as always-on dumb relays, mixed wireless/relay rooms, offline/physical-only switches, or automation side effects.
2. **Discover before acting:** If an entity isn't already known from household memory, query via `ha-ctl search`, `ha-ctl areas`, or `ha-ctl get` rather than guessing `entity_id`s.
3. **Respect decoupled wall switches:** Run `ha-ctl modes` (or consult household notes) before toggling `switch.*` entities — if a wall switch is in `decoupled` mode, **never** turn off its relay `switch.*`; control the wireless `light.*` (or mapped target) directly instead.
4. **Handle offline entities calmly:** If an entity is `unavailable` or `unknown` (or documented as physical-only/broken in household notes), do not retry blindly — report its status plainly.
5. **Confirm sensitive or disruptive actions:** Ask calmly before restarting Home Assistant, editing/deleting automations or dashboards, unlocking locks / disarming security, or toggling critical loads.
6. **Verify after changes:** Always confirm the resulting entity state (returned automatically by `ha-ctl call`, or via `ha-ctl get <entity_id>`) before reporting completion.
7. **Camera snapshots:** To show a live camera image in Telegram, save `curl -sS -H "Authorization: Bearer $SUPERVISOR_TOKEN" "http://supervisor/core/api/camera_proxy/camera.<id>" -o snapshot.jpg` in the workspace and include `[[send_photo:snapshot.jpg | Camera snapshot]]` in your reply.
