---
name: home-assistant
description: 'Control the local Home Assistant instance via the Home Assistant Supervisor API. Use whenever the user asks about their smart home, lights, switches, climate/AC, blinds/covers, sensors, scenes, automations, media players, or home status.'
---
# Home Assistant (Local Supervisor API)

This agent runs inside a Home Assistant OS Add-on with `homeassistant_api: true`.
Use the internal Supervisor API with the auto-injected `$SUPERVISOR_TOKEN` (never print tokens in replies).

## Connection Details

- **REST API Base:** `http://supervisor/core/api`
- **Auth Header:** `Authorization: Bearer $SUPERVISOR_TOKEN`

## Common Commands

```bash
HA_API="http://supervisor/core/api"

# Check API status & instance config
curl -sS -H "Authorization: Bearer $SUPERVISOR_TOKEN" "$HA_API/"
curl -sS -H "Authorization: Bearer $SUPERVISOR_TOKEN" "$HA_API/config" | jq '{location_name, version, time_zone, unit_system}'

# List entities by domain (e.g. light, switch, climate, cover, sensor, scene)
curl -sS -H "Authorization: Bearer $SUPERVISOR_TOKEN" "$HA_API/states" | \
  jq -r '.[] | select(.entity_id | startswith("light.")) | "\(.entity_id)\t\(.state)\t\(.attributes.friendly_name // "")"'

# Search entities by keyword (case-insensitive)
curl -sS -H "Authorization: Bearer $SUPERVISOR_TOKEN" "$HA_API/states" | \
  jq -r '.[] | select((.entity_id + " " + (.attributes.friendly_name // "")) | test("living"; "i")) | "\(.entity_id)\t\(.state)\t\(.attributes.friendly_name // "")"'

# List areas and entities via template API
curl -sS -X POST -H "Authorization: Bearer $SUPERVISOR_TOKEN" -H "Content-Type: application/json" \
  -d '{"template": "{% for a in areas() %}{{ area_name(a) }}: {{ area_entities(a) | list }}\n{% endfor %}"}' \
  "$HA_API/template"

# Call a service (example: turn on a light)
curl -sS -X POST -H "Authorization: Bearer $SUPERVISOR_TOKEN" -H "Content-Type: application/json" \
  -d '{"entity_id": "light.example", "brightness_pct": 80}' \
  "$HA_API/services/light/turn_on"
```

## Operating Guidelines

1. **Discover before acting:** Always query `/states` or `/template` first to find exact `entity_id`s and live states.
2. **Respect decoupled wall switches:** Check `select.*operation_mode*` entities before toggling `switch.*` entities — if a wall switch is in `decoupled` mode, never turn off its relay `switch.*`; control the wireless `light.*` entity directly instead.
3. **Confirm sensitive actions:** Ask for confirmation before restarting Home Assistant, editing automations, unlocking locks, or toggling critical loads.
4. **Verify after changes:** Confirm the resulting entity state after calling a state-changing service.
