# Architecture and upstream API review

Scope: Home Assistant Core 2026.11.2, ESPHome 2026.11 and Device Builder 1.28.1. Supervisor is independently versioned. Verify its ingress metadata in the lab.

## One existing public-facing connection

- **Home Assistant app Ingress** remains the owner interface. The Core ingress URL uses a Supervisor session; a Home Assistant long-lived REST token does not establish that session. The broker retains the admin-panel setting, verifies the Supervisor peer and checks a separate owner code. Machine requests do not receive an ingress session or reach the approval listener.
- **Core HTTP integration** supplies one authenticated path on the existing Home Assistant HTTPS origin. It checks the authenticated Core user ID, active status and non-admin status, then forwards fixed operation names to a single loopback port using a separate local credential. It ignores client authorization and forwarded headers when making that call. Install the bridge locally under ignored `custom_components/`. Keep its source in this app repository. No container shell, reverse-proxy pass-through, or generic service credential is exposed.
- **Private routing** uses the existing Tailscale permission and HA token. Because the same Core HTTP server also serves other origins, the public Cloudflare route must deny the bridge path. No new relay or certificate is needed. A generic REST-command or webhook facade would complicate per-user permissions and response handling; a session-cookie broker would couple Codex to interactive ingress authorization.
- **Internal app communication** uses HAOS host networking and documented Supervisor app-info endpoints for dynamic ingress addresses. The machine listener binds loopback and the owner listener binds the Supervisor gateway address reported for the broker. For the official Device Builder app, the broker checks Supervisor metadata and connects to the trusted, loopback-only Device Builder ingress site. That site is used by the app's own announced MCP service. No 6052 LAN mapping or Device Builder session token is required. Host-network access is broader than a bridge network inside HAOS, but the broker exposes neither a routing primitive nor a command shell. Confirm listener bindings and peer enforcement in the lab.

## Reused Device Builder capabilities

| Capability | Interface |
| --- | --- |
| Inventory, validate and compile | Fixed MCP calls `list_devices`, `validate_config`, `compile` and `get_job` on the existing Device Builder. The same handlers use its local secrets and caches. |
| Live logs and OTA | WebSocket `devices/logs` for a short sample, `firmware/get_jobs` for preflight, and `firmware/upload` for one configured LAN target after owner approval. |
| Available artifacts | WebSocket `firmware/get_binaries` and `firmware/download_token`, then HTTP download to the broker's private data. The broker verifies SHA-256 where the builder offers a suitable artifact. |
| HA maintenance | Fixed Core REST and WebSocket operations, Supervisor backup and restart APIs, and git-ha-ppens revision and validation observation. Broader HA administrative MCP remains outside the broker's exposed surface. |

The old compiler worker is removed. Device Builder can now resolve remote packages (including projects using upstream packages), and its normal manual UI remains intact. Treat remote package sources and custom ESPHome code as trusted inputs: building runs with Device Builder's existing local filesystem and network privileges. Pin and review dependencies and deploy reviewed Git revisions. The broker only compiles and validates operator-allowlisted deployed projects and does not expose Device Builder's YAML, secrets, write operations, or arbitrary tool names.

Device Builder's upload binds a project and destination, not an immutable artifact handle. The broker rechecks the verified Git revision, local source and secret fingerprint, compile job, project state and optional artifact digest immediately before enqueuing upload. The queue can still read changed output if another client modifies the project after the check. The supported safety model is exclusive device work during the entire build and owner-approved upload window. Reused caches and remote dependencies can change across builds. Rebuilds of an old Git revision are not proof of artifact equivalence.

[Device Builder API v1.28.1](https://github.com/esphome/device-builder/blob/1.28.1/docs/API.md) · [Device Builder ingress binding options](https://github.com/esphome/device-builder/blob/1.28.1/esphome_device_builder/__main__.py) · [Core Ingress implementation v2026.11.2](https://github.com/home-assistant/core/blob/2026.11.2/homeassistant/components/hassio/ingress.py) · [Supervisor endpoints](https://developers.home-assistant.io/docs/api/supervisor/endpoints/)
