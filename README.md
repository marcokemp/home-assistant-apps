# Home Assistant Maintenance Broker

[Add the repository to the Home Assistant App Store](https://my.home-assistant.io/redirect/supervisor_addon_store_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fmarcokemp%2Fhome-assistant-apps)

**Current version: 0.2.0.** The broker uses your existing ESPHome Device Builder for builds and OTA. A small Home Assistant integration lets the designated non-admin Codex user reach the broker through the existing Home Assistant HTTPS connection. [Architecture and API review](ARCHITECTURE.md) · [Changelog](CHANGELOG.md)

## Project status

**Development paused on 9 December 2026.** The next trial will use a dedicated Home Assistant admin account for Codex. Broker installation and live verification are deferred.

Restart from [v0.2.0](https://github.com/marcokemp/home-assistant-apps/tree/v0.2.0) if independent owner approval for restarts, firmware uploads, and restores becomes a requirement for standing access. The release passed its offline tests and build checks. The first live checks are to confirm private HTTPS access, the public Cloudflare path block, and the approval boundary before requesting any maintenance operation. See the [architecture review](ARCHITECTURE.md) and the installation and lab checks below.

## Install once

Install using a trusted administrator session. Start on a lab Home Assistant OS system if available. Leave the existing Device Builder app, automatic startup, watchdog, and network settings as they are.

1. Add this repository and install **Restricted HA Maintenance Broker**. Installation builds the image locally. Keep Protection mode enabled. In a trusted Home Assistant terminal, run `ha addons list` and note the full slug of the existing official ESPHome Device Builder app. Generate two independent high-entropy values, for example with two runs of `openssl rand -hex 32`. Put one in the broker's `bridge_token` option and save the other as `operator_code`. Keep both local. Example options:

   ```yaml
   bridge_token: "<random bridge credential>"
   operator_code: "<different random owner code>"
   device_builder_slug: "<full official Device Builder app slug>"
   backup_password: ""
   auto_reload_validated: false
   app_logs: []
   reload_domains: [automation, script, scene, template]
   projects:
     - file: "bench.yaml"
       address: "<reserved bench-device LAN IPv4>"
   ```

   Use explicit, reserved addresses for the allowed devices. Enter a local backup password if desired for encryption. Start the broker. It has no published machine port. If you previously tested v0.1.0, disable its LAN port mapping and remove its old relay only after confirming nothing else uses that relay. Uninstall the obsolete worker after privately retaining any known-good firmware you need.

2. Copy the release's `custom_components/maintenance_bridge/` directory, including its manifest and translations, into Home Assistant's local `/config/custom_components/maintenance_bridge/`. Do this outside Git. Verify `git check-ignore custom_components/maintenance_bridge/manifest.json` in the live checkout before enabling the bridge, so git-ha-ppens will not publish or overwrite it. A planned Core restart is required to load a new custom integration. Perform that restart only with the owner's explicit approval. Then go to **Settings → Devices & services → Add integration → Maintenance Broker Bridge**. Select the existing dedicated non-admin Codex user and enter the same `bridge_token` you entered in the broker. The integration does not need YAML configuration.

3. Keep the existing private Tailscale route to Home Assistant on TCP 443. **Before permitting Codex access, block the path prefix `/api/maintenance_bridge/` on the public Cloudflare hostname.** For example, on a zone supporting Cloudflare WAF custom rules, apply a **Block** rule to the existing public host using the following expression. Replace the hostname and enable URL normalization for the public route. If your tunnel uses path-based routing instead, reject the same prefix before the catch-all Home Assistant rule.

   ```text
   (http.host eq "replace-with-public-ha-host" and starts_with(http.request.uri.path, "/api/maintenance_bridge/"))
   ```

   Verify the public path is blocked and normal public Home Assistant paths still work. Do not rely on an HTTP Origin or forwarded-host header as a private-network control. The Core integration also requires authenticated access by the exact configured active non-admin user, even if an upstream rule is misconfigured. Keep the broker's owner UI on Home Assistant Supervisor Ingress and open it only in your trusted administrator session. [Cloudflare URL normalization](https://developers.cloudflare.com/rules/normalization/) · [Home Assistant app Ingress](https://developers.home-assistant.io/docs/apps/presentation/)

### Codex settings

Keep the existing `HA_URL` Tailscale HTTPS origin and `HA_TOKEN` HTTP secret scoped to that hostname. Keep `HA_MCP_URL` for direct Home Assistant discovery. This release's `client.py` calls the fixed bridge path with the existing HA token. It needs no separate `BROKER_URL`, `BROKER_TOKEN`, new hostname, relay, certificate or Tailscale grant. Codex does not receive the bridge token, owner code, or Supervisor credential. Use the existing Cloud HTTPS proxy and CA trust.

## Commands

From this repository run `python3 -B client.py <operation>`.

| CLI | What it does |
| --- | --- |
| `health`, `deployment` | Broker version, checked-out Git revision, dirty status, observed git-ha-ppens event and broker check |
| `validate`, `jobs JOB_ID` | Validate the actual Core config and read the revision-bound result |
| `logs core`, `logs integration --logger homeassistant.components.automation`, `logs APP_SLUG` | Core/app log tails or bounded System Log summaries |
| `registry entity\|device\|area [--offset N]`, `traces AUTOMATION_ID [--run RUN_ID]` | Selected registry and automation-trace fields |
| `projects`, `devices`, `builder-job JOB_ID` | Committed projects, scoped Device Builder inventory, and job output |
| `esp-validate FILE`, `esp-compile FILE REVISION`, `esp-logs FILE` | Use Device Builder's real local secrets, package resolution, caches and logs. Poll `jobs JOB_ID` |
| `artifacts` | List privately retained firmware filenames and digests, when available |
| `backup`, `backups`, `backup-job JOB_ID` | Create or inspect a local Supervisor backup |
| `reload REVISION automation script` | Request a targeted reload batch after validating the exact clean deployed revision |
| `restart REVISION`, `restore BACKUP_SLUG`, `ota FILE REVISION BUILD_JOB` | Request independent owner approval |
| `approvals REQUEST_ID`, `jobs JOB_ID` | Poll the decision and follow the resulting job |

Use the `builder_job` returned by a successful **broker-initiated** compile for `ota`. The owner reviews the project, Git SHA, configured target address, build job and digest if one was available, then opens **Settings → Apps → Restricted HA Maintenance Broker → Open Web UI** and enters the separate owner code. The request expires after ten minutes and can be used once. Compile receipts and approvals are cleared if the broker restarts.

The broker verifies the clean Git revision and local ESPHome inputs again immediately before dispatch. It rejects a newer build, a busy project or a deferred install. When Device Builder offers a suitable OTA binary, the broker hashes and retains it, and compares the current hash before upload. The broker sends only Device Builder's explicit-target `firmware/upload` command, never the compile-and-install or deferred-flash command. Device Builder still selects its current mutable output. Do not edit, build, install or clean the same project in Device Builder while broker work or approval is in progress. Do not automatically retry an upload after a timeout; check the upstream job and device first.

For rollback, rebuild an approved prior source revision and request fresh OTA approval, or recover manually from a compatible retained image. Retained images can contain device credentials and stay in the broker's private app data. They are capped to the 12 most recent files. No API serves the image bytes to Codex or injects them into Device Builder's build directory. Use the owner-controlled Device Builder or serial recovery if the board no longer accepts OTA.

Set `auto_reload_validated: true` only if you want to grant standing authority for the listed reload domains after a successful check of the exact clean deployed revision. Leave it off for per-batch owner approval. Restarts, firmware uploads and restore always require independent approval.

## Lab checks and safe updates

1. Confirm private `client.py health` works with the dedicated account. Verify a missing credential, a different user, and an admin user cannot access the bridge, and that the public route is blocked. Confirm Device Builder's port 6052 and broker loopback port 8198 are not reachable from the LAN.
2. Run `deployment`, `validate`, and the corresponding `jobs` request. Verify the SHA and config check. Read bounded logs, one trace and a registry page.
3. Run `devices`, then validate and compile a noncritical bench device at its exact deployed revision. Poll the broker and Device Builder job outputs. Confirm available artifact metadata and sample the device's logs. Make and verify a local lab backup.
4. Request restart, OTA and restore on the lab system. Confirm they stay pending, reject one, let another expire, and verify replay fails. On a disposable target and with separate owner approval, test real operations and recovery. Do not use production HVAC or other critical devices for the initial test.

The app version is announced by its manifest and releases are tagged. Read the changelog before upgrading. Keep the bridge and broker on the same release, finish pending jobs, and take a protected backup. Replace the bridge files locally and arrange an owner-approved Core restart when updating the integration. After upgrading, verify the denied routes and private health before requesting maintenance. If the bridge fails, disable or remove its config entry, leave the public Cloudflare block in place, and use the owner UI or the last known-good app backup for recovery.

Run the offline suite with Python 3.14 and `homeassistant==2026.11.2`, then build and smoke-test the broker image:

```bash
python3 -B -m unittest discover -s tests -v
docker build -t ha-maintenance-broker:offline broker
bash tests/container-smoke.sh
```

The broker keeps owner decisions and jobs in memory and audit entries in local app logs. Responses and snapshots are bounded. Redaction covers known credentials and common patterns, but third-party logs can still contain sensitive data. Limit app-log selections and retain local firmware and backups privately.
