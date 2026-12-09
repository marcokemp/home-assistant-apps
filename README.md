# Home Assistant maintenance apps

[Add this repository to the Home Assistant App Store](https://my.home-assistant.io/redirect/supervisor_addon_store_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fmarcokemp%2Fhome-assistant-apps)

Current release: **0.1.0**. [Architecture and API review](ARCHITECTURE.md) · [Changelog](CHANGELOG.md)

Two Home Assistant OS apps for narrowly scoped maintenance. Keep both app directories and this repository separate from the git-ha-ppens configuration repository. The CLI can live in a separate Codex checkout.

- **Broker** owns the policy and the Supervisor credential. It uses Supervisor's internal Core REST and WebSocket proxy and the Supervisor backup, job, restart and log routes. It mounts the live checkout read-only and never pulls, pushes, edits configuration or turns on devices.
- **Worker** runs the native ESPHome 2026.11.2 CLI. It has no Home Assistant API permission, host mounts, serial device passthrough, or published port. The broker supplies a bounded snapshot of committed ESPHome sources and the local ESPHome secret file over the authenticated HAOS app network. The worker stages those inputs privately for a single job, strips inherited environment variables for the compiler, and drops the subprocess to an unprivileged user in the app image. Retained firmware is private and can embed Wi-Fi and device credentials.

Neither app needs disabled Protection mode, host networking, Docker socket access, SSH access, or a token to the configuration remote.

## Reused interfaces and scope

The standard Core WebSocket commands provide registry lists, bounded System Log summaries, and automation traces. Supervisor handles full backup, restore, Core restart, and Core/app log reads. Core's config check validates the files actually present under `/config`. Git-ha-ppens remains responsible for Git deployment and its pre-deploy rollback. The broker compares the real Git HEAD with the git-ha-ppens sensor, reports pull/check-failed events observed while connected, and records its own validation against an exact clean revision. Upstream events do not attest a successful validation against a particular SHA. A missed event stays unknown. [App communication](https://developers.home-assistant.io/docs/apps/communication/) · [Supervisor endpoints](https://developers.home-assistant.io/docs/api/supervisor/endpoints/) · [git-ha-ppens](https://github.com/manuveli/git-ha-ppens)

ESPHome 2026.11.2 ships Device Builder 1.28.1. The optional adapter calls only its fixed `list_devices` and `get_job` MCP tools. Keep Device Builder running for normal manual use. Its standard upload consumes the current build artifact, while its install can recompile or queue a deferred flash. The worker keeps exact compiled bytes, binds them to a commit and an approved target, and calls the native ESPHome CLI with that explicit file. [Device Builder API](https://github.com/esphome/device-builder/blob/1.28.1/docs/API.md)

The worker accepts local packages and supported local includes and enables native ESP32/ESP8266 app OTA. It rejects remote packages, external components, custom build hooks and dynamic toolchain settings before invoking ESPHome. Treat firmware sources and toolchains as trusted software. For a project with an upstream Git package, use Device Builder manually, or vendor the reviewed and pinned dependency and its required files in an independently reviewed change. An offline build cannot establish that firmware is safe to deploy.

## One-time HAOS installation

Perform these steps only after approving deployment. Start on a lab Home Assistant OS system if available.

1. Use the repository button at the top of this page. In **Settings → Apps → App store**, install **Restricted HA Maintenance Broker** and **Restricted ESPHome Build Worker**. Supervisor builds their images on the host. For a lab or unpushed release, copy the `broker/` and `worker/` directories under `/addons/`, then use **Check for updates** to find them under **Local apps**. Keep the app repository outside `/config`.
2. Generate **three different** high-entropy values, for example by running `openssl rand -hex 32` three times on a trusted administrator machine. Save the worker token in both apps' secure configuration. Save the owner code only in the broker's local app options and your password manager. Save the machine token in the broker options and later in the Cloud scoped HTTP secret. The broker obtains the Supervisor token automatically. No Home Assistant admin token belongs in Cloud settings.
3. Save the worker options and start it. Leave its port unpublished. Save broker options like the example below. Use DHCP reservations or otherwise stable intended device addresses. When installing from GitHub, replace the example `local-` host with the actual worker app DNS alias. Use the Supervisor app slug with underscores replaced by hyphens. To find the slug, run `ha addons list` in your trusted HA terminal. App log identifiers are Supervisor app slugs and need the actual repository prefix where applicable. Start with `auto_reload_validated: false`.

Worker options:

```yaml
worker_token: "<worker token>"
```

Broker options:

```yaml
machine_token: "<machine token>"
operator_code: "<owner code>"
worker_token: "<same worker token>"
worker_host: "local-ha-maintenance-worker"
device_builder_host: ""
device_builder_token: ""
tls_cert: "ha-maintenance.crt"
tls_key: "ha-maintenance.key"
backup_password: ""
auto_reload_validated: false
app_logs: []
reload_domains: [automation, script, scene, template]
projects:
  - file: "bench.yaml"
    address: "<reserved bench-device LAN IPv4>"
```

For optional inventory and Device Builder job output, set the internal Device Builder app DNS alias and a valid Device Builder bearer session token if that app already has an authenticated direct interface on port 6052. Verify this privately; leave both fields blank if the installed app is ingress-only. Session tokens may expire or be revoked. Inventory otherwise comes from the operator's project/device mapping and committed project presence. The broker never returns connection credentials or the full resolved configuration. The broker requests the local Supervisor backup location. Set a local backup password to encrypt newly created backups, especially before moving backups off the appliance. Existing encrypted backups that require a different password should be restored by the owner from HA's backup UI. Keep encryption material and backups in a secure local or approved off-device store.

### Private HTTPS and Tailscale

The machine port starts disabled in Supervisor. The owner UI is available only through HA app ingress on internal port 8099. Keep 8099 and worker port 8100 unpublished. Configure TLS before publishing the machine port. Do not configure Funnel or router port forwarding.

The following is a concrete setup for a small Linux tailnet relay. It can be an existing trusted machine on the HAOS LAN with a dedicated Tailscale identity. Keep the current Home Assistant Tailscale Serve route as-is.

1. Give the relay the tag `tag:ha-maintenance`. Enable HTTPS certificates in Tailscale and obtain its existing full MagicDNS name, for example `<relay-tailnet-fqdn>`. On the relay run:

   ```bash
   RELAY_FQDN="replace-with-your-relay-fqdn"
   sudo tailscale cert --cert-file /var/lib/ha-maintenance/ha-maintenance.crt \
     --key-file /var/lib/ha-maintenance/ha-maintenance.key "$RELAY_FQDN"
   ```

   Create the parent directory root-owned with mode 0700 first. Transfer these files securely to HAOS `/ssl/` using the broker option names. Restrict key access. Set up renewal and secure re-copy before certificate expiry. Restart **only the broker app** after an updated key/cert pair is installed; this does not restart Home Assistant. Alternatively use your existing trusted certificate automation for this hostname. Verify the hostname and expiry before enabling access.

2. In the broker's **Network** settings explicitly map container `8443/tcp` to host `8443`, then start the broker. Where your firewall supports it, limit that HAOS port to the relay LAN address. No public connection or LAN-wide credential sharing is needed. On the relay run the following listener as a supervised service (replace the LAN address). It forwards bytes and leaves certificate verification and HTTPS authentication end-to-end with the broker:

   ```bash
   HAOS_LAN_IP="replace-with-your-haos-lan-address"
   socat TCP-LISTEN:18443,bind=127.0.0.1,reuseaddr,fork "TCP:${HAOS_LAN_IP}:8443"
   ```

   For persistence on a systemd relay, save this as `/etc/systemd/system/ha-maintenance-relay.service` (adjust the address), then run `sudo systemctl daemon-reload` and `sudo systemctl enable --now ha-maintenance-relay.service` in place of the interactive listener:

   ```ini
   [Unit]
   Description=Home Assistant maintenance private TLS relay
   Wants=network-online.target
   After=network-online.target

   [Service]
   DynamicUser=yes
   NoNewPrivileges=yes
   ExecStart=/usr/bin/socat TCP-LISTEN:18443,bind=127.0.0.1,reuseaddr,fork TCP:<HAOS-LAN-IP>:8443
   Restart=on-failure

   [Install]
   WantedBy=multi-user.target
   ```

   In a separate relay session configure private TCP Serve:

   ```bash
   sudo tailscale serve --bg --tcp=443 tcp://127.0.0.1:18443
   sudo tailscale serve status
   ```

   Use a relay identity whose port 443 is available. Restrict relay-to-HAOS traffic to that single TLS service. Access from Cloud goes to the relay only. The worker reaches the explicitly configured ESPHome device addresses on the local network; do not advertise the device subnet to Cloud.

3. Add a narrow grant for the existing Cloud source tag to the broker relay only. Replace the source tag with your actual dedicated tag. Keep the existing Home Assistant grant.

   ```json
   {"src":["tag:codex-cloud"],"dst":["tag:ha-maintenance"],"ip":["tcp:443"]}
   ```

   Inspect the rest of the tailnet policy for broader grants to that relay. Put `BROKER_URL=https://<relay-tailnet-fqdn>` in the Cloud environment and create `BROKER_TOKEN` as an HTTP secret scoped to that exact hostname. If required by the Cloud policy, allow that hostname over HTTPS. Keep the existing VPN, proxy and CA trust in use. No worker, operator, device, Supervisor or backup credential is needed in Cloud.

## Operations and approvals

Run the following using `python3 client.py <operation>` from this repository. Requests to `/v1/` use a bearer token. Responses contain only operation-specific data. Keep logs, registry data and traces private even after redaction.

| CLI | Capability |
| --- | --- |
| `health`, `deployment` | Broker version, current Git revision and dirty status, observed git-ha-ppens event and broker check |
| `validate`, `jobs JOB_ID` | Check current live Core configuration, then retrieve the revision-bound result |
| `logs core`, `logs integration --logger homeassistant.components.automation`, `logs APP_SLUG` | Core and allowlisted app log tails, or structured integration System Log entries |
| `registry entity\|device\|area [--offset N]` | Selected registry fields, up to 100 per response |
| `traces AUTOMATION_ID [--run RUN_ID]` | Trace summaries and executed path keys; omit variables, input payloads and config |
| `projects`, `devices`, `builder-job JOB_ID` | Committed projects and scoped Device Builder inventory or compile-job output |
| `esp-validate FILE`, `esp-compile FILE`, `esp-logs FILE` | Worker operation, then `jobs JOB_ID` for success and bounded output; live logs are a short sample |
| `artifacts` | Retained firmware metadata by project, revision, address and SHA-256 |
| `backup`, `backups`, `backup-job JOB_ID` | Queue full Supervisor backup, list metadata, read job progress |
| `reload REVISION automation script` | Request a targeted batch after successful broker validation of the same clean deployed revision |
| `restart REVISION`, `restore BACKUP_SLUG`, `ota FILE REVISION SHA256` | Create pending owner request only |
| `approvals REQUEST_ID`, `jobs JOB_ID` | Poll decision and then operation status |

An owner approves in **Settings → Apps → Restricted HA Maintenance Broker → Open Web UI**. Confirm the exact operation, revision and domains or backup slug or target and firmware digest where applicable, enter the separate owner code, and approve once. Pending requests expire after ten minutes, are consumed before dispatch and are lost on app restart. The owner listener checks the actual Supervisor ingress peer address, and machine API routing cannot reach the approval handler. Knowing the machine token or request ID does not authorize restart, restore or flash. Requests cannot substitute a path, service, network destination or artifact after approval.

For restarts and reloads, the broker rechecks validation, clean HEAD, and its fingerprint of local secrets and the device, entity and area registries. OTA also rechecks the exact staged inputs used when the approval was requested, including the local transport configuration and secrets. Fingerprints stay local. If an unhealthy Core cannot be validated, use the owner’s local recovery tools. Default policy requires one approval for the entire reload batch. If you have independently authorized Codex deployments and want no extra approval, explicitly set `auto_reload_validated: true` and restrict `reload_domains`. This is a standing grant to the machine credential for those domains on a clean revision with a current broker check; it does not certify conversational approval. Keep it off if you need per-revision human authorization. No automatic reload automation is installed. Git-ha-ppens remains a separate process, so coordinate its sync window and avoid simultaneous edits while a reload or build is running.

For firmware rollback, select the previously verified SHA-256 and revision using `artifacts`, and request a new OTA approval for that exact image and configured address. A retained build is only useful as rollback after it is known good on that device. The worker uses the current local project to connect with current OTA credentials and verifies retained bytes immediately before invoking native ESPHome OTA. It refuses to flash factory, bootloader or partition-table images through this API. Do not retry an uncertain upload automatically. First check reachability and firmware version through HA or Device Builder. If native OTA is unavailable, the board uses incompatible partitions or anti-rollback settings, or the device no longer boots, use the device's documented safe-mode or physical USB/serial recovery through Device Builder after owner approval. Hardware recovery is not remotely generalizable.

## Testing

Offline, from this repo, use Python 3.14 with aiohttp 3.14.5 and PyYAML 6.0.3. The tests use fake upstream operations and the local loopback test server.

```bash
python3 -m venv .venv
.venv/bin/pip install aiohttp==3.14.5 PyYAML==6.0.3
.venv/bin/python -B -m unittest discover -s tests -v
docker build -t ha-maintenance-broker:offline broker
docker build -t ha-maintenance-worker:offline worker
bash tests/container-smoke.sh
```

If your build environment requires an additional trusted CA, pass an approved CA bundle as Docker BuildKit secret `build_ca`. Keep TLS and package verification enabled. A clean firmware build needs access to ESPHome's trusted toolchain and platform artifact registries from the worker. Source validation can run without contacting devices.

After approval to deploy to a lab host, test in this order:

1. Verify HTTPS with the machine URL and CA trust. Request `/v1/health` without a credential and expect HTTP 401. Run `python3 client.py health` through the Cloud binding and expect a version. Verify that only the specified relay endpoint is reachable from the Cloud tag. Confirm that the owner UI and worker aren't reachable through the machine endpoint.
2. Run `deployment`, `validate`, then `jobs JOB_ID`. Compare the SHA to the local HA Git checkout and verify that the check result is valid. Check core log output, an allowlisted app log, the three registry kinds, and a known recent automation trace. Confirm scope and expected redaction.
3. Run `projects`, then `esp-validate`, `esp-compile` and `esp-logs` for a noncritical bench device with its local secrets and an owner-set address. Poll jobs. Verify the compilation reports the SHA-256 and exact revision, and that `artifacts` can list it. Check disk and memory on your hardware. Then create a lab backup and poll the Supervisor job. Verify the resulting backup appears in HA. After a restore, review the restored app settings and credentials before opening access again.
4. Request a restart and an OTA on the lab installation. Confirm no action starts without owner approval. Reject a request, verify a replay fails, and let another expire. For actual destructive tests use a disposable HAOS instance and a bench device. Separately approve one OTA, verify the expected version, then approve rollback to a known-good retained artifact. Separately approve a lab restart and backup restore after verifying backup access. Do not exercise production restart, flash or restore as a routine smoke test.

## Offline verification in this candidate

The amd64 images built successfully. No-network container smoke tests verified the TLS listener, bearer enforcement, owner-port peer checks and native ESPHome validation. The automated offline tests cover approval expiry/replay, revision checks, secret projection, Git blob matching, backup and restore separation, allowed OTA arguments, and refusal to upload modified artifacts. Local-package project layouts were validated with synthetic secrets. Remote package refusal is covered by tests. A native ESP8266 build with synthetic input completed and the worker retained its firmware digest. This build used the Cloud toolchain egress proxy and its trusted CA. No live firmware, logs, backups, restart, reload or restore were exercised.

## Limits and operations

- This version is an offline-tested candidate. Supervisor role compatibility, remote TLS wiring, ESPHome builds on the actual HAOS host, and device-specific OTA/recovery still need the staged checks above. No live installation or permission changes are included.
- The worker serializes its native operations. The broker bounds reads, jobs, log tails, retained firmware, and operation time. The apps cannot lock out git-ha-ppens or a simultaneous Device Builder upload. Keep interactive deployments coordinated. The source snapshot verifies each committed file's Git blob and reads only the separate ESPHome secret file, but secrets themselves are not checked into Git. Keep this file local.
- Current caps are 32 retained firmware artifacts at up to 20 MB each, 32 recent broker jobs in memory, and 16 active owner requests. When full, use the worker's local app-data maintenance while the worker is stopped to remove matched, obsolete firmware pairs by their internal basename. Keep a known-good pair. No network deletion endpoint is included. Broker job and approval history is volatile. Supervisor backup records and worker artifacts have separate storage.
- Audit entries go to local broker app logs. Take care when backing up app data because firmware and saved options can contain secrets. Log redaction covers known values and common credential patterns, but arbitrary third-party log text can contain sensitive data. Limit app-log allowlists and use trusted administrators for full logs.

## Versioned updates and recovery

The App Store reads each app's `version` from its manifest. Releases are tagged in this repository. Before upgrading, read both app changelogs, finish pending operations, take a protected backup, and retain known-good firmware metadata. Update the worker first if both apps change, then the broker, and re-run health, validation and the denied-approval check. Enable app auto-updates only if that rollout policy fits your installation. Check the manifests and changelog in one pull request when preparing a release.

If an update breaks the machine API, close the broker's published port in its Network options and use the HA UI for maintenance. Restore the last known-good app backup or install a reviewed older tag as local apps under `/addons/`. Keep only one active instance for each role and update the worker's DNS alias if you switch between local and GitHub app installs. Review restored credentials and recheck the approval boundary before re-exposing the API. If the broker may have leaked a credential, revoke and rotate it in HAOS and in the matching Cloud secret binding.
