# Changelog

## 0.2.0

- Reuse the official ESPHome Device Builder for validation, builds, device logs, and owner-approved OTA. Remove the standalone worker.
- Use the existing Home Assistant HTTPS origin through a dedicated non-admin Core bridge. Remove the dedicated relay and TLS listener.
- Preserve revision checks, one-use owner approval, and private retention and digest checks for available firmware.

## 0.1.0

- Initial Home Assistant OS app repository with local amd64 image builds.
- Added revision-bound Home Assistant maintenance and independent ingress approval.
- Added optional Device Builder diagnostics and isolated, digest-bound ESPHome firmware builds and uploads.
