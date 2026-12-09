# Restricted HA Maintenance Broker

This app uses the existing ESPHome Device Builder. The machine listener is loopback-only and requires the local bridge credential. The owner UI is available through Supervisor Ingress and requires the separate owner code.

Install the [Core bridge and private route](https://github.com/marcokemp/home-assistant-apps#install-once) before exposing any capability to Codex. Keep Protection mode enabled. Do not publish broker or Device Builder ports.
