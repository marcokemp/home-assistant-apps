# Restricted ESPHome Build Worker

Leave the worker port unpublished. Only the broker needs the worker token. Native ESPHome operates on a temporary, revision-checked source snapshot and keeps successful firmware in its private app data directory. Retained firmware can embed local device credentials.

See the [repository guide](https://github.com/marcokemp/home-assistant-apps) for the source policy, build and OTA workflow, rollback, and recovery.
