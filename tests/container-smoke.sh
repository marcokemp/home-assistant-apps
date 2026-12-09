#!/usr/bin/env bash
# No network access and no Home Assistant instance. All values are synthetic.
set -euo pipefail

docker run -i --rm --network none --entrypoint sh ha-maintenance-broker:offline -s <<'BROKER'
set -eu
mkdir -p /data /ssl
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout /ssl/test.key -out /ssl/test.crt >/dev/null 2>&1
SUPERVISOR_TOKEN=offline-fixture python -B - <<'PY'
import asyncio
import json
from pathlib import Path
import ssl
from aiohttp import ClientSession
import app

async def main():
    token = "m" * 40
    Path("/data/options.json").write_text(json.dumps({
        "machine_token": token, "operator_code": "o" * 40, "worker_token": "w" * 40,
        "worker_host": "local-ha-maintenance-worker", "app_logs": [],
        "reload_domains": [], "projects": [], "tls_cert": "test.crt", "tls_key": "test.key",
    }))
    service = asyncio.create_task(app.serve())
    try:
        # Wait for the app's two listeners instead of polling an external service.
        for _ in range(50):
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", 8099)
                writer.close()
                await writer.wait_closed()
                break
            except OSError:
                await asyncio.sleep(.05)
        trust = ssl.create_default_context(cafile="/ssl/test.crt")
        async with ClientSession() as session:
            async with session.get("https://localhost:8443/v1/health", ssl=trust) as response:
                assert response.status == 401
            async with session.get("https://localhost:8443/v1/health", ssl=trust,
                                   headers={"Authorization": "Bearer " + token}) as response:
                assert response.status == 200 and (await response.json())["version"]
            async with session.get("http://127.0.0.1:8099/") as response:
                assert response.status == 403
        print("Broker container: trusted TLS, bearer authentication, and direct owner-port denial passed")
    finally:
        service.cancel()
        await asyncio.gather(service, return_exceptions=True)

asyncio.run(main())
PY
BROKER

docker run -i --rm --network none --entrypoint python3 ha-maintenance-worker:offline -B - <<'WORKER'
import asyncio
from ipaddress import IPv4Address
from pathlib import Path
import tempfile
from app import Worker

async def main():
    with tempfile.TemporaryDirectory() as root:
        worker = Worker("w" * 40, Path(root) / "firmware")
        result = await worker.operation("validate", {
            "project": "test.yaml", "revision": "a" * 40, "address": str(IPv4Address(167772202)),
            "files": {"test.yaml": "esphome:\n  name: maintenance-test\nesp8266:\n  board: d1_mini\nlogger:\n"},
        })
        assert result == {"success": True}, result
        print("Worker container: native ESPHome configuration validation passed")

asyncio.run(main())
WORKER
