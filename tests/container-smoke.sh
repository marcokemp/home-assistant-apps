#!/usr/bin/env bash
# No network access and no Home Assistant instance. All values are synthetic.
set -euo pipefail

docker run -i --rm --network none --entrypoint sh ha-maintenance-broker:offline -s <<'BROKER'
set -eu
mkdir -p /data
SUPERVISOR_TOKEN=offline-fixture python -B - <<'PY'
import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock
from aiohttp import ClientSession
import app

async def main():
    token = "m" * 40
    Path("/data/options.json").write_text(json.dumps({
        "bridge_token": token, "operator_code": "o" * 40,
        "app_logs": [], "reload_domains": [], "projects": [],
    }))
    app.Broker.upstream = AsyncMock(return_value={"ingress_port": 8099, "ip_address": "127.0.0.1"})
    service = asyncio.create_task(app.serve())
    try:
        for _ in range(50):
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", app.BRIDGE_PORT)
                writer.close()
                await writer.wait_closed()
                break
            except OSError:
                await asyncio.sleep(.05)
        async with ClientSession() as session:
            url = f"http://127.0.0.1:{app.BRIDGE_PORT}/v1/health"
            async with session.get(url) as response:
                assert response.status == 401
            async with session.get(url, headers={"Authorization": "Bearer " + token}) as response:
                assert response.status == 200 and (await response.json())["version"] == "0.2.0"
            async with session.get("http://127.0.0.1:8099/") as response:
                assert response.status == 403
        print("Broker container: loopback bearer authentication and direct owner-port denial passed")
    finally:
        service.cancel()
        await asyncio.gather(service, return_exceptions=True)

asyncio.run(main())
PY
BROKER
