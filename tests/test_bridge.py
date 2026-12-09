"""Exercise the fixed bridge routes with real Core authentication context keys."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from homeassistant.components.http import KEY_HASS_USER

from custom_components.maintenance_bridge import DOMAIN, MaintenanceView


class BridgeTest(unittest.IsolatedAsyncioTestCase):
    async def test_only_designated_non_admin_user_reaches_fixed_loopback_routes(self):
        machine = web.Application()
        requests = []

        async def broker(request):
            requests.append((request.method, request.path, dict(request.query),
                             request.headers.get("Authorization"),
                             await request.json() if request.method == "POST" else None))
            return web.json_response({"result": "ok"})

        machine.router.add_route("*", "/v1/{operation}", broker)
        view = MaintenanceView(SimpleNamespace(data={DOMAIN: {"user_id": "codex", "token": "local-secret"}}))
        self.assertTrue(view.requires_auth)
        identities = {
            "codex": SimpleNamespace(id="codex", is_active=True, is_admin=False),
            "other": SimpleNamespace(id="other", is_active=True, is_admin=False),
            "admin": SimpleNamespace(id="codex", is_active=True, is_admin=True),
            "inactive": SimpleNamespace(id="codex", is_active=False, is_admin=False),
        }

        @web.middleware
        async def fake_core_auth(request, handler):
            user = identities.get(request.headers.get("Fixture-Identity"))
            if user:
                request[KEY_HASS_USER] = user
            return await handler(request)

        core = web.Application(middlewares=[fake_core_auth])
        core.router.add_get(view.url, lambda request: view.get(request, **request.match_info))
        core.router.add_post(view.url, lambda request: view.post(request, **request.match_info))
        async with TestServer(machine) as upstream, TestClient(TestServer(core)) as client:
            with patch("custom_components.maintenance_bridge.PORT", upstream.port), patch(
                "custom_components.maintenance_bridge.async_get_clientsession", return_value=client.session,
            ):
                root = "/api/maintenance_bridge/v1"
                for identity in ("", "other", "admin", "inactive"):
                    response = await client.get(root + "/health", headers={"Fixture-Identity": identity})
                    self.assertEqual(response.status, 403)
                headers = {"Fixture-Identity": "codex", "Authorization": "Bearer original-ha-token"}
                self.assertEqual((await client.get(root + "/owner", headers=headers)).status, 404)
                self.assertEqual((await client.get(root + "/health?url=http://external", headers=headers)).status, 400)
                self.assertEqual((await client.get(root + "/logs?source=core&source=app", headers=headers)).status, 400)
                self.assertEqual((await client.get(root + "/logs?source=core", headers=headers)).status, 200)
                self.assertEqual((await client.post(root + "/ota", json={"project": "test.yaml"}, headers=headers)).status, 200)
        self.assertEqual(requests, [
            ("GET", "/v1/logs", {"source": "core"}, "Bearer local-secret", None),
            ("POST", "/v1/ota", {}, "Bearer local-secret", {"project": "test.yaml"}),
        ])
