"""Expose designated broker operations to one authenticated Core user."""

import asyncio
import json

from aiohttp import ClientError, ClientTimeout, web
from homeassistant.components.http import KEY_HASS_USER, HomeAssistantView
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import API_PREFIX, DOMAIN, PORT, READ, WRITE


class MaintenanceView(HomeAssistantView):
    url = API_PREFIX + "/{operation}"
    name = "api:maintenance_bridge:v1"
    requires_auth = True

    def __init__(self, hass):
        self.hass = hass

    async def get(self, request, operation):
        return await self.forward(request, operation)

    async def post(self, request, operation):
        return await self.forward(request, operation)

    async def forward(self, request, operation):
        settings = self.hass.data.get(DOMAIN)
        user = request.get(KEY_HASS_USER)
        if (settings is None or user is None or user.id != settings["user_id"]
                or not user.is_active or user.is_admin):
            return web.json_response({"error": "bridge_user_not_authorized"}, status=403)
        if request.method == "GET" and operation in READ:
            query = list(request.query.items())
            if (len(query) > len(READ[operation])
                    or len({key for key, _ in query}) != len(query)
                    or any(key not in READ[operation] or len(value) > 160 for key, value in query)):
                return web.json_response({"error": "invalid_query"}, status=400)
            body = None
        elif request.method == "POST" and operation in WRITE and not request.query:
            query = []
            length = request.content_length
            if type(length) is not int or not 0 < length <= 4096:
                return web.json_response({"error": "json_body_required"}, status=400)
            try:
                async with asyncio.timeout(10):
                    body = json.loads(await request.content.readexactly(length))
            except (ValueError, asyncio.IncompleteReadError, TimeoutError):
                return web.json_response({"error": "invalid_json"}, status=400)
            if not isinstance(body, dict):
                return web.json_response({"error": "invalid_json"}, status=400)
        else:
            return web.json_response({"error": "unknown_operation"}, status=404)
        try:
            client = async_get_clientsession(self.hass)
            async with client.request(
                request.method, f"http://127.0.0.1:{PORT}/v1/{operation}",
                headers={"Authorization": "Bearer " + settings["token"]},
                params=query, json=body, allow_redirects=False, timeout=ClientTimeout(total=100),
            ) as response:
                if 300 <= response.status < 400 or response.content_type != "application/json":
                    return web.json_response({"error": "invalid_broker_response"}, status=502)
                result = bytearray()
                async for chunk in response.content.iter_chunked(16384):
                    result.extend(chunk)
                    if len(result) > 262144:
                        return web.json_response({"error": "broker_response_too_large"}, status=502)
                return web.Response(body=bytes(result), status=response.status, content_type="application/json",
                                    headers={"Cache-Control": "no-store"})
        except (ClientError, TimeoutError):
            return web.json_response({"error": "broker_unavailable"}, status=502)


async def async_setup(hass, config):
    hass.http.register_view(MaintenanceView(hass))
    return True


async def async_setup_entry(hass, entry):
    hass.data[DOMAIN] = entry.data
    return True


async def async_unload_entry(hass, entry):
    hass.data.pop(DOMAIN, None)
    return True
