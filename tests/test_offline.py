import asyncio
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import AsyncMock

from aiohttp.test_utils import TestClient, TestServer

ROOT = Path(__file__).resolve().parents[1]


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    item = importlib.util.module_from_spec(spec)
    sys.modules[name] = item
    spec.loader.exec_module(item)
    return item


broker = module("maintenance_broker", "broker/app.py")
REV = "a" * 40
PROJECT = "bench.yaml"
DEVICE = str(__import__("ipaddress").IPv4Address(167772202))


def options(**changes):
    return {"bridge_token": "m" * 40, "operator_code": "o" * 40, "app_logs": [],
            "reload_domains": ["automation", "script"], "projects": [{"file": PROJECT, "address": DEVICE}],
            **changes}


class BrokerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.broker = broker.Broker(options(), "fixture-supervisor-token")
        self.broker.upstream = AsyncMock(return_value={})
        self.broker.revision = AsyncMock(return_value=(REV, False))
        self.machine = TestClient(TestServer(broker.machine_app(self.broker)))
        self.addAsyncCleanup(self.machine.close)
        await self.machine.start_server()
        self.headers = {"Authorization": "Bearer " + self.broker.token}
        self.owner = broker.owner_app(self.broker)
        # Model a request already terminated by Supervisor ingress. The
        # production app uses the peer address, never an HTTP header.
        @broker.web.middleware
        async def supervisor_peer(request, handler):
            return await handler(request.clone(remote="172.30.32.2"))
        self.owner.middlewares.insert(0, supervisor_peer)
        self.operator = TestClient(TestServer(self.owner))
        self.addAsyncCleanup(self.operator.close)
        await self.operator.start_server()

    async def asyncTearDown(self):
        await asyncio.gather(*self.broker.tasks)

    async def post(self, action, body, status=202):
        response = await self.machine.post("/v1/" + action, json=body, headers=self.headers)
        self.assertEqual(response.status, status)
        return await response.json()

    async def approve(self, identifier, code=None):
        return await self.operator.post("/", data={"id": identifier,
                                                   "code": self.broker.owner if code is None else code,
                                                   "decision": "approve"})

    async def test_machine_cannot_approve_or_forward(self):
        self.assertEqual((await self.machine.get("/v1/health")).status, 401)
        self.assertEqual((await self.machine.post("/", json={}, headers=self.headers)).status, 404)
        await self.post("forward", {"url": "http://supervisor/core/restart"}, 404)
        await self.post("restart", {"force": True}, 400)
        self.broker.upstream.assert_not_awaited()

    async def test_owner_approval_is_once_and_credential_distinct(self):
        await self.post("restart", {"revision": REV}, 409)
        self.broker.validated = (REV, time.monotonic() + 60, self.broker.local_core_context())
        record = await self.post("restart", {"revision": REV})
        identifier = record["approval_id"]
        self.broker.upstream.assert_not_awaited()
        self.assertEqual((await self.approve(identifier, self.broker.token)).status, 403)
        self.assertEqual((await self.approve(identifier)).status, 200)
        await asyncio.gather(*self.broker.tasks)
        self.broker.upstream.assert_awaited_once_with("POST", "/core/restart", {})
        self.assertEqual((await self.approve(identifier)).status, 404)

    async def test_owner_ingress_rejects_direct_client(self):
        async with TestClient(TestServer(broker.owner_app(self.broker))) as client:
            response = await client.get("/", headers={"X-Forwarded-For": "172.30.32.2"})
            self.assertEqual(response.status, 403)

    async def test_reload_checks_bound_revision_again(self):
        data = {"revision": REV, "domains": ["automation"]}
        await self.post("reload", data, 409)
        self.broker.upstream.return_value = {"result": "valid"}
        await self.post("validate", {})
        await asyncio.gather(*self.broker.tasks)
        item = await self.post("reload", data)
        self.broker.revision.return_value = ("b" * 40, False)
        self.assertEqual((await self.approve(item["approval_id"])).status, 200)
        await asyncio.gather(*self.broker.tasks)
        self.broker.upstream.assert_awaited_once_with("POST", "/core/api/config/core/check_config", {})
        self.assertEqual(list(self.broker.jobs.values())[-1]["error"], "validation_expired_or_changed")

    async def test_expired_request_never_executes(self):
        self.broker.validated = (REV, time.monotonic() + 60, self.broker.local_core_context())
        identifier = (await self.post("restart", {"revision": REV}))["approval_id"]
        self.broker.approvals[identifier].expires = 0
        self.assertEqual((await self.approve(identifier)).status, 404)
        self.broker.upstream.assert_not_awaited()

    async def test_standing_reload_opt_in_and_only_fixed_service(self):
        self.broker.auto_reload = True
        self.broker.upstream.return_value = {"result": "valid"}
        await self.post("validate", {})
        await asyncio.gather(*self.broker.tasks)
        await self.post("reload", {"revision": REV, "domains": ["homeassistant"]}, 400)
        await self.post("reload", {"revision": REV, "domains": ["automation"]})
        await asyncio.gather(*self.broker.tasks)
        self.assertEqual(self.broker.upstream.await_args.args, ("POST", "/core/api/services/automation/reload", {}))

    async def test_backup_creation_and_restore_are_separate(self):
        self.broker.upstream.return_value = {"job_id": "job1", "slug": "backup1"}
        data = await self.post("backup", {}, 200)
        self.assertEqual(data["supervisor_job_id"], "job1")
        self.broker.upstream.assert_awaited_once_with("POST", "/backups/new/full", {"background": True, "location": [None]})
        self.broker.upstream.return_value = {"done": True}
        restore = await self.post("restore", {"slug": "backup1"})
        self.assertEqual(self.broker.upstream.await_args.args[:2], ("GET", "/backups/backup1/info"))
        self.assertEqual((await self.approve(restore["approval_id"])).status, 200)
        await asyncio.gather(*self.broker.tasks)
        self.assertEqual(self.broker.upstream.await_args.args[:2], ("POST", "/backups/backup1/restore/full"))

    async def test_ota_without_broker_build_cannot_queue(self):
        await self.post("ota", {"project": PROJECT, "revision": REV, "build": "unknown"}, 409)
        self.assertEqual(self.broker.approvals, {})
        self.broker.upstream.assert_not_awaited()

    async def test_device_builder_mcp_wire_only_sends_fixed_read_operations(self):
        requests = []
        app = broker.web.Application()

        async def handler(request):
            self.assertNotIn("Authorization", request.headers)
            message = await request.json()
            requests.append(message)
            args = message["params"]["arguments"]
            value = ([{"configuration": PROJECT, "name": "benchtop", "password": "discard"}]
                     if not args else {"configuration": PROJECT, "status": "completed", "output": ["token=discard"]})
            return broker.web.json_response({"jsonrpc": "2.0", "id": 1, "result": {
                "content": [{"type": "text", "text": json.dumps(value)}], "isError": False,
            }})

        app.router.add_post("/api/mcp", handler)
        async with TestServer(app) as upstream:
            self.broker.builder_port = AsyncMock(return_value=upstream.make_url("/").port)
            self.assertEqual((await self.broker.devices())["devices"], [
                {"configuration": PROJECT, "name": "benchtop"}
            ])
            self.assertNotIn("discard", str(await self.broker.builder_job("compile1")))
        self.assertEqual([msg["params"]["name"] for msg in requests], ["list_devices", "get_job"])
        self.assertTrue(all(msg["method"] == "tools/call" for msg in requests))

    async def test_device_builder_only_read_job_for_allowlisted_project(self):
        self.broker.device_builder_read = AsyncMock(return_value={
            "configuration": PROJECT, "status": "completed", "output": ["token=private"],
        })
        result = await self.broker.builder_job("build")
        self.broker.device_builder_read.assert_awaited_once_with("job", job="build")
        self.assertNotIn("private", str(result))
        self.broker.device_builder_read.return_value = {"configuration": "other.yaml"}
        with self.assertRaisesRegex(broker.Denied, "builder_job_not_allowlisted"):
            await self.broker.builder_job("other")

    def record_build(self):
        context = (REV, "snapshot", DEVICE)
        self.broker.receipts[PROJECT] = {"revision": REV, "job": "compile1",
                                         "context": context, "artifact": "c" * 64}
        self.broker.check_esp_context = AsyncMock(return_value=context)
        self.broker.builder_port = AsyncMock(return_value=6612)
        self.broker.builder_idle = AsyncMock()
        self.broker.builder_ws = AsyncMock(return_value={"job_id": "upload1"})
        self.broker.poll_builder = AsyncMock(return_value={"success": True})
        self.broker.firmware = AsyncMock(return_value="c" * 64)

    async def test_approval_rejects_revision_or_transport_change(self):
        self.record_build()
        result = await self.post("ota", {"project": PROJECT, "revision": REV, "build": "compile1"})
        self.broker.check_esp_context.side_effect = broker.Denied(409, "esp_inputs_changed")
        self.assertEqual((await self.approve(result["approval_id"])).status, 200)
        await asyncio.gather(*self.broker.tasks)
        self.broker.builder_ws.assert_not_awaited()
        self.assertEqual(list(self.broker.jobs.values())[-1]["error"], "esp_inputs_changed")

    async def test_approved_ota_uses_upload_only_to_configured_address(self):
        self.record_build()
        result = await self.post("ota", {"project": PROJECT, "revision": REV, "build": "compile1"})
        self.broker.builder_ws.assert_not_awaited()
        self.assertEqual((await self.approve(result["approval_id"])).status, 200)
        await asyncio.gather(*self.broker.tasks)
        self.broker.builder_ws.assert_awaited_once_with(6612, "firmware/upload",
                                                     {"configuration": PROJECT, "port": DEVICE})

    async def test_approved_ota_rejects_changed_advisory_artifact(self):
        self.record_build()
        result = await self.post("ota", {"project": PROJECT, "revision": REV, "build": "compile1"})
        self.broker.firmware.return_value = "b" * 64
        self.assertEqual((await self.approve(result["approval_id"])).status, 200)
        await asyncio.gather(*self.broker.tasks)
        self.broker.builder_ws.assert_not_awaited()
        self.assertEqual(list(self.broker.jobs.values())[-1]["error"], "artifact_changed")

    async def test_no_deferred_projects_or_replaced_compile(self):
        self.record_build()
        self.broker.builder_idle = broker.Broker.builder_idle.__get__(self.broker)
        self.broker.builder_ws.return_value = [{"status": "queued", "job_type": "install"}]
        with self.assertRaisesRegex(broker.Denied, "builder_project_busy_or_deferred"):
            await self.broker.builder_idle(6612, PROJECT, "compile1")
        self.broker.builder_ws.return_value = [
            {"status": "completed", "job_type": "compile", "job_id": "compile2", "created_at": "2026-02-02"},
            {"status": "completed", "job_type": "install", "job_id": "install1", "created_at": "2026-01-01"},
        ]
        with self.assertRaisesRegex(broker.Denied, "builder_compile_changed"):
            await self.broker.builder_idle(6612, PROJECT, "compile1")

    async def test_compile_uses_device_builder_validation_and_poll_without_upload(self):
        requests = []
        server = broker.web.Application()

        async def mcp(request):
            message = await request.json()
            name = message["params"]["name"]
            requests.append(name)
            values = {
                "validate_config": {"success": True, "output": ["secret should not be exposed"]},
                "compile": {"job_id": "compile1", "status": "queued"},
                "get_job": {"configuration": PROJECT, "status": "completed", "output": ["success"]},
            }
            return broker.web.json_response({"jsonrpc": "2.0", "id": 1, "result": {
                "content": [{"type": "text", "text": json.dumps(values[name])}], "isError": False,
            }})

        async def ws(request):
            socket = broker.web.WebSocketResponse()
            await socket.prepare(request)
            await socket.send_json({"ha_addon": True, "requires_auth": False})
            message = await socket.receive_json()
            requests.append(message["command"])
            await socket.send_json({"message_id": message["message_id"], "result": []})
            return socket

        server.router.add_post("/api/mcp", mcp)
        server.router.add_get("/ws", ws)
        self.broker.snapshot = AsyncMock(return_value={PROJECT: "fixture"})
        async with TestServer(server) as upstream:
            self.broker.builder_port = AsyncMock(return_value=upstream.port)
            result = await self.post("esp-compile", {"project": PROJECT, "revision": REV})
            await asyncio.gather(*self.broker.tasks)
        receipt = self.broker.jobs[result["job_id"]]["result"]
        self.assertEqual(receipt["builder_job"], "compile1")
        self.assertEqual(receipt["revision"], REV)
        self.assertIsNone(receipt["artifact"])
        self.assertEqual(requests, ["firmware/get_jobs", "firmware/get_binaries", "validate_config",
                                    "compile", "get_job", "firmware/get_binaries"])

    async def test_builder_port_discovery_requires_started_official_app(self):
        self.broker.device_builder_slug = "fixture_esphome"
        self.broker.upstream.return_value = {"host_network": True, "ingress": True,
                                              "state": "started", "ingress_port": 6000}
        self.assertEqual(await self.broker.builder_port(), 6000)
        self.broker.upstream.assert_awaited_once_with("GET", "/addons/fixture_esphome/info")
        self.broker.upstream.return_value["host_network"] = False
        with self.assertRaisesRegex(broker.Denied, "builder_ingress_unavailable"):
            await self.broker.builder_port()

    async def test_log_values_redacted(self):
        value = "Authorization: Bearer fixture-supervisor-token\nkey=abc123\nkeep"
        result = broker.redact(value, ("fixture-supervisor-token",))
        self.assertNotIn("fixture-supervisor-token", result)
        self.assertNotIn("abc123", result)
        self.assertIn("keep", result)


class GitSnapshotTest(unittest.IsolatedAsyncioTestCase):
    async def test_revision_and_only_esp_secrets(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root / "esphome").mkdir()
            (root / "esphome" / PROJECT).write_text("esphome:\n  name: bench\n")
            (root / ".gitignore").write_text("secrets.yaml\n")
            def git(*args):
                subprocess.run(["git", "-C", path, *args], check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            git("init")
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "fixture")
            content = "fixture: synthetic\n"
            (root / "esphome" / "secrets.yaml").write_text(content)
            (root / "secrets.yaml").write_text("fixture: never-sent\n")
            app = broker.Broker(options(), "fixture-supervisor-token", root)
            rev, _ = await app.revision(clean=True)
            data = await app.snapshot(PROJECT, rev)
            self.assertEqual(data["secrets.yaml"], content)
            self.assertEqual(set(data), {PROJECT, "secrets.yaml"})
            (root / "esphome" / PROJECT).write_text("esphome:\n  name: modified\n")
            with self.assertRaisesRegex(broker.Denied, "source_does_not_match_revision"):
                await app.snapshot(PROJECT, rev)


if __name__ == "__main__":
    unittest.main()
