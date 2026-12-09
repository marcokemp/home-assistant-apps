import asyncio
import hashlib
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
worker = module("esp_worker", "worker/app.py")
REV = "a" * 40
PROJECT = "bench.yaml"
DEVICE = str(__import__("ipaddress").IPv4Address(167772202))


def options(**changes):
    return {"machine_token": "m" * 40, "operator_code": "o" * 40, "worker_token": "w" * 40,
            "worker_host": "local-ha-maintenance-worker", "app_logs": [],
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

    async def test_unknown_ota_digest_cannot_queue(self):
        self.broker.upstream.return_value = {"artifacts": []}
        await self.post("ota", {"project": PROJECT, "revision": REV, "artifact": "a" * 64}, 404)
        self.assertEqual(self.broker.approvals, {})

    async def test_device_builder_mcp_wire_only_sends_fixed_read_operations(self):
        requests = []
        app = broker.web.Application()

        async def handler(request):
            self.assertEqual(request.headers["Authorization"], "Bearer synthetic-session")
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
            self.broker.device_builder = upstream.make_url("/").host
            self.broker.device_builder_port = upstream.make_url("/").port
            self.broker.device_builder_token = "synthetic-session"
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

    async def test_approval_rejects_changed_esp_transport_inputs(self):
        artifact = "c" * 64
        self.broker.upstream.return_value = {"artifacts": [
            {"project": PROJECT, "revision": REV, "artifact": artifact, "address": DEVICE}
        ]}
        self.broker.snapshot = AsyncMock(side_effect=[{PROJECT: "original"}, {PROJECT: "changed"}])
        result = await self.post("ota", {"project": PROJECT, "revision": REV, "artifact": artifact})
        self.assertEqual((await self.approve(result["approval_id"])).status, 200)
        await asyncio.gather(*self.broker.tasks)
        self.broker.upstream.assert_awaited_once_with("GET", "/artifacts", worker=True)
        self.assertEqual(list(self.broker.jobs.values())[-1]["error"], "ota_inputs_changed")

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


class WorkerTest(unittest.IsolatedAsyncioTestCase):
    async def test_worker_auth_before_operation(self):
        with tempfile.TemporaryDirectory() as path:
            app = worker.Worker("w" * 40, Path(path))
            app.operation = AsyncMock()
            async with TestClient(TestServer(worker.app(app))) as client:
                self.assertEqual((await client.post("/ota", json={})).status, 401)
                self.assertEqual((await client.post("/shell", json={}, headers={"Authorization": "Bearer " + app.token})).status, 404)
            app.operation.assert_not_awaited()

    async def test_retained_image_rechecked_before_ota(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            app = worker.Worker("w" * 40, root / "store")
            (root / "build").mkdir()
            payload = b"synthetic firmware"
            (root / "build" / "firmware.ota.bin").write_bytes(payload)
            body = {"project": PROJECT, "revision": REV, "address": DEVICE,
                    "files": {PROJECT: "esphome:\n  name: bench\nesp8266:\n  board: d1_mini\n"}}
            artifact = app.retain(root, body)["artifact"]
            self.assertEqual(artifact, hashlib.sha256(payload).hexdigest())
            app.command = AsyncMock(return_value={"success": True})
            await app.operation("ota", {**body, "artifact": artifact})
            arguments = app.command.await_args.args[0]
            self.assertIn("--file", arguments)
            self.assertEqual(arguments[-4:], ["--device", DEVICE, "--ota-platform", "esphome"])
            [binary] = app.storage.glob("*.bin")
            binary.write_bytes(b"changed")
            with self.assertRaisesRegex(worker.WorkerError, "artifact_mismatch"):
                await app.operation("ota", {**body, "artifact": artifact})
            self.assertEqual(app.command.await_count, 1)

    async def test_worker_rejects_untrusted_build_inputs(self):
        for text in ("external_components: []", "packages: {remote: github://example/a}", "a: !include /etc/passwd",
                     "esphome: {platformio_options: {extra_scripts: script.py}}", "a: !include ../secrets.yaml",
                     "esphome: {includes: ['/etc/passwd']}"):
            with self.subTest(text=text):
                with self.assertRaises(worker.WorkerError):
                    worker.yaml_sources({PROJECT: text}, PROJECT)
        worker.yaml_sources({PROJECT: "packages:\n  sample: !include packages/sample.yaml",
                             "packages/sample.yaml": "sensor: []"}, PROJECT)

    async def test_production_yaml_is_never_returned(self):
        with tempfile.TemporaryDirectory() as path:
            app = worker.Worker("w" * 40, Path(path))
            app.command = AsyncMock(return_value={"success": True, "lines": ["do-not-return"]})
            result = await app.operation("validate", {"project": PROJECT, "revision": REV,
                                         "address": DEVICE, "files": {PROJECT: "esphome: {}"}})
            self.assertEqual(result, {"success": True})


if __name__ == "__main__":
    unittest.main()
