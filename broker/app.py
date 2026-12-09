"""Private maintenance API and independent, ingress-only owner approval."""
import asyncio
from collections import OrderedDict, deque
from contextlib import suppress
from dataclasses import dataclass
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import ssl
import time

from aiohttp import ClientSession, ClientTimeout, web

HEX = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,80}")
PROJECT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}\.ya?ml")
HA = "http://supervisor"
RELOADABLE = frozenset({"automation", "script", "scene", "template", "group", "input_boolean",
                        "input_button", "input_datetime", "input_number", "input_select",
                        "input_text", "timer", "person", "zone", "counter"})
AUTH_LIFETIME = 600
MAX_PAYLOAD = 3_000_000


def fail(status, code):
    return web.json_response({"error": code}, status=status)


class Denied(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def require(condition, status, code):
    if not condition:
        raise Denied(status, code)


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def authorized(request, token):
    header = request.headers.get("Authorization", "")
    return hmac.compare_digest(header.encode(), ("Bearer " + token).encode())


def redact(value, private=()):
    for secret in private:
        if secret:
            value = value.replace(secret, "[redacted]")
    value = re.sub(r"-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----", "[redacted key]", value)
    value = re.sub(r"(?im)(bearer\s+|(?:password|token|secret|(?:api[_-]?)?key|authorization|cookie)\s*[:=]\s*)[^\r\n]+",
                   r"\1[redacted]", value)
    value = re.sub(r"(https?://)[^/@\s]+:[^/@\s]+@", r"\1[redacted]@", value)
    return re.sub(r"[A-Za-z0-9_+/=-]{36,}", "[redacted string]", value)


async def json_body(request, *keys):
    try:
        body = await request.json()
    except (ValueError, TypeError):
        raise Denied(400, "invalid_json") from None
    require(isinstance(body, dict) and set(body) == set(keys), 400, "unexpected_fields")
    return body


async def bounded(response, limit=MAX_PAYLOAD, *, tail=False):
    data = b""
    async for chunk in response.content.iter_chunked(16384):
        if not tail and len(data) + len(chunk) > limit:
            raise Denied(502, "upstream_response_too_large")
        data = (data + chunk)[-limit:]
    return data


@dataclass
class Approval:
    action: str
    args: tuple
    expires: float
    context: tuple = ()


class Broker:
    def __init__(self, options, supervisor_token, root=Path("/homeassistant")):
        self.options = options
        self.root = root
        self.sup = supervisor_token
        self.token = options["machine_token"]
        self.owner = options["operator_code"]
        self.worker_token = options["worker_token"]
        self.backup_password = options.get("backup_password", "")
        self.device_builder = options.get("device_builder_host", "")
        self.device_builder_port = 6052
        self.device_builder_token = options.get("device_builder_token", "")
        if self.device_builder and (not match(re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+"), self.device_builder)
                                    or not self.device_builder_token):
            raise ValueError("Device Builder requires an internal app DNS name and a local session token")
        self.auto_reload = options.get("auto_reload_validated", False)
        self.last_sync = None
        tokens = (self.token, self.owner, self.worker_token)
        if any(len(token) < 32 or not token.isascii() for token in tokens) or len(set(tokens)) != 3:
            raise ValueError("Configure three distinct random ASCII credentials of at least 32 characters")
        host = options["worker_host"]
        if not match(re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+"), host):
            raise ValueError("Invalid worker app DNS name")
        self.worker = f"http://{host}:8100"
        self.reloads = frozenset(options["reload_domains"])
        if not self.reloads <= RELOADABLE:
            raise ValueError("Unsupported reload domain")
        self.apps = frozenset(options["app_logs"])
        if any(not match(SLUG, app) for app in self.apps):
            raise ValueError("Invalid app slug")
        self.projects = {}
        for project in options["projects"]:
            name, address = project["file"], project["address"]
            ip = ipaddress.IPv4Address(address)
            if (not match(PROJECT, name) or name in self.projects or
                    not any(ip in ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
                raise ValueError("Invalid project or non-LAN IPv4 destination")
            self.projects[name] = str(ip)
        self.approvals = {}
        self.approval_outcomes = OrderedDict()
        self.jobs = OrderedDict()
        self.validated = None
        self.backup_jobs = deque(maxlen=32)
        self.mutation = asyncio.Lock()
        self.build = asyncio.Lock()
        self.reads = asyncio.Semaphore(8)
        self.owner_failures = deque(maxlen=5)
        self.tasks = set()

    def audit(self, action, result, request_id=""):
        logging.info("maintenance action=%s result=%s request=%s", action, result, request_id)

    def redacted(self, text):
        return redact(text, (self.sup, self.token, self.owner, self.worker_token, self.backup_password,
                             self.device_builder_token))

    async def upstream(self, method, path, body=None, *, worker=False, logs=False):
        token = self.worker_token if worker else self.sup
        timeout = 960 if worker else 90
        async with ClientSession(timeout=ClientTimeout(total=timeout), trust_env=False) as session:
            async with session.request(method, (self.worker if worker else HA) + path, json=body,
                                       headers={"Authorization": "Bearer " + token}, allow_redirects=False) as response:
                if not 200 <= response.status < 300:
                    code = f"{'worker' if worker else 'home_assistant'}_http_{response.status}"
                    if worker:
                        data = await bounded(response, 4096)
                        with suppress(ValueError, AttributeError):
                            message = json.loads(data).get("error")
                            if match(SLUG, message):
                                code = "worker_" + message
                    raise Denied(502, code)
                if logs:
                    data = await bounded(response, 65536, tail=True)
                    return self.redacted(data.decode("utf-8", "replace"))
                data = json.loads(await bounded(response))
                if not worker and isinstance(data, dict) and "result" in data and "data" in data:
                    require(data["result"] == "ok", 502, "supervisor_operation_failed")
                    return data["data"]
                return data

    async def ws(self, command, **fields):
        async with asyncio.timeout(15), ClientSession(trust_env=False) as client:
            async with client.ws_connect("ws://supervisor/core/websocket", max_msg_size=MAX_PAYLOAD) as socket:
                require((await socket.receive_json())["type"] == "auth_required", 502, "websocket_handshake")
                await socket.send_json({"type": "auth", "access_token": self.sup})
                require((await socket.receive_json())["type"] == "auth_ok", 502, "websocket_auth")
                await socket.send_json({"id": 1, "type": command, **fields})
                result = await socket.receive_json()
                require(result.get("id") == 1 and result.get("success"), 502, "websocket_command_failed")
                return result["result"]

    async def watch_sync(self):
        names = {name: index for index, name in enumerate(
            ("git_ha_ppens_pull", "git_ha_ppens_check_failed"), 1
        )}
        while True:
            try:
                async with ClientSession(trust_env=False) as client:
                    async with client.ws_connect("ws://supervisor/core/websocket", heartbeat=20,
                                                 max_msg_size=65536) as socket:
                        await socket.receive_json(timeout=10)
                        await socket.send_json({"type": "auth", "access_token": self.sup})
                        require((await socket.receive_json(timeout=10))["type"] == "auth_ok",
                                502, "websocket_auth")
                        for event, index in names.items():
                            await socket.send_json({"id": index, "type": "subscribe_events", "event_type": event})
                            require((await socket.receive_json(timeout=10)).get("success"), 502, "subscribe_failed")
                        while True:
                            message = await socket.receive_json()
                            if message.get("type") == "event":
                                event = message.get("event", {}).get("event_type")
                                if event in names:
                                    self.last_sync = {"event": event, "observed_unix": int(time.time())}
                                    if event == "git_ha_ppens_check_failed":
                                        self.validated = None
                                    self.audit(event, "observed")
            except Exception:
                await asyncio.sleep(10)

    async def git(self, *args):
        process = await asyncio.create_subprocess_exec(
            "git", "--no-optional-locks", "-c", f"safe.directory={self.root}", "-c", "core.fsmonitor=false",
            "-C", str(self.root), *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        )
        try:
            async with asyncio.timeout(10):
                out, _ = await process.communicate()
        except TimeoutError:
            process.kill()
            await process.wait()
            raise
        require(process.returncode == 0, 409, "live_git_unavailable")
        return out.decode().strip()

    async def revision(self, *, clean=False):
        head = await self.git("rev-parse", "--verify", "HEAD")
        dirty = bool(await self.git("status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=none"))
        require(match(HEX, head), 409, "live_git_unavailable")
        if clean:
            require(not dirty, 409, "live_checkout_dirty")
        return head, dirty

    async def snapshot(self, project, revision):
        # Read only committed ESPHome source blobs and the local ESPHome secret
        # file. Check bytes against the revision rather than trusting mtime or
        # accepting ignored local source files.
        root = self.root / "esphome"
        require(root.is_dir() and not root.is_symlink(), 409, "esphome_directory_unavailable")
        tree = await self.git("ls-tree", "-r", "-z", revision, "--", "esphome")
        files, total = {}, 0

        def read(relative, digest=None):
            nonlocal total
            path = root / relative
            require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root.resolve()),
                    409, "invalid_project_file")
            with path.open("rb") as source:
                data = source.read(1_000_001)
            total += len(data)
            require(total <= 1_000_000 and len(files) < 200, 413, "project_too_large")
            if digest:
                hash_data = f"blob {len(data)}\0".encode() + data
                algorithm = hashlib.sha1 if len(digest) == 40 else hashlib.sha256
                require(algorithm(hash_data).hexdigest() == digest, 409, "source_does_not_match_revision")
            files[relative] = data.decode()

        for row in tree.split("\0"):
            metadata, separator, path = row.partition("\t")
            if not separator or not path.startswith("esphome/"):
                continue
            relative = path.removeprefix("esphome/")
            extension = Path(relative).suffix
            if relative != project and not (relative.split("/")[0] in {"packages", "customize", "labels"}
                                            and extension in {".yaml", ".yml", ".c", ".cpp", ".h", ".hpp"}):
                continue
            mode, kind, digest = metadata.split()
            require(kind == "blob" and mode in {"100644", "100755"} and match(HEX, digest),
                    409, "invalid_source_blob")
            if Path(relative).name != "secrets.yaml":
                read(relative, digest)
        require(project in files, 409, "project_not_in_revision")
        if (root / "secrets.yaml").is_file():
            read("secrets.yaml")
        return files

    def approval(self, action, *args, context=()):
        now = time.monotonic()
        self.approvals = {k: v for k, v in self.approvals.items() if v.expires > now}
        require(len(self.approvals) < 16, 429, "too_many_pending_approvals")
        identifier = secrets.token_hex(16)
        self.approvals[identifier] = Approval(action, args, now + AUTH_LIFETIME, context)
        self.audit(action, "approval_requested", identifier)
        return {"approval_id": identifier, "expires_in": AUTH_LIFETIME}

    def record_approval(self, identifier, outcome):
        self.approval_outcomes[identifier] = outcome
        while len(self.approval_outcomes) > 32:
            self.approval_outcomes.popitem(last=False)

    def job(self, action, operation):
        while len(self.jobs) >= 32:
            oldest = next((key for key, job in self.jobs.items() if job["state"] != "running"), None)
            require(oldest is not None, 429, "too_many_jobs")
            del self.jobs[oldest]
        identifier = secrets.token_hex(16)
        self.jobs[identifier] = {"state": "running", "action": action}
        self.audit(action, "started", identifier)

        async def run():
            try:
                result = await operation()
                state = "failed" if (isinstance(result, dict) and
                                     (result.get("success") is False or "failed_domain" in result)) else "complete"
                self.jobs[identifier].update(state=state, result=result)
                self.audit(action, state, identifier)
            except Exception as error:
                code = error.code if isinstance(error, Denied) else "upstream_failure"
                self.jobs[identifier].update(state="failed", error=code)
                self.audit(action, code, identifier)

        task = asyncio.create_task(run())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return {"job_id": identifier}

    def local_core_context(self):
        # A Git check alone misses ignored live inputs. Keep these hashes local.
        digest = hashlib.sha256()
        for relative in ("secrets.yaml", ".storage/core.device_registry",
                         ".storage/core.entity_registry", ".storage/core.area_registry"):
            path = self.root / relative
            digest.update(relative.encode() + b"\0")
            if path.exists():
                require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(self.root.resolve()),
                        409, "invalid_local_validation_input")
                with path.open("rb") as stream:
                    contents = stream.read(8_000_001)
                require(len(contents) <= 8_000_000, 413, "local_validation_input_too_large")
                digest.update(hashlib.sha256(contents).digest())
        return digest.hexdigest()

    @staticmethod
    def esp_context(files):
        return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    async def validate(self):
        require(not self.mutation.locked(), 409, "maintenance_busy")
        async with self.mutation:
            self.validated = None
            before, _ = await self.revision(clean=True)
            context = self.local_core_context()
            data = await self.upstream("POST", "/core/api/config/core/check_config", {})
            after, _ = await self.revision(clean=True)
            require(before == after and context == self.local_core_context(), 409, "validation_inputs_changed")
            valid = data.get("result") == "valid"
            if valid:
                self.validated = (after, time.monotonic() + AUTH_LIFETIME, context)
            return {"revision": after, "valid": valid,
                    "errors": self.redacted(str(data.get("errors") or ""))[:4096],
                    "warnings": self.redacted(str(data.get("warnings") or ""))[:4096]}

    def validation_current(self, revision):
        return (self.validated is not None and self.validated[0] == revision
                and self.validated[1] > time.monotonic() and self.validated[2] == self.local_core_context())

    async def ensure_backup_idle(self):
        if not self.backup_jobs:
            return
        try:
            previous = await self.upstream("GET", f"/jobs/{self.backup_jobs[-1]}")
        except Denied as error:
            if error.code == "home_assistant_http_404":
                return  # Supervisor has already discarded this job.
            raise
        require(previous.get("done"), 409, "backup_in_progress")

    async def approved(self, approval):
        require(not self.mutation.locked() and not self.build.locked(), 409, "maintenance_busy")
        async with self.mutation:
            await self.ensure_backup_idle()
            action, args = approval.action, approval.args
            if action == "restart":
                revision, = args
                current, _ = await self.revision(clean=True)
                require(current == revision and self.validation_current(revision), 409, "validation_expired_or_changed")
                await self.upstream("POST", "/core/restart", {})
                return {"completed": True, "revision": revision}
            if action == "restore":
                slug, = args
                payload = {"background": True, "location": None}
                if self.backup_password:
                    payload["password"] = self.backup_password
                result = self.backup_result(await self.upstream("POST", f"/backups/{slug}/restore/full", payload))
                if "job_id" in result:
                    self.backup_jobs.append(result["job_id"])
                return result
            if action == "reload":
                revision, *domains = args
                applied = []
                for domain in domains:
                    current, _ = await self.revision(clean=True)
                    require(current == revision and self.validation_current(revision), 409, "validation_expired_or_changed")
                    # An upstream failure after a prior reload is surfaced with the
                    # successfully completed domains. Never retry a reload automatically.
                    try:
                        await self.upstream("POST", f"/core/api/services/{domain}/reload", {})
                    except Exception:
                        return {"revision": revision, "reloaded": applied, "failed_domain": domain}
                    applied.append(domain)
                return {"revision": revision, "reloaded": applied}
            if action == "ota":
                project, revision, artifact = args
                current, _ = await self.revision(clean=True)
                files = await self.snapshot(project, current)
                after, _ = await self.revision(clean=True)
                require(current == after and approval.context == (current, self.esp_context(files), self.projects[project]),
                        409, "ota_inputs_changed")
                result = await self.upstream("POST", "/ota", {
                    "project": project, "revision": revision, "artifact": artifact,
                    "address": self.projects[project], "files": files,
                }, worker=True)
                return result
            raise Denied(400, "unsupported_operation")

    @staticmethod
    def backup_result(data):
        return {key: data[key] for key in ("job_id", "slug") if match(SLUG, data.get(key))}

    async def esp(self, action, project):
        require(not self.build.locked() and not self.mutation.locked(), 409, "maintenance_busy")
        async with self.build:
            before, _ = await self.revision(clean=True)
            files = await self.snapshot(project, before)
            after, _ = await self.revision(clean=True)
            require(before == after, 409, "revision_changed")
            return await self.upstream("POST", "/" + action, {
                "project": project, "revision": after, "address": self.projects[project], "files": files,
            }, worker=True)

    async def machine(self, request):
        require(authorized(request, self.token), 401, "unauthorized")
        action = request.match_info["action"]
        if request.method == "GET":
            async with self.reads:
                result = await self.read(action, request)
            if action not in {"health", "jobs", "approvals", "backup-job"}:
                self.audit(action, "read")
            return web.json_response(result)
        data = await self.write(action, request)
        return web.json_response(data, status=202 if "job_id" in data or "approval_id" in data else 200)

    async def device_builder_read(self, operation, *, job=None):
        """Use two fixed upstream MCP tools. Never forward a client tool name."""
        require(bool(self.device_builder), 409, "device_builder_diagnostics_not_configured")
        if operation == "inventory":
            name, arguments = "list_devices", {}
        elif operation == "job":
            require(match(SLUG, job), 400, "invalid_builder_job")
            name, arguments = "get_job", {"job_id": job, "tail_lines": 40}
        else:
            raise Denied(404, "unknown_builder_operation")
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}}
        async with ClientSession(timeout=ClientTimeout(total=12), trust_env=False) as client:
            async with client.post(f"http://{self.device_builder}:{self.device_builder_port}/api/mcp",
                                   headers={"Authorization": "Bearer " + self.device_builder_token,
                                            "Accept": "application/json, text/event-stream"},
                                   json=payload, allow_redirects=False) as response:
                require(response.status == 200, 502, f"device_builder_http_{response.status}")
                envelope = json.loads(await bounded(response, 500_000))
        result = envelope.get("result") or {}
        content = result.get("content") or []
        require(envelope.get("id") == 1 and not result.get("isError") and
                len(content) == 1 and content[0].get("type") == "text", 502, "device_builder_tool_failed")
        return json.loads(content[0]["text"])

    async def devices(self):
        listing = await self.device_builder_read("inventory")
        allowed = {"configuration", "name", "friendly_name", "deployed_version", "online"}
        return {"devices": [{key: value for key, value in item.items() if key in allowed}
                            for item in listing if item.get("configuration") in self.projects][:100]}

    async def builder_job(self, identifier):
        item = await self.device_builder_read("job", job=identifier)
        require(item.get("configuration") in self.projects, 404, "builder_job_not_allowlisted")
        return {"job_id": identifier, "configuration": item["configuration"],
                "status": item.get("status"), "job_type": item.get("job_type"),
                "truncated": bool(item.get("truncated")),
                "lines": [self.redacted(str(line))[:480] for line in (item.get("output") or [])[-40:]]}

    async def read(self, action, request):
        if action == "health":
            return {"version": "0.1.0"}
        if action == "jobs":
            job = self.jobs.get(request.query.get("id"))
            require(job is not None, 404, "job_not_found")
            return job
        if action == "approvals":
            identifier = request.query.get("id")
            if identifier in self.approval_outcomes:
                return self.approval_outcomes[identifier]
            approval = self.approvals.get(identifier)
            require(approval is not None, 404, "approval_not_found")
            return {"state": "pending" if approval.expires > time.monotonic() else "expired"}
        if action == "deployment":
            revision, dirty = await self.revision()
            # This sensor is optional and its entity ID may have been renamed.
            reported = None
            try:
                status = await self.upstream("GET", "/core/api/states/sensor.git_ha_ppens_last_commit")
                candidate = status.get("attributes", {}).get("full_hash")
                if match(HEX, candidate):
                    reported = candidate
            except Denied:
                pass
            return {"revision": revision, "dirty": dirty, "git_ha_ppens_revision": reported,
                    "last_observed_git_ha_ppens_event": self.last_sync,
                    "broker_validation": "valid" if not dirty and self.validation_current(revision) else "unknown"}
        if action == "projects":
            revision, _ = await self.revision()
            tree = await self.git("ls-tree", "-r", "-z", "--name-only", revision, "--", "esphome")
            available = {name for path in tree.split("\0") if path.startswith("esphome/")
                         and match(PROJECT, name := path.removeprefix("esphome/")) and name != "secrets.yaml"}
            return {"revision": revision, "unmapped": sorted(available - self.projects.keys())[:100],
                    "projects": [{"file": name, "present": name in available, "address": address}
                                 for name, address in sorted(self.projects.items())][:100]}
        if action == "devices":
            return await self.devices()
        if action == "builder-job":
            return await self.builder_job(request.query.get("id"))
        if action == "artifacts":
            return await self.upstream("GET", "/artifacts", worker=True)
        if action == "backups":
            data = await self.upstream("GET", "/backups")
            return {"backups": [{k: item.get(k) for k in ("slug", "date", "type", "size")} for item in data["backups"][:100]]}
        if action == "backup-job":
            identifier = request.query.get("id")
            require(identifier in self.backup_jobs, 404, "backup_job_not_found")
            data = await self.upstream("GET", f"/jobs/{identifier}")
            return {**{k: data.get(k) for k in ("done", "stage", "progress")},
                    "error_count": len(data.get("errors") or [])}
        if action == "logs":
            which = request.query.get("source", "core")
            if which == "integration":
                logger = request.query.get("logger", "")
                require(match(re.compile(r"(?:homeassistant|custom_components)(?:\.[a-z0-9_]+)+"), logger),
                        400, "invalid_logger")
                result = await self.ws("system_log/list")
                return {"entries": [{"level": item.get("level"), "source": item.get("name"),
                                     "message": self.redacted(str(item.get("message", "")))[:512]}
                                    for item in result if (item.get("name") or "").startswith(logger)][:30]}
            if which == "core":
                path = "/core/logs/latest"
            else:
                require(which in self.apps, 404, "app_not_allowlisted")
                path = f"/addons/{which}/logs/latest"
            return {"tail": (await self.upstream("GET", path, logs=True))[-16000:]}
        if action == "registry":
            kind = request.query.get("kind")
            fields = {
                "entity": ("entity_id", "name", "device_id", "area_id", "platform", "disabled_by"),
                "device": ("id", "name", "name_by_user", "area_id", "manufacturer", "model", "sw_version"),
                "area": ("area_id", "name"),
            }
            require(kind in fields, 400, "invalid_registry")
            offset = request.query.get("offset", "0")
            require(offset.isascii() and offset.isdecimal() and len(offset) <= 6, 400, "invalid_offset")
            items = await self.ws(f"config/{kind}_registry/list")
            start = int(offset)
            return {"total": len(items), "items": [{key: item.get(key) for key in fields[kind]}
                                                    for item in items[start:start + 100]]}
        if action == "traces":
            item = request.query.get("id")
            run = request.query.get("run")
            require(match(SLUG, item) and (run is None or match(SLUG, run)), 400, "invalid_trace_id")
            if run is None:
                rows = await self.ws("trace/list", domain="automation", item_id=item)
                return {"runs": [{k: row.get(k) for k in ("run_id", "timestamp", "state", "script_execution", "last_step")}
                                 for row in rows[:30]]}
            data = await self.ws("trace/get", domain="automation", item_id=item, run_id=run)
            # Omit changed variables, action payloads, and full configuration.
            details = data.get("trace", {})
            paths = [key for key in details if match(re.compile(r"[a-z0-9_/-]{1,120}"), key)]
            return {"run_id": run, "state": data.get("state"), "last_step": data.get("last_step"),
                    "script_execution": data.get("script_execution"), "paths": paths[:100],
                    "error": self.redacted(str(data.get("error") or ""))[:512]}
        raise Denied(404, "unknown_operation")

    async def write(self, action, request):
        if action == "restart":
            body = await json_body(request, "revision")
            revision = body["revision"]
            require(match(HEX, revision), 400, "invalid_revision")
            require(self.validation_current(revision), 409, "validation_required")
            current, _ = await self.revision(clean=True)
            require(current == revision, 409, "revision_changed")
            return self.approval(action, revision)
        if action in {"validate", "backup"}:
            await json_body(request)
            if action == "validate":
                return self.job(action, self.validate)
            require(not self.mutation.locked() and not self.build.locked(), 409, "maintenance_busy")
            async with self.mutation:
                # A queued full backup can still be active after this returns.
                await self.ensure_backup_idle()
                payload = {"background": True, "location": [None]}
                if self.backup_password:
                    payload["password"] = self.backup_password
                result = self.backup_result(await self.upstream("POST", "/backups/new/full", payload))
                require("job_id" in result, 502, "backup_job_missing")
                self.backup_jobs.append(result["job_id"])
                return {"supervisor_job_id": result["job_id"], **({"slug": result["slug"]} if "slug" in result else {})}
        if action == "reload":
            body = await json_body(request, "revision", "domains")
            revision, domains = body["revision"], body["domains"]
            require(match(HEX, revision) and isinstance(domains, list) and 0 < len(domains) <= 6
                    and all(isinstance(d, str) and d in self.reloads for d in domains)
                    and len(set(domains)) == len(domains), 400, "invalid_reload")
            require(self.validation_current(revision), 409, "validation_required")
            current, _ = await self.revision(clean=True)
            require(current == revision, 409, "revision_changed")
            if self.auto_reload:
                approval = Approval(action, (revision, *domains), time.monotonic() + AUTH_LIFETIME)
                return self.job(action, lambda: self.approved(approval))
            return self.approval(action, revision, *domains)
        if action == "restore":
            body = await json_body(request, "slug")
            slug = body["slug"]
            require(match(SLUG, slug), 400, "invalid_backup_slug")
            await self.upstream("GET", f"/backups/{slug}/info")
            return self.approval(action, slug)
        if action == "ota":
            body = await json_body(request, "project", "revision", "artifact")
            project, revision, artifact = (body[k] for k in ("project", "revision", "artifact"))
            require(match(PROJECT, project) and project in self.projects and
                    match(HEX, revision) and match(re.compile(r"[0-9a-f]{64}"), artifact), 400, "invalid_artifact")
            listing = await self.upstream("GET", "/artifacts", worker=True)
            require(any(a["project"] == project and a["revision"] == revision and a["artifact"] == artifact
                        and a["address"] == self.projects[project] for a in listing["artifacts"]), 404, "artifact_not_found")
            current, _ = await self.revision(clean=True)
            files = await self.snapshot(project, current)
            after, _ = await self.revision(clean=True)
            require(current == after, 409, "revision_changed")
            return self.approval(action, project, revision, artifact,
                                 context=(current, self.esp_context(files), self.projects[project]))
        if action in {"esp-validate", "esp-compile", "esp-logs"}:
            body = await json_body(request, "project")
            project = body["project"]
            require(match(PROJECT, project) and project in self.projects, 400, "project_not_allowlisted")
            return self.job(action, lambda: self.esp(action.removeprefix("esp-"), project))
        raise Denied(404, "unknown_operation")

    async def owner_ui(self, request):
        require(request.remote == "172.30.32.2", 403, "ingress_only")
        now = time.monotonic()
        if request.method == "GET":
            forms = []
            for identifier, approval in self.approvals.items():
                if approval.expires <= now:
                    continue
                target = f" at {self.projects[approval.args[0]]}" if approval.action == "ota" else ""
                text = html.escape(f"{approval.action} {' '.join(approval.args)}{target}")
                # The unguessable request ID doubles as a CSRF nonce. The owner
                # code is still required, independently of ingress authentication.
                forms.append(f'<form method="post"><p>{text}</p>'
                             f'<input name="id" type="hidden" value="{identifier}">'
                             '<label>Owner code <input name="code" type="password" required></label> '
                             '<button name="decision" value="approve">Approve once</button> '
                             '<button name="decision" value="reject">Reject</button></form>')
            return web.Response(text="<h1>Maintenance approvals</h1>" + ("".join(forms) or "<p>No pending requests.</p>"),
                                content_type="text/html", headers={"Cache-Control": "no-store",
                                "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'self'"})
        require(sum(now - t < 300 for t in self.owner_failures) < 5, 429, "owner_rate_limited")
        data = await request.post()
        code = data.get("code", "")
        if not isinstance(code, str) or not hmac.compare_digest(code.encode(), self.owner.encode()):
            self.owner_failures.append(now)
            raise Denied(403, "owner_code_rejected")
        identifier = data.get("id")
        action = self.approvals.get(identifier)
        require(action is not None and action.expires > now, 404, "approval_missing_or_expired")
        decision = data.get("decision")
        require(decision in {"approve", "reject"}, 400, "invalid_decision")
        if decision == "reject":
            del self.approvals[identifier]
            self.record_approval(identifier, {"state": "rejected"})
            self.audit(action.action, "owner_rejected", identifier)
            return web.Response(text="Rejected.")
        job = self.job(action.action, lambda: self.approved(action))
        del self.approvals[identifier]
        self.record_approval(identifier, {"state": "approved", **job})
        self.audit(action.action, "owner_approved", identifier)
        return web.Response(text=f"Accepted. Job {job['job_id']}.")


@web.middleware
async def errors(request, handler):
    try:
        return await handler(request)
    except Denied as error:
        return fail(error.status, error.code)
    except web.HTTPException:
        raise
    except Exception:
        return fail(502, "upstream_failure")


def machine_app(service):
    app = web.Application(middlewares=[errors], client_max_size=4096)
    for method in ("GET", "POST"):
        app.router.add_route(method, "/v1/{action}", service.machine)
    return app


def owner_app(service):
    app = web.Application(middlewares=[errors], client_max_size=4096)
    app.router.add_get("/", service.owner_ui, allow_head=False)
    app.router.add_post("/", service.owner_ui)
    return app


async def serve():
    options = json.loads(Path("/data/options.json").read_text())
    service = Broker(options, os.environ["SUPERVISOR_TOKEN"])
    owner = web.AppRunner(owner_app(service), access_log=None)
    await owner.setup()
    await web.TCPSite(owner, "0.0.0.0", 8099).start()
    machine = None
    if options["tls_cert"] or options["tls_key"]:
        cert, key = (options[name] for name in ("tls_cert", "tls_key"))
        if any(Path(name).name != name or not name for name in (cert, key)):
            raise ValueError("TLS files must be filenames in /ssl")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(Path("/ssl") / cert, Path("/ssl") / key)
        machine = web.AppRunner(machine_app(service), access_log=None)
        await machine.setup()
        await web.TCPSite(machine, "0.0.0.0", 8443, ssl_context=tls).start()
    sync = asyncio.create_task(service.watch_sync())
    service.tasks.add(sync)
    try:
        await asyncio.Event().wait()
    finally:
        for task in list(service.tasks):
            task.cancel()
        await asyncio.gather(*service.tasks, return_exceptions=True)
        if machine is not None:
            await machine.cleanup()
        await owner.cleanup()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    asyncio.run(serve())
