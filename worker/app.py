"""Isolated worker for native ESPHome operations. No Home Assistant API access."""
import asyncio
from collections import deque
from contextlib import suppress
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import tempfile

from aiohttp import web
import yaml

PROJECT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}\.ya?ml")
DIGEST = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
SOURCE = re.compile(r"[a-zA-Z0-9_. /-]{1,180}")
DENIED_KEYS = {"external_components", "platformio_options", "libraries", "build_path",
               "min_version_override", "extra_scripts", "source", "framework_options",
               "advanced_sdkconfig_options", "sdkconfig_options", "on_boot_script",
               "includes_c", "extra_components", "espidf_components", "flash_size_override"}
MAX_ARTIFACT = 20_000_000
BUILD_UID = 65534


class WorkerError(Exception):
    def __init__(self, code, status=400):
        self.code, self.status = code, status


def check(ok, code, status=400):
    if not ok:
        raise WorkerError(code, status)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def source_path(name):
    check(matches(SOURCE, name) and not name.startswith("/"), "invalid_source_path")
    path = PurePosixPath(name)
    check(len(path.parts) > 0 and ".." not in path.parts and path.as_posix() == name,
          "invalid_source_path")
    return path


def yaml_sources(files, project):
    """Reject dynamic build hooks and remote packages. Resolve only staged includes."""
    check(isinstance(files, dict) and 0 < len(files) <= 200 and project in files, "invalid_snapshot")
    check(all(isinstance(value, str) for value in files.values()), "invalid_snapshot")
    check(sum(len(value.encode()) for value in files.values()) <= 1_000_000, "snapshot_too_large")
    seen = set()
    customize = set()
    target_types = set()
    deferred_includes = []

    def include(current, raw):
        path = source_path(raw)
        destination = (PurePosixPath(current).parent / path).as_posix()
        check(destination in files, "include_outside_snapshot")
        return destination

    def inspect(node, current, depth=0):
        check(depth < 40, "yaml_too_deep")
        if id(node) in seen:
            return
        seen.add(id(node))
        if node.tag == "!include":
            if isinstance(node, yaml.ScalarNode):
                include(current, node.value)
            elif isinstance(node, yaml.MappingNode):
                file_nodes = [value for key, value in node.value if key.value == "file"]
                check(len(file_nodes) == 1 and isinstance(file_nodes[0], yaml.ScalarNode), "invalid_include")
                include(current, file_nodes[0].value)
            else:
                raise WorkerError("invalid_include")
        else:
            check(not node.tag.startswith("!") or node.tag in {"!lambda", "!secret", "!switched",
                                                               "!extend", "!remove", "!force"},
                  "unsupported_yaml_tag")
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                check(isinstance(key, yaml.ScalarNode) and "$" not in key.value
                      and key.value not in DENIED_KEYS, "unsafe_build_setting")
                if key.value == "packages":
                    check(value.tag == "tag:yaml.org,2002:null" or
                          (isinstance(value, yaml.MappingNode) and all(v.tag == "!include" for _, v in value.value)),
                          "remote_or_dynamic_package")
                if key.value == "customize":
                    check(isinstance(value, yaml.ScalarNode) and
                          matches(re.compile(r"[a-zA-Z0-9_-]+"), value.value), "invalid_customize_name")
                    customize.add(value.value)
                if key.value == "includes":
                    check(isinstance(value, yaml.SequenceNode), "invalid_cpp_include")
                    for item in value.value:
                        check(isinstance(item, yaml.ScalarNode) and item.tag.startswith("tag:yaml.org,2002:"),
                              "invalid_cpp_include")
                        if item.value == "customize/custom_${customize}.h":
                            deferred_includes.append(current)
                        else:
                            include(project, item.value)
                if key.value in {"platform_version", "version"} and isinstance(value, yaml.ScalarNode):
                    check(value.tag.startswith("tag:yaml.org,2002:") and
                          re.fullmatch(r"[a-zA-Z0-9._ -]+", value.value), "dynamic_toolchain")
                inspect(value, current, depth + 1)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                inspect(child, current, depth + 1)

    for name, value in files.items():
        path = source_path(name)
        check(path.suffix in {".yaml", ".yml", ".c", ".cpp", ".h", ".hpp"}, "invalid_source_type")
        check(name in {project, "secrets.yaml"} or path.parts[0] in {"packages", "customize", "labels"},
              "invalid_source_path")
        if path.suffix in {".yaml", ".yml"} and path.name != "secrets.yaml":
            seen.clear()
            node = yaml.compose(value, Loader=yaml.SafeLoader)
            if node is not None:
                inspect(node, name)
            if isinstance(node, yaml.MappingNode):
                target_types.update(key.value for key, _ in node.value if key.value in
                                    {"esp32", "esp8266", "rp2", "rp2040", "nrf52", "host", "bk72xx",
                                     "rtl87xx", "ln882x", "libretiny"})
    # This one existing substitution is allowed only with a constrained literal
    # name and a corresponding staged header. Dynamic paths elsewhere are refused.
    if deferred_includes and customize:
        for name in customize:
            include(project, f"customize/custom_{name}.h")
    return target_types


def log_redactor(files, token):
    known = {token}
    for path, text in files.items():
        if PurePosixPath(path).name == "secrets.yaml":
            data = yaml.safe_load(text) or {}
            check(isinstance(data, dict), "invalid_secrets_file")
            known.update(str(value) for value in data.values() if value is not None)
        for value in re.findall(r"(?mi)^\s*(?:password|key|token|ssid)\s*:\s*([^#\r\n]+)", text):
            known.add(value.strip().strip("'\""))
    return sorted((value for value in known if value), key=len, reverse=True)


def safe_line(value, known):
    value = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", value)
    for secret in known:
        value = value.replace(secret, "[redacted]")
    value = re.sub(r"(?i)(password|token|secret|authorization|api[_-]?key)\s*[:=].*", r"\1=[redacted]", value)
    value = re.sub(r"(https?://)[^/@\s]+:[^/@\s]+@", r"\1[redacted]@", value)
    return re.sub(r"[A-Za-z0-9_+/=-]{36,}", "[redacted string]", value)[:480]


class Worker:
    def __init__(self, token, storage=Path("/data/firmware")):
        if len(token) < 32 or not token.isascii():
            raise ValueError("Configure worker_token before starting")
        self.token = token
        self.storage = storage
        storage.mkdir(mode=0o700, exist_ok=True)
        self.lock = asyncio.Lock()

    def listing(self):
        rows = []
        for path in sorted(self.storage.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:32]:
            data = json.loads(path.read_text())
            rows.append({k: data[k] for k in ("project", "address", "revision", "artifact")})
        return rows

    @staticmethod
    def validate_request(data, action):
        keys = {"project", "revision", "address", "files"} | ({"artifact"} if action == "ota" else set())
        check(isinstance(data, dict) and set(data) == keys, "unexpected_fields")
        project, revision = data["project"], data["revision"]
        check(matches(PROJECT, project) and matches(REVISION, revision), "invalid_project_revision")
        address = data["address"]
        check(isinstance(address, str), "invalid_device")
        ip = ipaddress.IPv4Address(address)
        check(any(ip in ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
              "invalid_device")
        targets = yaml_sources(data["files"], project)
        if action == "ota":
            check(len(targets) == 1 and targets <= {"esp32", "esp8266"}, "unsupported_ota_target")

    async def command(self, args, folder, known, timeout, *, sample=False):
        cache = folder / "cache"
        cache.mkdir(mode=0o700)
        credentials = {}
        if os.getuid() == 0:
            for path in [folder, *folder.rglob("*")]:
                os.chown(path, BUILD_UID, BUILD_UID, follow_symlinks=False)
            credentials = {"user": BUILD_UID, "group": BUILD_UID, "extra_groups": []}
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(folder),
               "PYTHONUNBUFFERED": "1", "ESPHOME_DATA_DIR": str(folder / "data"),
               "ESPHOME_BUILD_PATH": str(folder / "build"),
               "PLATFORMIO_CORE_DIR": str(cache / "platformio"),
               "XDG_CACHE_HOME": str(cache)}
        process = await asyncio.create_subprocess_exec(
            "esphome", *args, cwd=folder, env=env, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, start_new_session=True,
            limit=16384, **credentials,
        )
        lines = deque(maxlen=50)
        try:
            async with asyncio.timeout(timeout):
                while raw := await process.stdout.readline():
                    lines.append(safe_line(raw.decode("utf-8", "replace").rstrip(), known))
                status = await process.wait()
                return {"success": status == 0, "lines": list(lines)}
        except TimeoutError:
            return {"success": sample and bool(lines), "sample_timeout": sample, "lines": list(lines)}
        finally:
            # Descendant platform/toolchain processes share this group.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            await process.wait()

    def artifact_file(self, project, revision, digest):
        check(matches(DIGEST, digest), "invalid_artifact")
        return hashlib.sha256(f"{project}\0{revision}\0{digest}".encode()).hexdigest()

    def retain(self, folder, data):
        # ESP32 OTA images use firmware.ota.bin. Older ESP8266 and some
        # supported targets expose firmware.bin. Never use a factory image.
        candidates = sorted((folder / "build").rglob("firmware.ota.bin"))
        if not candidates:
            candidates = sorted((folder / "build").rglob("firmware.bin"))
        check(len(candidates) == 1 and 0 < candidates[0].stat().st_size <= MAX_ARTIFACT, "ota_artifact_unavailable", 409)
        image = candidates[0]
        check(not image.is_symlink() and image.resolve().is_relative_to(folder), "invalid_artifact_file", 409)
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        record = {key: data[key] for key in ("project", "revision", "address")}
        record["artifact"] = digest
        key = self.artifact_file(record["project"], record["revision"], digest)
        existing = list(self.storage.glob("*.json"))
        check(len(existing) < 32 or (self.storage / f"{key}.json").exists(), "artifact_store_full", 409)
        scratch = self.storage / f"{key}.tmp"
        shutil.copyfile(image, scratch)
        scratch.chmod(0o600)
        scratch.replace(self.storage / f"{key}.bin")
        scratch.write_text(json.dumps(record))
        scratch.chmod(0o600)
        scratch.replace(self.storage / f"{key}.json")
        return record

    async def operation(self, action, data):
        self.validate_request(data, action)
        project, address, files = (data[key] for key in ("project", "address", "files"))
        known = log_redactor(files, self.token)
        with tempfile.TemporaryDirectory(prefix="esp-maintenance-", dir="/tmp") as name:
            folder = Path(name)
            for relative, value in files.items():
                target = folder / relative
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                target.write_text(value)
                target.chmod(0o600)
            if action == "ota":
                digest = data["artifact"]
                key = self.artifact_file(project, data["revision"], digest)
                meta, binary = (self.storage / f"{key}.{suffix}" for suffix in ("json", "bin"))
                check(meta.is_file() and binary.is_file(), "artifact_not_found", 404)
                retained = json.loads(meta.read_text())
                check(retained == {k: data[k] for k in retained} and
                      hashlib.sha256(binary.read_bytes()).hexdigest() == digest, "artifact_mismatch", 409)
                staged = folder / "approved-firmware.bin"
                shutil.copyfile(binary, staged)
                staged.chmod(0o600)
                return await self.command(["upload", project, "--file", str(staged), "--device", address,
                                           "--ota-platform", "esphome"], folder, known, 120)
            if action == "logs":
                return await self.command(["logs", project, "--device", address],
                                          folder, known, 12, sample=True)
            result = await self.command(["config" if action == "validate" else "compile", project],
                                        folder, known, 900 if action == "compile" else 45)
            if action == "validate":
                # config prints the resolved YAML. Never return it.
                return {"success": result["success"]}
            if result["success"]:
                result["firmware"] = self.retain(folder, data)
            return result

    async def route(self, request):
        try:
            value = request.headers.get("Authorization", "")
            check(hmac.compare_digest(value.encode(), ("Bearer " + self.token).encode()), "unauthorized", 401)
            if request.method == "GET":
                return web.json_response({"artifacts": self.listing()})
            action = request.match_info["action"]
            check(action in {"validate", "compile", "logs", "ota"}, "unknown_operation", 404)
            check(not self.lock.locked(), "worker_busy", 409)
            async with self.lock:
                result = await self.operation(action, await request.json())
            return web.json_response(result)
        except WorkerError as error:
            return web.json_response({"error": error.code}, status=error.status)
        except (ValueError, yaml.YAMLError, RecursionError):
            return web.json_response({"error": "invalid_snapshot"}, status=400)
        except web.HTTPException:
            raise
        except Exception:
            return web.json_response({"error": "worker_failure"}, status=502)


def app(worker):
    application = web.Application(client_max_size=3_000_000)
    application.router.add_get("/artifacts", worker.route, allow_head=False)
    application.router.add_post("/{action}", worker.route)
    return application


if __name__ == "__main__":
    os.umask(0o077)
    options_path = Path("/data/options.json")
    options_path.chmod(0o600)
    settings = json.loads(options_path.read_text())
    web.run_app(app(Worker(settings["worker_token"])), port=8100, access_log=None, print=None)
