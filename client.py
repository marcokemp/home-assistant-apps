#!/usr/bin/env python3
"""Read or request a fixed maintenance operation over private HTTPS."""
import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("health", "deployment", "projects", "devices", "artifacts", "backups",
                 "validate", "backup"):
        commands.add_parser(name)
    for name in ("jobs", "approvals", "backup-job", "builder-job"):
        commands.add_parser(name).add_argument("id")
    logs = commands.add_parser("logs")
    logs.add_argument("source")
    logs.add_argument("--logger")
    registry = commands.add_parser("registry")
    registry.add_argument("kind", choices=("entity", "device", "area"))
    registry.add_argument("--offset", type=int, default=0)
    traces = commands.add_parser("traces")
    traces.add_argument("id")
    traces.add_argument("--run")
    for name in ("esp-validate", "esp-compile", "esp-logs"):
        command = commands.add_parser(name)
        command.add_argument("project")
        if name == "esp-compile":
            command.add_argument("revision")
    reload = commands.add_parser("reload")
    reload.add_argument("revision")
    reload.add_argument("domains", nargs="+")
    commands.add_parser("restart").add_argument("revision")
    commands.add_parser("restore").add_argument("slug")
    ota = commands.add_parser("ota")
    ota.add_argument("project")
    ota.add_argument("revision")
    ota.add_argument("build")
    fields = vars(parser.parse_args())
    return fields.pop("action"), {key: value for key, value in fields.items() if value is not None}


def main():
    action, fields = arguments()
    base = os.environ.get("HA_URL", "").rstrip("/")
    token = os.environ.get("HA_TOKEN")
    try:
        parts = urllib.parse.urlsplit(base)
        if (parts.scheme != "https" or not parts.hostname or parts.path or parts.username is not None
                or parts.query or parts.fragment or not token):
            raise ValueError
        opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        read = action in {"health", "deployment", "projects", "devices", "artifacts", "backups", "jobs", "approvals",
                          "backup-job", "builder-job", "logs", "registry", "traces"}
        url = f"{base}/api/maintenance_bridge/v1/{action}"
        if read and fields:
            url += "?" + urllib.parse.urlencode(fields)
        request = urllib.request.Request(url, data=None if read else json.dumps(fields).encode(),
                                         headers={"Authorization": "Bearer " + token,
                                                  "Content-Type": "application/json",
                                                  "Accept": "application/json"})
        with opener.open(request, timeout=100) as response:
            print(json.dumps(json.loads(response.read(3_000_000)), indent=2))
    except urllib.error.HTTPError as error:
        print(f"Broker HTTP {error.code}.", file=sys.stderr)
        try:
            code = json.loads(error.read(4096)).get("error")
            if isinstance(code, str) and len(code) < 100 and code.replace("_", "").isalnum():
                print(code, file=sys.stderr)
        except (ValueError, AttributeError):
            pass
        return 1
    except (OSError, ValueError):
        print("Broker request failed. Check HTTPS origin, certificate, proxy, and secret binding.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
