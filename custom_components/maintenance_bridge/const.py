"""Fixed protocol between the Core bridge and the maintenance broker."""

DOMAIN = "maintenance_bridge"
PORT = 8198
API_PREFIX = "/api/maintenance_bridge/v1"
READ = {
    "health": (), "deployment": (), "projects": (), "devices": (), "artifacts": (),
    "backups": (), "jobs": ("id",), "approvals": ("id",), "backup-job": ("id",),
    "builder-job": ("id",), "logs": ("source", "logger"), "registry": ("kind", "offset"),
    "traces": ("id", "run"),
}
WRITE = frozenset({"validate", "backup", "restart", "restore", "reload", "ota",
                   "esp-validate", "esp-compile", "esp-logs"})
