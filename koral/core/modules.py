"""Explicit, read-only module registry and import-health reporting."""
from importlib import import_module

MODULES = {
    "core": "koral.core.db",
    "analyzer": "koral.core.analyzer",
    "sentinel": "koral.modules.sentinel",
    "netscope": "koral.modules.netscope",
    "forensic": "koral.modules.forensic",
    "intel": "koral.modules.intel",
    "report": "koral.modules.report",
    "dashboard": "koral.dashboard",
    "enterprise": "koral.core.enterprise",
}

def module_health():
    results = {}
    for name, module_path in MODULES.items():
        try:
            import_module(module_path)
            results[name] = {"available": True, "status": "import_ok"}
        except Exception as exc:
            results[name] = {"available": False, "status": "error",
                             "reason": f"{type(exc).__name__}: {exc}"}
    return {"module_count": len(results),
            "healthy_count": sum(1 for item in results.values() if item["available"]),
            "health_scope": "import_check_only", "modules": results}
