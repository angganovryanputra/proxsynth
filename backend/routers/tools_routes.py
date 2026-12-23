"""Tool catalog, provisioning versions and worker status routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

router = APIRouter(tags=["tools"])


@router.get("/api/tools/capabilities")
def get_tools_capabilities(project: str = Query("default"), platform: str = Query("all")):
    from backend.tool_catalog import list_capabilities, capabilities_for_platform
    from backend.tool_provisioner import probe
    from backend import worker_exec
    ids = capabilities_for_platform(platform)
    statuses = {}
    for cid in ids:
        r = probe(cid, project=project)
        statuses[cid] = {"status": r.get("status"), "binary": r.get("binary"),
                         "version": r.get("version"), "source": r.get("source")}
    out = {"platform": platform, "total": len(ids), "statuses": statuses,
           "worker": worker_exec.status(),
           "catalog": list_capabilities(None if platform in ("all", "auto", "") else platform)}
    try:
        from backend.version_lock import version_report, evaluate_installed_capabilities
        out["version_lock"] = version_report()
        out["version_status"] = evaluate_installed_capabilities(project=project)
    except Exception:
        pass
    return out


@router.get("/api/tools/versions")
def get_tool_versions(project: str = Query("default")):
    """Version-lock status against docker/versions.lock baselines."""
    try:
        from backend.version_lock import version_report
        all_mode = (project or "").strip().lower() in ("all", "*", "any", "global")
        return version_report(project=None if all_mode else project)
    except Exception as ex:
        raise HTTPException(status_code=501, detail=f"Version lock unavailable: {ex}")


@router.get("/api/worker/status")
def get_worker_status():
    from backend import worker_exec
    return worker_exec.status()
