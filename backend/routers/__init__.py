"""Proxsynth modular FastAPI routers (domain-focused route groups)."""

from backend.routers.mcp_routes import (
    mount_mcp_transports,
    router as mcp_router,
    run_mcp_session_manager,
)
from backend.routers.hitl_routes import router as hitl_router
from backend.routers.tools_routes import router as tools_router
from backend.routers.domains_routes import router as domains_router
from backend.routers.audit_bundle_routes import router as audit_bundle_router
from backend.routers.bounty_routes import router as bounty_router
from backend.routers.proxy_routes import router as proxy_router

ALL_ROUTERS = [
    mcp_router,
    hitl_router,
    tools_router,
    domains_router,
    audit_bundle_router,
    bounty_router,
    proxy_router,
]


def include_routers(app) -> None:
    for router in ALL_ROUTERS:
        app.include_router(router)
