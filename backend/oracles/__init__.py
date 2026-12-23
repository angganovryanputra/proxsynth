"""
Proxsynth domain oracle registry.

Domain oracle modules register themselves via ``backend.oracles.registry.register_oracle``.
Importing this package imports every available domain oracle module so registration
happens once at startup.
"""

from backend.oracles.base import OracleResult, normalize_oracle_result  # noqa: F401
from backend.oracles.registry import (  # noqa: F401
    register_oracle,
    get_oracle,
    registered_oracles,
    verify_finding,
)

for _mod in (
    "http_oracle",
    "network_oracle",
    "ad_oracle",
    "mobile_oracle",
    "firmware_oracle",
    "ot_oracle",
):
    try:
        __import__(f"backend.oracles.{_mod}")
    except Exception:
        # Domain oracle modules are optional until their pack is installed.
        pass
