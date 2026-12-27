import platform
from collections.abc import Callable
from typing import Any

from boot.session import SESSION_MANAGER, SessionManager
from legacy_quarantine import REASON_SHUTDOWN_DISABLED, raise_legacy_control_disabled


class ShutdownController:
    """Quarantined legacy shutdown entry point; never invokes a command runner."""

    def __init__(
        self,
        system_name: str | None = None,
        runner: Callable[..., Any] | None = None,
        session_manager: SessionManager | None = None,
    ):
        self.system_name = system_name or platform.system()
        self.runner = runner
        self.session_manager = session_manager or SESSION_MANAGER

    def request_shutdown(self) -> str:
        raise_legacy_control_disabled(REASON_SHUTDOWN_DISABLED, "system shutdown")
