import unittest
from unittest.mock import Mock

from boot.session import SessionManager
from boot.shutdown import ShutdownController
from boot.startup import StartupSequence
from legacy_quarantine import REASON_SHUTDOWN_DISABLED, LegacyControlDisabledError


class StartupSequenceTests(unittest.TestCase):
    def test_startup_loads_taskbar_and_marks_session_running(self) -> None:
        session = SessionManager()
        startup = StartupSequence(
            taskbar_renderer=lambda: "[Battery 50%]", session_manager=session
        )

        messages = startup.run()

        self.assertEqual(messages[0], "Battery-First OS startup")
        self.assertIn("[Battery 50%]", messages)
        self.assertEqual(messages[-1], "System ready.")
        self.assertEqual(session.state, "running")


class ShutdownControllerTests(unittest.TestCase):
    def test_shutdown_request_is_quarantined_before_command_runner(self) -> None:
        runner = Mock()
        session = SessionManager()
        session.start()
        controller = ShutdownController(
            system_name="Linux", runner=runner, session_manager=session
        )

        with self.assertRaises(LegacyControlDisabledError) as context:
            controller.request_shutdown()

        self.assertEqual(context.exception.reason_code, REASON_SHUTDOWN_DISABLED)
        self.assertIn(REASON_SHUTDOWN_DISABLED, str(context.exception))
        self.assertEqual(session.state, "running")
        runner.assert_not_called()

    def test_non_linux_shutdown_is_still_explicitly_rejected(self) -> None:
        runner = Mock()
        controller = ShutdownController(system_name="Windows", runner=runner)

        with self.assertRaises(LegacyControlDisabledError) as context:
            controller.request_shutdown()

        self.assertEqual(context.exception.reason_code, REASON_SHUTDOWN_DISABLED)
        runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()