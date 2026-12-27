import unittest
from unittest.mock import Mock

from boot.sleep import SleepController
from boot.session import SessionManager
from legacy_quarantine import (
    REASON_IDLE_AUTO_SUSPEND_DISABLED,
    REASON_SLEEP_DISABLED,
    LegacyControlDisabledError,
)
from power.idle import IDLE_CONTROLLER, IdleController
from power.profile_manager import PowerProfileManager
from shell.commands import handle_idle
from shell.main import handle_idle_timeout


class IdleControllerTests(unittest.TestCase):
    def test_timeout_tracks_active_profile_and_activity(self) -> None:
        now = [100.0]
        manager = PowerProfileManager("battery saver")
        controller = IdleController(
            lambda: manager.get_current_mode().idle_timeout,
            clock=lambda: now[0],
        )

        self.assertEqual(controller.seconds_until_idle, 30)
        now[0] += 10
        manager.set_mode("balanced")
        self.assertEqual(controller.seconds_until_idle, 80)

        controller.record_activity()

        self.assertEqual(controller.seconds_until_idle, 90)

    def test_timeout_can_be_overridden_or_disabled(self) -> None:
        now = [0.0]
        controller = IdleController(lambda: 30, clock=lambda: now[0])

        controller.set_timeout(5)
        now[0] += 5
        self.assertTrue(controller.is_idle)

        controller.set_timeout(0)
        self.assertIsNone(controller.seconds_until_idle)
        self.assertFalse(controller.is_idle)

        controller.follow_profile()
        self.assertEqual(controller.timeout_seconds, 30)

    def test_rejects_out_of_range_timeout(self) -> None:
        controller = IdleController(lambda: 30)

        with self.assertRaises(ValueError):
            controller.set_timeout(86_401)


class SleepControllerTests(unittest.TestCase):
    def test_sleep_request_is_quarantined_before_command_runner(self) -> None:
        runner = Mock()
        session = SessionManager()
        session.start()
        controller = SleepController(
            system_name="Linux", runner=runner, session_manager=session
        )

        with self.assertRaises(LegacyControlDisabledError) as context:
            controller.request_sleep()

        self.assertEqual(context.exception.reason_code, REASON_SLEEP_DISABLED)
        self.assertIn(REASON_SLEEP_DISABLED, str(context.exception))
        self.assertEqual(session.state, "running")
        self.assertEqual(session.sleep_count, 0)
        self.assertEqual(session.resume_count, 0)
        runner.assert_not_called()

    def test_idle_timeout_auto_suspend_is_rejected_without_command_runner(self) -> None:
        runner = Mock()
        session = SessionManager()
        session.start()
        controller = SleepController(
            system_name="Linux", runner=runner, session_manager=session
        )

        result = handle_idle_timeout(controller)

        self.assertIn(REASON_SLEEP_DISABLED, result)
        self.assertEqual(session.state, "running")
        runner.assert_not_called()


class IdleCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.original_override = IDLE_CONTROLLER.timeout_override
        self.addCleanup(self.restore_timeout)

    def restore_timeout(self) -> None:
        if self.original_override is None:
            IDLE_CONTROLLER.follow_profile()
        else:
            IDLE_CONTROLLER.set_timeout(self.original_override)

    def test_idle_timeout_can_be_set_disabled_and_reset_to_profile(self) -> None:
        self.assertEqual(handle_idle("set 45"), "Idle timeout set to 45 seconds.")
        status = handle_idle("status")
        self.assertIn("45 seconds (custom timeout)", status)
        self.assertIn(REASON_IDLE_AUTO_SUSPEND_DISABLED, status)
        self.assertEqual(handle_idle("off"), "Automatic idle sleep is disabled.")
        self.assertEqual(handle_idle("profile").split(": ")[1].split(" seconds")[0], "30")


if __name__ == "__main__":
    unittest.main()