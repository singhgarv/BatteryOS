from pathlib import Path


class BacklightSensor:
    """Read-only backlight reader with no write or control surface."""

    def __init__(self, backlight_root: str | Path = "/sys/class/backlight"):
        self.backlight_root = Path(backlight_root)

    @staticmethod
    def _read_integer(path: Path) -> int | None:
        try:
            return int(path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return None

    def _device(self) -> tuple[Path, int] | None:
        try:
            devices = sorted(path for path in self.backlight_root.iterdir() if path.is_dir())
        except OSError:
            return None

        for device in devices:
            maximum = self._read_integer(device / "max_brightness")
            if maximum is not None and maximum > 0:
                return device, maximum
        return None

    def read_percent(self) -> int | None:
        device = self._device()
        if device is None:
            return None
        path, maximum = device
        current = self._read_integer(path / "brightness")
        if current is None:
            return None
        return max(0, min(100, round(current * 100 / maximum)))
