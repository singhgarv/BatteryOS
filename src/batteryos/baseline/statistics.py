"""Deterministic descriptive statistics for baseline runs (Phase 3).

Statistical assumptions (also reported with every summary):

* The independent statistical unit is a whole run. Individual telemetry samples
  inside one run are never counted as independent observations.
* Sample standard deviation uses ``n - 1``; population standard deviation uses
  ``n``. Both are reported, and both are ``None`` when undefined.
* Missing, non-finite, boolean, or overflowing values are omitted from a
  metric's count and are never replaced with zero.
* Coefficient of variation is computed only for a finite positive mean and is
  descriptive only. Standard error is descriptive only.
* No confidence interval and no statistical-significance claim is produced.
"""

import math
from statistics import StatisticsError, fmean, median, pstdev, stdev
from typing import Any

from batteryos.baseline.model import RUN_METRICS, SAMPLE_METRICS, finite_number

STATISTICS_ASSUMPTIONS: tuple[str, ...] = (
    "The independent statistical unit is a whole run; telemetry samples from one run are never treated as independent observations.",
    "Sample standard deviations divide by n - 1; population standard deviations divide by n; both are omitted when undefined.",
    "Missing or non-finite values are excluded from each metric count and are never replaced with zero.",
    "Coefficient of variation is reported only for a finite positive mean and is descriptive only.",
    "Standard error is descriptive only; no confidence interval or statistical significance claim is made.",
)

STATISTICS_LIMITATIONS: tuple[str, ...] = (
    "Values describe supplied fixture runs only; no real hardware measurement was performed.",
    "A small number of independent runs does not establish a statistically reliable real-world baseline.",
    "Between-run and within-run variability are reported separately and are not interchangeable.",
)


def _round(value: float | None, digits: int = 6) -> float | None:
    if value is None or not math.isfinite(value):
        return None
    return round(value, digits)


def summarize_values(values: Any) -> dict[str, Any]:
    """Summarize a sequence of observations, skipping unavailable values."""
    cleaned: list[float] = []
    for value in values if isinstance(values, (list, tuple)) else []:
        number = finite_number(value)
        if number is not None:
            cleaned.append(number)
    count = len(cleaned)
    summary: dict[str, Any] = {
        "count": count,
        "mean": None,
        "median": None,
        "sample_standard_deviation": None,
        "population_standard_deviation": None,
        "minimum": None,
        "maximum": None,
        "range": None,
        "standard_error": None,
    }
    if count == 0:
        return summary
    minimum = min(cleaned)
    maximum = max(cleaned)
    summary["minimum"] = _round(minimum)
    summary["maximum"] = _round(maximum)
    summary["range"] = _round(maximum - minimum)
    try:
        summary["mean"] = _round(fmean(cleaned))
    except (StatisticsError, OverflowError, ValueError):
        summary["mean"] = None
    try:
        summary["median"] = _round(median(cleaned))
    except (StatisticsError, OverflowError, ValueError):
        summary["median"] = None
    try:
        summary["population_standard_deviation"] = _round(pstdev(cleaned))
    except (StatisticsError, OverflowError, ValueError):
        summary["population_standard_deviation"] = None
    sample_standard_deviation: float | None = None
    if count >= 2:
        try:
            sample_standard_deviation = stdev(cleaned)
        except (StatisticsError, OverflowError, ValueError):
            sample_standard_deviation = None
        summary["sample_standard_deviation"] = _round(sample_standard_deviation)
        if sample_standard_deviation is not None:
            try:
                summary["standard_error"] = _round(
                    sample_standard_deviation / math.sqrt(count)
                )
            except (OverflowError, ValueError):
                summary["standard_error"] = None
    return summary


def run_metric_values(analysis: Any) -> dict[str, dict[str, Any]]:
    """Extract baseline run-level metrics from ``analyze_run`` output."""
    analysis = analysis if isinstance(analysis, dict) else {}
    average_power = analysis.get("average_power")
    average_power = average_power if isinstance(average_power, dict) else {}
    sources = {
        "battery_percentage_point_change": (
            analysis.get("battery_percentage_point_change"),
            analysis.get("battery_percentage_change_class"),
        ),
        "energy_remaining_change_wh": (
            analysis.get("energy_remaining_change_wh"),
            analysis.get("energy_change_class"),
        ),
        "average_power_w": (
            average_power.get("value_w"),
            average_power.get("value_class"),
        ),
        "average_cpu_utilization_percent": (
            analysis.get("average_cpu_utilization_percent"),
            analysis.get("cpu_utilization_class"),
        ),
        "average_temperature_c": (
            analysis.get("average_temperature_c"),
            analysis.get("temperature_class"),
        ),
        "duration_seconds": (
            analysis.get("duration_seconds"),
            "calculated_from_timestamps"
            if finite_number(analysis.get("duration_seconds")) is not None
            else "unavailable",
        ),
        "missing_data_percentage": (
            analysis.get("missing_data_percentage"),
            "calculated_from_schema_slots",
        ),
    }
    result: dict[str, dict[str, Any]] = {}
    for name, (raw_value, value_class) in sources.items():
        entry: dict[str, Any] = {
            "value": finite_number(raw_value),
            "unit": RUN_METRICS[name]["unit"],
            "value_class": value_class if isinstance(value_class, str) else "unknown",
        }
        if name == "average_power_w":
            method = average_power.get("method")
            entry["method"] = method if isinstance(method, str) else None
        result[name] = entry
    return result


def _battery_numbers(battery: dict[str, Any], field: str) -> list[float]:
    batteries = battery.get("batteries")
    if isinstance(batteries, list):
        numbers = []
        for item in batteries:
            if isinstance(item, dict):
                number = finite_number(item.get(field))
                if number is not None:
                    numbers.append(number)
        return numbers
    number = finite_number(battery.get(field))
    return [number] if number is not None else []


def _temperature_numbers(thermal: dict[str, Any]) -> list[float]:
    zones = thermal.get("zones")
    if isinstance(zones, list):
        numbers = []
        for zone in zones:
            if isinstance(zone, dict):
                number = finite_number(zone.get("temperature_c"))
                if number is not None:
                    numbers.append(number)
        return numbers
    number = finite_number(thermal.get("hottest_temperature_c"))
    return [number] if number is not None else []


def _mean(numbers: list[float]) -> float | None:
    if not numbers:
        return None
    try:
        return fmean(numbers)
    except (StatisticsError, OverflowError, ValueError):
        return None


def sample_metric_values(manifest: Any) -> dict[str, list[float]]:
    """Extract per-sample finite observations for within-run dispersion only."""
    samples = manifest.get("telemetry_samples") if isinstance(manifest, dict) else None
    if not isinstance(samples, list):
        samples = []
    values: dict[str, list[float]] = {name: [] for name in SAMPLE_METRICS}
    for sample in samples:
        if not isinstance(sample, dict):
            continue
        battery = sample.get("battery") if isinstance(sample.get("battery"), dict) else {}
        cpu = sample.get("cpu") if isinstance(sample.get("cpu"), dict) else {}
        thermal = sample.get("thermal") if isinstance(sample.get("thermal"), dict) else {}
        level = finite_number(battery.get("battery_level"))
        if level is not None:
            values["battery_percent"].append(level)
        for name, numbers in (
            ("energy_now_wh", _battery_numbers(battery, "energy_now_wh")),
            ("power_w", _battery_numbers(battery, "power_w")),
            ("temperature_c", _temperature_numbers(thermal)),
        ):
            average = _mean(numbers)
            if average is not None:
                values[name].append(average)
        utilization = finite_number(cpu.get("utilization_percent"))
        if utilization is not None:
            values["cpu_utilization_percent"].append(utilization)
    return values


def within_run_summary(manifest: Any) -> dict[str, Any]:
    """Summarize sample dispersion inside one run; not between-run variability."""
    values = sample_metric_values(manifest)
    metrics: dict[str, Any] = {}
    for name, unit in SAMPLE_METRICS.items():
        stats = summarize_values(values[name])
        stats["unit"] = unit
        stats["sample_count"] = stats["count"]
        metrics[name] = stats
    return {
        "basis": "within-run sample dispersion; samples from one run are not independent observations",
        "metrics": metrics,
    }


def _metric_limitations(
    stats: dict[str, Any], run_count: int, cv: float | None
) -> list[str]:
    limitations: list[str] = []
    count = stats["count"]
    if count == 0:
        limitations.append("no independent run provided a finite value for this metric")
    elif count == 1:
        limitations.append(
            "sample standard deviation, standard error, and variability require at least two independent runs"
        )
    if count >= 2 and cv is None:
        limitations.append("coefficient of variation requires a finite positive mean")
    if run_count and count < run_count:
        limitations.append(
            f"{run_count - count} independent run(s) had no finite value for this metric"
        )
    return limitations


def build_statistics(runs: Any) -> dict[str, Any]:
    """Build between-run statistics from independent run summaries only."""
    run_list = list(runs) if isinstance(runs, (list, tuple)) else []
    run_count = len(run_list)
    total_samples = 0
    for run in run_list:
        analysis = run.analysis if isinstance(run.analysis, dict) else {}
        samples = finite_number(analysis.get("sample_count"))
        if samples is not None and samples >= 0:
            total_samples += int(samples)

    metrics: dict[str, Any] = {}
    for name, spec in RUN_METRICS.items():
        values: list[float | None] = []
        value_classes: set[str] = set()
        for run in run_list:
            entry = run.metric_values.get(name) if isinstance(run.metric_values, dict) else None
            entry = entry if isinstance(entry, dict) else {}
            value = finite_number(entry.get("value"))
            values.append(value)
            value_class = entry.get("value_class")
            if value is not None and isinstance(value_class, str):
                value_classes.add(value_class)
        stats = summarize_values(values)
        sample_standard_deviation = stats["sample_standard_deviation"]
        mean_value = stats["mean"]
        cv = None
        if sample_standard_deviation is not None and mean_value is not None and mean_value > 0:
            cv = _round(sample_standard_deviation / mean_value * 100, 3)
        entry = dict(stats)
        entry["unit"] = spec["unit"]
        entry["run_count"] = stats["count"]
        entry["missing_run_count"] = run_count - stats["count"]
        entry["value_classes"] = sorted(value_classes)
        entry["between_run_variability"] = {
            "basis": "independent_run_summaries",
            "standard_deviation": sample_standard_deviation,
            "coefficient_of_variation_percent": cv,
            "standard_error": stats["standard_error"],
            "run_count": stats["count"],
        }
        entry["limitations"] = _metric_limitations(stats, run_count, cv)
        metrics[name] = entry

    within_run: dict[str, Any] = {}
    for name, unit in SAMPLE_METRICS.items():
        deviations: list[float] = []
        runs_with_samples = 0
        for run in run_list:
            within = run.within_run if isinstance(run.within_run, dict) else {}
            within_metrics = within.get("metrics") if isinstance(within.get("metrics"), dict) else {}
            stats_entry = within_metrics.get(name) if isinstance(within_metrics.get(name), dict) else {}
            sample_count = stats_entry.get("count")
            if isinstance(sample_count, int) and sample_count > 0:
                runs_with_samples += 1
            deviation = finite_number(stats_entry.get("sample_standard_deviation"))
            if deviation is not None:
                deviations.append(deviation)
        mean_deviation = _mean(deviations)
        within_run[name] = {
            "unit": unit,
            "basis": "within-run sample dispersion; not independent observations",
            "run_count_with_samples": runs_with_samples,
            "sample_standard_deviation_run_count": len(deviations),
            "mean_sample_standard_deviation": _round(mean_deviation) if mean_deviation is not None else None,
            "maximum_sample_standard_deviation": _round(max(deviations)) if deviations else None,
        }

    return {
        "independent_run_count": run_count,
        "total_sample_observations": total_samples,
        "metrics": metrics,
        "within_run_variability": within_run,
        "assumptions": list(STATISTICS_ASSUMPTIONS),
        "limitations": list(STATISTICS_LIMITATIONS),
    }
