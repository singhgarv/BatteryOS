"""Controlled battery baseline engine (Phase 3).

This package compiles validated benchmark run manifests into deterministic
baseline datasets, evaluates explicit eligibility rules, computes descriptive
statistics over independent runs, compares candidates against eligible
baselines, and produces deterministic reports.

It is software-only: nothing here enumerates USB devices, reads sysfs/procfs or
hardware, executes commands, changes power settings, or performs privileged
operations. Supplied fixtures are never presented as real hardware observations,
and no battery-life improvement claim is made.
"""

from typing import Any, Mapping

from batteryos.baseline.builder import BaselineDatasetBuilder
from batteryos.baseline.comparison import (
    compare_dataset_to_baseline,
    compare_run_to_baseline,
)
from batteryos.baseline.conditions import (
    classify_measurement,
    compare_conditions,
    extract_conditions,
)
from batteryos.baseline.model import (
    CONDITION_FIELDS,
    DEFAULT_REQUIRED_CONDITION_FIELDS,
    ELIGIBLE,
    ELIGIBLE_WITH_WARNINGS,
    INSUFFICIENT,
    INVALID,
    RUN_METRICS,
    SAMPLE_METRICS,
    BaselineComparison,
    BaselineDataset,
    BaselineEligibility,
    BaselineRequirements,
    BaselineStatistics,
    ConditionPolicy,
    ConditionWaiver,
    ExcludedRun,
    MeasurementConditions,
    MeasurementRun,
    finite_number,
)
from batteryos.baseline.quality import evaluate_eligibility
from batteryos.baseline.report import (
    BASE_LIMITATIONS,
    BaselineReport,
    build_baseline_report,
)
from batteryos.baseline.statistics import (
    STATISTICS_ASSUMPTIONS,
    STATISTICS_LIMITATIONS,
    build_statistics,
    run_metric_values,
    sample_metric_values,
    summarize_values,
    within_run_summary,
)

__all__ = [
    "BASE_LIMITATIONS",
    "CONDITION_FIELDS",
    "DEFAULT_REQUIRED_CONDITION_FIELDS",
    "ELIGIBLE",
    "ELIGIBLE_WITH_WARNINGS",
    "INSUFFICIENT",
    "INVALID",
    "RUN_METRICS",
    "SAMPLE_METRICS",
    "STATISTICS_ASSUMPTIONS",
    "STATISTICS_LIMITATIONS",
    "BaselineComparison",
    "BaselineDataset",
    "BaselineDatasetBuilder",
    "BaselineEligibility",
    "BaselineReport",
    "BaselineRequirements",
    "BaselineStatistics",
    "ConditionPolicy",
    "ConditionWaiver",
    "ExcludedRun",
    "MeasurementConditions",
    "MeasurementRun",
    "build_baseline_dataset",
    "build_baseline_report",
    "build_statistics",
    "classify_measurement",
    "compare_conditions",
    "compare_dataset_to_baseline",
    "compare_run_to_baseline",
    "evaluate_eligibility",
    "extract_conditions",
    "finite_number",
    "run_metric_values",
    "sample_metric_values",
    "summarize_values",
    "within_run_summary",
]


def build_baseline_dataset(
    runs: Any,
    *,
    requirements: BaselineRequirements | None = None,
    baseline_id: Any = None,
    created_at: Any = None,
    justifications: Mapping | None = None,
) -> BaselineDataset:
    """Build a baseline dataset from benchmark run manifests."""
    builder = BaselineDatasetBuilder(
        requirements=requirements,
        baseline_id=baseline_id,
        created_at=created_at,
        justifications=justifications,
    )
    return builder.build(runs)
