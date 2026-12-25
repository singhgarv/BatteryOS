"""Built-in advisory policy profiles (Phase 6).

Profiles describe desired behaviour abstractly. They never map to operating
system settings and no profile action is executed.
"""

from batteryos.policy.models import (
    ACTION_BALANCED,
    ACTION_ENERGY_SAVING,
    ACTION_PERFORMANCE,
    PRIORITY_BALANCED_BASE,
    PRIORITY_PERFORMANCE_BASE,
    PRIORITY_SAVER_BASE,
    PROFILE_BALANCED,
    PROFILE_BATTERY_SAVER,
    PROFILE_PERFORMANCE,
    PROFILES,
    ProfileDefinition,
)

BATTERY_SAVER_PROFILE = ProfileDefinition(
    profile=PROFILE_BATTERY_SAVER,
    title="Battery Saver",
    objectives=(
        "Reduce discretionary energy consumption where possible.",
        "Extend time between charges where possible without claiming guaranteed runtime.",
    ),
    trigger_conditions=(
        "Selected explicitly by user preferences.",
        "Low battery, low estimated runtime, high average power, or baseline power regression elevate priority.",
        "Hard safety constraints (reliable high temperature, reliable low battery on battery power) override profile actions.",
    ),
    priority=PRIORITY_SAVER_BASE,
    preferred_action=ACTION_ENERGY_SAVING,
    default_decision_code="policy.saver.recommend_energy_saving",
    constraints=(
        "Advisory recommendation only; no system settings are changed.",
        "Requires a structurally valid intelligence report.",
        "Evidence quality 'insufficient' defers instead of guessing.",
        "Hard safety constraints require kernel_reported provenance.",
    ),
    trade_offs=(
        "Reduced performance or responsiveness is an expected trade-off of energy saving.",
        "Lower power draw does not by itself establish battery-life improvement.",
    ),
    evidence_requirements=(
        "Intelligence report assessment must be valid.",
        "Evidence quality at least 'low'; low evidence remains a low-confidence advisory.",
        "Thermal and low-battery hard-safety triggers require kernel_reported provenance.",
    ),
)

BALANCED_PROFILE = ProfileDefinition(
    profile=PROFILE_BALANCED,
    title="Balanced",
    objectives=(
        "Balance runtime and responsiveness.",
        "Avoid aggressive energy saving or performance bias without cause.",
    ),
    trigger_conditions=(
        "Default fallback profile when no valid supported profile is selected.",
        "Low runtime, high power, or baseline power regression trigger an energy-saving advisory.",
        "Hard safety constraints override profile actions.",
    ),
    priority=PRIORITY_BALANCED_BASE,
    preferred_action=ACTION_BALANCED,
    default_decision_code="policy.balanced.recommend_balanced_operation",
    constraints=(
        "Advisory recommendation only; no system settings are changed.",
        "Requires evidence quality at least 'medium'; lower evidence defers.",
        "Hard safety constraints require kernel_reported provenance.",
    ),
    trade_offs=(
        "Neither maximum runtime nor maximum performance is targeted.",
        "Low-confidence evidence produces a deferred decision rather than a guess.",
    ),
    evidence_requirements=(
        "Intelligence report assessment must be valid.",
        "Evidence quality 'medium' or 'high' for a balanced advisory.",
        "Energy-saving advisory under balanced requires sufficient evidence to pass the same threshold.",
    ),
)

PERFORMANCE_PROFILE = ProfileDefinition(
    profile=PROFILE_PERFORMANCE,
    title="Performance",
    objectives=(
        "Prioritize performance when evidence is reliable and safety allows.",
        "Never override hard safety constraints or evidence requirements.",
    ),
    trigger_conditions=(
        "Selected explicitly by user preferences.",
        "Requires kernel_reported provenance and high evidence quality by default.",
        "Reliable high temperature or low battery on battery power rejects the performance advisory.",
    ),
    priority=PRIORITY_PERFORMANCE_BASE,
    preferred_action=ACTION_PERFORMANCE,
    default_decision_code="policy.performance.recommend_performance_priority",
    constraints=(
        "Advisory recommendation only; no system settings are changed.",
        "Hard safety constraints always take precedence over performance requests.",
        "Synthetic or low-confidence evidence cannot select a performance advisory.",
    ),
    trade_offs=(
        "Higher energy consumption and heat are expected trade-offs.",
        "Performance priority may conflict with battery-saver requests and baseline regression observations.",
    ),
    evidence_requirements=(
        "kernel_reported provenance (hardware_observed true).",
        "Evidence quality 'high' by default (configurable to 'medium' via constraints.performance_requires_high_evidence=false).",
        "Intelligence report assessment must be valid.",
    ),
)

BUILTIN_PROFILES: dict[str, ProfileDefinition] = {
    BATTERY_SAVER_PROFILE.profile: BATTERY_SAVER_PROFILE,
    BALANCED_PROFILE.profile: BALANCED_PROFILE,
    PERFORMANCE_PROFILE.profile: PERFORMANCE_PROFILE,
}


def get_profile_definition(profile: str) -> ProfileDefinition:
    """Return the built-in profile definition; unknown profiles raise ValueError."""
    if profile not in BUILTIN_PROFILES:
        raise ValueError(f"Unknown policy profile: {profile!r}")
    return BUILTIN_PROFILES[profile]


def profile_definitions() -> dict[str, dict]:
    """Return all built-in profile definitions as serializable dictionaries."""
    return {
        name: BUILTIN_PROFILES[name].to_dict() for name in PROFILES
    }
