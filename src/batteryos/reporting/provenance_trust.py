"""Compatibility re-export for the neutral ``batteryos.provenance_trust`` module.

V0.6 moved the implementation out of ``batteryos.reporting`` so contract
layers no longer depend on the reporting package. Existing imports continue to
work through this compatibility module.
"""

from batteryos import provenance_trust as _impl

__all__ = [name for name in dir(_impl) if not name.startswith("_")]
globals().update({name: getattr(_impl, name) for name in __all__})
