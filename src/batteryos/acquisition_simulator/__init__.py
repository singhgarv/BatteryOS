"""R3.3 in-memory simulated acquisition reader and filesystem threat controls.

This package is fixture-only simulation. It never reads, writes, resolves or
inspects real filesystem paths, devices, hardware or host telemetry.
"""

from batteryos.acquisition_simulator.sim_models import (
    SIMULATED_LIMITATION_NOTE,
    SIMULATED_READER_KIND,
    SIMULATED_READ_CONTAINMENT_FAILURE,
    SIMULATED_READ_DENIED,
    SIMULATED_READ_INVALID_PATH,
    SIMULATED_READ_MALFORMED,
    SIMULATED_READ_OK,
    SIMULATED_READ_PERMISSION_DENIED,
    SIMULATED_READ_RACE_DETECTED,
    SIMULATED_READ_RESOURCE_LIMIT,
    SIMULATED_READ_RESULT_KIND,
    SIMULATED_READ_STALE_NODE,
    SIMULATED_READ_STATUSES,
    SIMULATED_READ_SYMLINK_REJECTED,
    SIMULATED_READ_UNEXPECTED_NODE,
    SIMULATED_READ_UNKNOWN_INTERFACE,
    SimulatedReadLimits,
    SimulatedReadResult,
    SimulatedSourceBinding,
)
from batteryos.acquisition_simulator.serialization import simulated_result_to_json
from batteryos.acquisition_simulator.sim_reader import SimulatedAcquisitionReader
from batteryos.acquisition_simulator.virtual_fs import (
    VirtualFilesystem,
    VirtualFilesystemLimitError,
    VirtualFilesystemLimits,
    VirtualNode,
    VirtualNodeHandle,
)

__all__ = [
    "SIMULATED_LIMITATION_NOTE",
    "SIMULATED_READER_KIND",
    "SIMULATED_READ_CONTAINMENT_FAILURE",
    "SIMULATED_READ_DENIED",
    "SIMULATED_READ_INVALID_PATH",
    "SIMULATED_READ_MALFORMED",
    "SIMULATED_READ_OK",
    "SIMULATED_READ_PERMISSION_DENIED",
    "SIMULATED_READ_RACE_DETECTED",
    "SIMULATED_READ_RESOURCE_LIMIT",
    "SIMULATED_READ_RESULT_KIND",
    "SIMULATED_READ_STALE_NODE",
    "SIMULATED_READ_STATUSES",
    "SIMULATED_READ_SYMLINK_REJECTED",
    "SIMULATED_READ_UNEXPECTED_NODE",
    "SIMULATED_READ_UNKNOWN_INTERFACE",
    "SimulatedAcquisitionReader",
    "SimulatedReadLimits",
    "SimulatedReadResult",
    "SimulatedSourceBinding",
    "simulated_result_to_json",
    "VirtualFilesystem",
    "VirtualFilesystemLimitError",
    "VirtualFilesystemLimits",
    "VirtualNode",
    "VirtualNodeHandle",
]
