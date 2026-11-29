"""Project Razor captured-memory version keys from an ordered native request feed."""

from typing import NamedTuple, Optional


class MemoryRequest(NamedTuple):
    """A native view registration, after GPU-to-CPU address translation."""

    kind: int
    cpu_address: int
    size: int
    data: Optional[memoryview]


def memory_version_keys(stages):
    """Return one key per request, shaped like the original stages.

    Each key is the CPU start, byte extent and per-partition version vector.
    An absent zero-length view has key None. The caller supplies all native
    requests in registration order for each memory stage. A non-null data
    view starts at cpu_address and contains the retained capture bytes.
    """
    endpoints = set()
    for stage in stages:
        for kind, address, size, _ in stage:
            if not 0 < kind < 1 << 32 or kind & (kind - 1):
                raise ValueError('Invalid native memory request kind')
            if not 0 <= address < 1 << 32 or not 0 <= size < (1 << 32) - address:
                raise ValueError('Invalid native memory request extent')
            if size:
                endpoints.update((address, address + size))
    boundaries = sorted(endpoints)
    boundary_index = {address: index for index, address in enumerate(boundaries)}
    current_data = [None] * max(len(boundaries) - 1, 0)
    versions = [0] * len(current_data)
    seen = bytearray(len(current_data))

    result = []
    for stage in stages:
        # The native tracker interns equal (kind, start, size) registrations
        # within a stage, preserving the first captured pointer for each.
        requests = {}
        for request in stage:
            if request.size:
                requests.setdefault(request[:3], request)
        for write in (True, False):
            for request in requests.values():
                if write != (request.kind == 1):
                    continue
                _, address, size, data = request
                for index in range(boundary_index[address], boundary_index[address + size]):
                    start = boundaries[index] - address
                    end = boundaries[index + 1] - address
                    chunk = data[start:end] if data is not None and end <= len(data) else None
                    previous = current_data[index]
                    # A write always advances the version. A read keeps an
                    # unknown predecessor's version even if new bytes arrive.
                    if write or not seen[index] or (previous is not None and previous != chunk):
                        seen[index] = True
                        current_data[index] = chunk
                        versions[index] = (versions[index] + 1) & 0xffff

        # Every view in the stage reads the final version numbers for its
        # partitions, including changes made by later overlapping views.
        keys = {}
        for _, address, size in requests:
            if (address, size) not in keys:
                start, end = boundary_index[address], boundary_index[address + size]
                keys[address, size] = address, size, tuple(versions[start:end])
        result.append([keys.get((req.cpu_address, req.size)) for req in stage])
    return result
