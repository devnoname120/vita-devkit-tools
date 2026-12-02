"""Active PA-time estimates using the stock Razor PFT clock cursor."""

from array import array
from bisect import bisect_left, bisect_right

from cpu_trace import timestamp_ticks


class StockPaSlice:
    """Stock gprof clock cursor and executed flow timestamps for one archived slice."""

    def __init__(self, anchor, quarter_rate, shared_start):
        self.anchor = anchor
        self.encoding = anchor ^ (anchor >> 1)
        self.quarter_rate = quarter_rate
        self.shared_start = shared_start
        self.cycles = 0
        self.offsets, self.ticks = array('Q'), array('Q')
        self.regressions = array('Q')

    def feed(self, kind, values):
        if kind == 'stock_step':
            offset, delta, flow = values
            if offset:
                self.cycles += delta
            if flow:
                tick = self.anchor + self.cycles * self.quarter_rate // 4
                if self.ticks and tick < self.ticks[-1]:
                    self.regressions.append(offset)
                self.offsets.append(offset)
                self.ticks.append(tick)
        elif kind == 'stock_stamp':
            offset, encoded, width = values
            if not 0 < width <= 48:
                raise ValueError('Stock PFT timing requires 48-bit timestamps')
            mask = (1 << width) - 1
            self.encoding = (self.encoding & ~mask) | (encoded & mask)
            if not offset:
                return
            actual = timestamp_ticks(self.encoding, 'gray')
            estimated = self.anchor + self.cycles * self.quarter_rate // 4
            delta = ((actual - estimated + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)
            # the reference GPU analyzer fun_process_gprof_timestamp toggles the shared
            # estimate on drift, even with a physically stable CPU clock.
            if delta != -(1 << 31) and abs(delta) > 10:
                self.quarter_rate = 7 - self.quarter_rate
                self.anchor, self.cycles = actual, 0
        else:
            raise ValueError(f'Unsupported packet at {values[0]:#x} in stock PFT timing')

    def endpoints(self, start, stop, schedule, *, monotonic=False):
        if schedule is None:
            return None
        leading, trailing = (bisect_left(self.offsets, edge) for edge in (start, stop))
        if (not leading <= trailing < len(self.offsets)
                or self.offsets[leading] != start or self.offsets[trailing] != stop):
            return None
        if monotonic and bisect_right(self.regressions, start) != bisect_right(self.regressions, stop):
            return None
        begin, end = self.ticks[leading], self.ticks[trailing]
        if max(schedule[0], self.shared_start) <= begin <= end <= schedule[1]:
            return begin, end
        return None

    def duration(self, start, stop, schedule, *, monotonic=False):
        bounds = self.endpoints(start, stop, schedule, monotonic=monotonic)
        return None if bounds is None else bounds[1] - bounds[0]


def stock_slice_order(segments):
    """Validate the complete single-process cycle-accurate stock input scope."""
    keys, first_stamps = {}, {}
    datasets, processes = set(), set()
    for index, info, _ in segments:
        core, pid, tid = (info[key] for key in ('source', 'pid', 'tid'))
        begin, stamp = info['timebase_words']
        control, *_, dataset, _ = info['configuration_words']
        if (pid is None or tid is None or core not in range(4) or not control & 0x1000
                or not 0 < stamp < 1 << 48 or info['segment_flag']):
            raise ValueError('Stock PFT timing requires complete attributed cycle-accurate slices')
        datasets.add(dataset)
        processes.add(pid)
        keys[index] = tid, begin
        first_stamps[core] = min(first_stamps.get(core, stamp), stamp)
    if len(datasets) != 1 or len(processes) != 1 or len(set(keys.values())) != len(keys):
        raise ValueError('Stock PFT timing requires one process and dataset with distinct thread slices')
    return sorted(segments, key=lambda row: keys[row[0]]), max(first_stamps.values())
