"""Assemble libperf's native user and fiber marker words from PA bookmarks."""
from collections import Counter
import struct


USER_CHANNEL = 9
FIBER_CHANNEL = 15
USER_BEGIN = (2, 0x12)
USER_END = 3
FIBER_RECORDS = {
    1: {1, 4, 0x43, 0x82}, 2: {1, 5, 7, 0x43, 0x44, 0x46, 0x82, 0x88},
    3: {1, 2}, 4: {0x42, 0x81},
}
SCHEDULE_INCIDENTS = {
    1: {1: 1, 0x82: 2, 0x43: 3, 4: 4},
    2: {1: 5, 0x82: 6, 0x88: 7, 0x43: 8, 0x44: 9, 5: 10, 0x46: 11, 7: 12},
}
ULT_RESUME, ULT_YIELD, ULT_WAIT, ULT_WAKEUP = 7, 8, 9, 10
UINT32 = 0xffffffff


def label(data):
    raw = struct.pack(f'<{len(data)}I', *data).split(b'\0', 1)[0]
    return raw.decode('utf-8', errors='replace')


def ult_wait_intervals(events, *, require_unique_wake=False):
    """Pair ULT waits, wakeups and resumes within one loss-free PA epoch."""
    waiting = {}
    for event in sorted((row for row in events if row['ticks'] is not None), key=lambda row: row['ticks']):
        key = event['pid'], event['object_id']
        incident = event['incident']
        if incident == ULT_WAIT:
            waiting[key] = (event, None)
        elif incident == ULT_WAKEUP:
            pending = waiting.get(key)
            if pending is not None and pending[1] is None:
                waiting[key] = (pending[0], event)
            elif pending is not None and require_unique_wake:
                waiting[key] = (pending[0], False)
        else:
            pending = waiting.pop(key, None)
            if incident != ULT_RESUME or pending is None:
                continue
            start, wake = pending
            interval = dict(kind='ult_wait', pid=key[0], object_id=key[1], tid=start['tid'],
                            end_tid=event['tid'], start_core=start['core'], end_core=event['core'],
                            start_ticks=start['ticks'], stop_ticks=event['ticks'])
            if wake:
                interval.update(wake_ticks=wake['ticks'], wake_tid=wake['tid'], wake_core=wake['core'],
                                blocked_ticks=wake['ticks'] - start['ticks'],
                                wake_to_resume_ticks=event['ticks'] - wake['ticks'])
            yield interval


class Markers:
    """Keep the packet assembler keyed by thread inside raw PA scheduling."""

    def __init__(self):
        self.pending = {}
        self.stacks = {}
        self.running = {}
        self.issues = Counter()

    def loss(self):
        self.issues['cut_marker_packets'] += len(self.pending)
        self.issues['cut_open_markers'] += sum(map(len, self.stacks.values()))
        self.issues['cut_fiber_runs'] += len(self.running)
        self.pending.clear()
        self.stacks.clear()
        self.running.clear()

    def feed(self, packet, owner):
        core = packet['master'] - 1
        channel = packet['register']
        value, ticks = packet['value'], packet['ticks']
        pid, tid = owner['pid'], owner['tid']
        key = channel, pid, tid
        if key not in self.pending:
            if channel == USER_CHANNEL:
                kind, size = value >> 16, value & 0xffff
                minimum = {1: 4, 2: 24, 0x12: 28, USER_END: 16}.get(kind)
                if minimum is None or not minimum <= size <= 516 or size % 4:
                    yield packet
                    return
                count = size // 4
            else:
                event_class, subtype = value >> 24, (value >> 8) & 255
                count = (value >> 16) & 255
                if (subtype not in FIBER_RECORDS.get(event_class, ()) or not count or value & 0xf8 or
                        (count == 1 and value & 255)):
                    yield packet
                    return
            self.pending[key] = (value, count, ticks, core, [])
            return
        header, count, start, start_core, words = self.pending[key]
        words.append(value)
        if len(words) < count:
            return
        del self.pending[key]
        event = dict(pid=pid, tid=tid, ticks=start, core=start_core, header=header, words=words)
        if channel == USER_CHANNEL:
            yield from self.user_event(event)
        else:
            yield from self.fiber_event(event)

    def user_event(self, event):
        words, kind = event['words'], event['header'] >> 16
        event['recorded_id'] = words[0]
        if kind == 1:
            yield dict(event, kind='user_trace_boundary')
            return
        identity = ('thread', event['pid'], event['tid'])
        event.update(cycle_value=words[1], recorded_depth=words[2])
        if kind in USER_BEGIN:
            count = words[4] >> 16
            first_counter = 6 if kind == 0x12 else 5
            if count > 6 or len(words) <= first_counter + count:
                self.issues['invalid_marker_counters'] += 1
                yield dict(event, kind='user_marker_unresolved')
                return
            events = struct.pack('<IH', words[3], words[4] & 0xffff)
            event['counter_event_ids'] = list(events[:count])
            event['counter_values'] = words[first_counter:first_counter + count]
            event['name'] = label(words[first_counter + count:])
            if kind == 0x12:
                event['color'] = words[5]
            yield self.begin(identity, event)
        else:
            count = words[3]
            if count > 6 or len(words) != 4 + count:
                self.issues['invalid_marker_counters'] += 1
                yield dict(event, kind='user_marker_unresolved')
                return
            event['counter_values'] = words[4:]
            yield from self.end(identity, event)

    def fiber_event(self, event):
        header, words = event['header'], event['words']
        event_class, subtype = header >> 24, (header >> 8) & 255
        event.update(event_class=event_class, subtype=subtype)
        if event_class != 4:
            if event_class in SCHEDULE_INCIDENTS:
                yield from self.schedule_event(event)
            else:
                yield dict(event, kind='fiber_record')
            return
        if (subtype == 0x81 and len(words) < 3) or (subtype == 0x42 and len(words) != 2):
            self.issues['invalid_fiber_marker'] += 1
            yield dict(event, kind='fiber_marker_unresolved')
            return
        fiber, depth = words[:2]
        event['fiber_id'] = fiber
        event['recorded_depth'] = depth
        identity = ('fiber', event['pid'], fiber)
        if subtype == 0x81:
            event.update(color=words[2], name=label(words[3:]))
            yield self.begin(identity, event)
        else:
            yield from self.end(identity, event)

    def schedule_event(self, event):
        # PSP2Razor 10216D90 distinguishes class 1 (fiber) and class 2 (ULT).
        # 1021CE30 maps the native subtypes to exported incident IDs.
        event_class, subtype = event['event_class'], event['subtype']
        object_id = event['words'][0]
        scope = 'fiber' if event_class == 1 else 'ult'
        identity = scope, event['pid'], object_id
        incident = SCHEDULE_INCIDENTS[event_class][subtype]
        flags = event['header'] & 7
        name_start = 1 + bool(flags & 2) + bool(flags & 4)
        if flags & 1 and name_start < len(event['words']):
            event['name'] = label(event['words'][name_start:])
        event.update(kind=scope + '_event', object_id=object_id, incident=incident)
        yield event
        if subtype & 0x80:
            if identity in self.running:
                self.issues['fiber_start_without_stop'] += 1
            self.running[identity] = event
        elif subtype & 0x40:
            start = self.running.pop(identity, None)
            if start is None:
                self.issues['fiber_stop_without_start'] += 1
                return
            begin, end = start['ticks'], event['ticks']
            if begin is not None and end is not None and begin <= end:
                yield dict(kind=scope, pid=event['pid'], object_id=object_id, tid=start['tid'],
                           end_tid=event['tid'], start_core=start['core'], end_core=event['core'],
                           start_ticks=begin, stop_ticks=end,
                           start_incident=start['incident'], stop_incident=incident)

    def begin(self, identity, event):
        stack = self.stacks.setdefault(identity, [])
        event.update(kind='marker_begin', scope=identity[0], depth=len(stack))
        stack.append(event)
        return event

    def end(self, identity, event):
        yield dict(event, kind='marker_end', scope=identity[0])
        stack = self.stacks.get(identity)
        if not stack:
            self.issues['unmatched_marker_end'] += 1
            return
        start = stack.pop()
        if not stack:
            del self.stacks[identity]
        begin, end = start['ticks'], event['ticks']
        if begin is None or end is None or begin > end:
            self.issues['unresolved_marker_time'] += 1
            return
        interval = dict(kind='marker', scope=identity[0], pid=event['pid'], tid=start['tid'],
                        end_tid=event['tid'], start_ticks=begin, stop_ticks=end,
                        start_core=start['core'], end_core=event['core'],
                        name=start['name'], depth=start['depth'])
        if 'color' in start:
            interval['color'] = start['color']
        if identity[0] == 'fiber':
            interval['fiber_id'] = identity[2]
        else:
            interval.update(cycle_start=start['cycle_value'], cycle_stop=event['cycle_value'],
                            counter_event_ids=start['counter_event_ids'],
                            counter_start=start['counter_values'], counter_stop=event['counter_values'])
            if start['core'] == event['core']:
                interval['cycle_delta_u32'] = (event['cycle_value'] - start['cycle_value']) & UINT32
                if len(start['counter_values']) == len(event['counter_values']):
                    interval['counter_deltas_u32'] = [(end - begin) & UINT32 for begin, end in
                                                       zip(start['counter_values'], event['counter_values'])]
        yield interval
