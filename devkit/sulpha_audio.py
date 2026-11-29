"""Locate Sulpha PCM packets and place them on a sample or capture clock."""
from bisect import bisect_right
from dataclasses import dataclass
from math import ceil, floor
from typing import Optional

from sulpha_query import event_ticks, pcm_extrema, pcm_level, pcm_peak_levels


TICKS_PER_SECOND = 10_000_000
SIGNED_16 = int.from_bytes(b's16\x02', 'little')
PEAK_TREE_WIDTH = 32


@dataclass(frozen=True)
class Packet:
    event: int
    ticks: int
    node: Optional[int]
    sequence: Optional[int]
    data: bytes


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    packet: Packet


def collect_pcm(records, sink, node, selection):
    origin = None
    registered = None
    active_node = None
    packets = []
    index = -1
    for event in records:
        if event['kind'] not in ('event', 'snapshot'):
            continue
        if event['kind'] == 'event':
            index += 1
            stamp = event_ticks(event)
            if origin is None:
                origin = stamp
        props = event.get('properties', ())
        source = event.get('node')
        if sink is not None:
            values = {prop['name']: prop['value'] for prop in props}
            if source is not None and source == active_node and (
                    event.get('node_action') == 'destroy' or event.get('node_state') == 1):
                active_node = None
            if event.get('event') == 'PCM Sink Register' and values.get('SinkId') == sink:
                if event.get('node_action') == 'destroy' or event.get('node_state') == 1:
                    continue
                active_node = source
                if (node is None or source == node) and all(key in values for key in ('Channels', 'Rate', 'Format')):
                    current = values['Channels'], values['Rate'], values['Format']
                    if registered and current != registered:
                        raise ValueError('The PCM sink changed format during the capture')
                    registered = current
            if selection is None:
                if (event.get('event') != 'PCM Sink Data Update' or event['kind'] != 'event'
                        or values.get('SinkId') != sink or (node is not None and active_node != node)):
                    continue
                raw = values.get('Data')
                if isinstance(raw, bytes) and raw:
                    packets.append(Packet(index, stamp, active_node, values.get('Seq'), raw))
            elif values.get('SinkId') != sink:
                continue
        if (selection is not None and event['kind'] == 'event'
                and (node is None or node == source) and (event['agent_id'], event['event_id']) == selection[:2]):
            for prop in props:
                if prop['id'] == selection[2] and isinstance(prop['value'], bytes) and prop['value']:
                    packets.append(Packet(index, stamp, source, None, prop['value']))
    return origin, registered, packets


def update_live_pcm(states, event):
    """Project the latest captured signed-16 PCM packet for each selected sink."""
    node = event.get('node')
    if node is not None and (event.get('node_action') == 'destroy' or event.get('node_state') == 1):
        for sink, state in states.items():
            if state is not None and state['node'] == node:
                states[sink] = None
        return
    kind = event.get('event')
    if kind not in ('PCM Sink Register', 'PCM Sink Data Update'):
        return
    values = {prop['name']: prop['value'] for prop in event['properties']}
    sink = values.get('SinkId')
    if not isinstance(sink, int) or sink not in states:
        return
    if kind == 'PCM Sink Register':
        if all(isinstance(values.get(key), int) for key in ('Channels', 'Rate', 'Format')):
            states[sink] = dict(node=node, channels=values['Channels'], rate=values['Rate'],
                                format=values['Format'], packet=None)
        return
    state = states[sink]
    data = values.get('Data')
    if state is None or state['format'] != SIGNED_16 or not isinstance(data, bytes):
        return
    channels = state['channels']
    if channels <= 0 or not data or len(data) % (channels * 2):
        return
    state['packet'] = dict(sequence=values.get('Seq'), timestamp=event['timestamp'],
                           frames=len(data) // (channels * 2), levels=pcm_peak_levels(data, channels))


def time_to_frames(ticks, rate):
    # TimeSpan.TotalSeconds * rate, rounded to nearest even by AudioSink.
    return round((ticks * 1e-7) * rate)


def analysis_peak_block_frames(duration):
    """Choose the stock AudioSink analysis block size from duration in seconds."""
    if duration < 120:
        return 0
    if duration < 600:
        return 1024
    if duration < 1800:
        return 4096
    return 16384


def peak_tree_range(first, last, capacity):
    """Match StaticArrayTree's use of full child peaks on broad queries."""
    if capacity == PEAK_TREE_WIDTH:
        return first, last
    stride = capacity // PEAK_TREE_WIDTH
    left, right = first // stride, last // stride
    if right - left > 1:
        return left * stride, (right + 1) * stride - 1
    if left == right:
        low, high = peak_tree_range(first % stride, last % stride, stride)
    else:
        low, _ = peak_tree_range(first % stride, stride - 1, stride)
        _, high = peak_tree_range(0, last % stride, stride)
    return left * stride + low, right * stride + high


class Timeline:
    def __init__(self, packets, origin, rate, channels, width, clock):
        self.origin = origin
        self.rate = rate
        self.frame_size = channels * width
        self.spans = []
        self.frames = 0
        self.dropped = []
        last = origin
        for packet in packets:
            if len(packet.data) % self.frame_size:
                raise ValueError(f'PCM event {packet.event} contains an incomplete sample frame')
            count = len(packet.data) // self.frame_size
            start = self.frames
            if clock == 'capture':
                if packet.ticks < last:
                    self.dropped.append(packet.event)
                    continue
                target = time_to_frames(packet.ticks - origin, rate)
                start = max(start, target - count)
                last = packet.ticks
            self.frames = start + count
            self.spans.append(Span(start, self.frames, packet))

    def clipped_spans(self, start, end, first_span=0):
        for index in range(first_span, len(self.spans)):
            span = self.spans[index]
            if span.end <= start:
                continue
            if span.start >= end:
                break
            start_frame, end_frame = max(start, span.start), min(end, span.end)
            begin = (start_frame - span.start) * self.frame_size
            stop = (end_frame - span.start) * self.frame_size
            yield start_frame, end_frame, memoryview(span.packet.data)[begin:stop]

    def chunks(self, start, end):
        def silence(count):
            block = 1 << 20
            while count > 0:
                size = min(count, block)
                yield bytes(size)
                count -= size

        cursor = start
        for start_frame, end_frame, data in self.clipped_spans(start, end):
            yield from silence((start_frame - cursor) * self.frame_size)
            yield data
            cursor = end_frame
        yield from silence((end - cursor) * self.frame_size)

    def timing(self):
        cursor = 0
        for span in self.spans:
            packet = span.packet
            yield dict(event_index=packet.event, sink_node=packet.node, sequence=packet.sequence,
                       received_ticks=packet.ticks, start_frame=span.start, end_frame=span.end,
                       gap_frames=span.start - cursor)
            cursor = span.end

    def audio_end_ticks(self):
        return round(self.origin + self.frames * (1.0 / (self.rate / TICKS_PER_SECOND)))

    def peak_indices(self, start, stop):
        # StaticArrayTree stores sample index 1 at its starting timestamp.
        tick_rate = self.rate / TICKS_PER_SECOND
        return (ceil((float(start) - self.origin) * tick_rate + 1),
                floor((float(stop) - self.origin) * tick_rate + 1))

    def tree_extrema(self, first, last, channels, span_ends):
        capacity = PEAK_TREE_WIDTH ** 2
        while capacity < self.frames:
            capacity *= PEAK_TREE_WIDTH
        first, last = peak_tree_range(first, last, capacity)
        return self.range_extrema(first, min(self.frames, last + 1), channels, span_ends)

    def range_extrema(self, first, end, channels, span_ends, *, written_end=None):
        written_end = end if written_end is None else min(end, written_end)
        if first >= written_end:
            return [(0, 0)] * channels
        minimum, maximum = [32767] * channels, [-32768] * channels
        cursor, silence = first, False
        for begin, stop, data in self.clipped_spans(first, written_end, bisect_right(span_ends, first)):
            silence |= begin > cursor
            for channel, (low, high) in enumerate(pcm_extrema(data, channels)):
                minimum[channel] = min(minimum[channel], low)
                maximum[channel] = max(maximum[channel], high)
            cursor = stop
        if silence or cursor < end:
            return ((min(low, 0), max(high, 0)) for low, high in zip(minimum, maximum))
        return zip(minimum, maximum)

    def waveform(self, columns, channels, interval):
        start, stop = self.origin, self.audio_end_ticks()
        if interval is not None:
            start, stop = (self.origin + round(seconds * TICKS_PER_SECOND) for seconds in interval)
        if stop <= start:
            raise ValueError('The waveform range must span at least one capture tick')
        width = (stop - start) / columns
        span_ends = [span.end for span in self.spans]
        for column in range(columns):
            position = float(start) + column * width
            begin, end = round(position), round(position + width)
            first, last = self.peak_indices(begin, end)
            row = dict(from_ticks=begin, to_ticks=end, start_frame=None, end_frame=None, channels=None)
            if last < 0 or first >= self.frames:
                row['channels'] = [dict(minimum=0, maximum=0) for _ in range(channels)]
            else:
                first, last = max(first, 0), min(last, self.frames - 1)
                if first < last:
                    bounds = self.tree_extrema(first, last, channels, span_ends)
                    row.update(start_frame=first, end_frame=last + 1,
                               channels=[dict(minimum=low, maximum=high) for low, high in bounds])
            yield row

    def aggregate_level(self, result, duration, block, channels):
        """Read the stock PeaksBuffer window from the sparse capture timeline."""
        stamp, stop = result['cursor_ticks'], result['end_ticks']
        result['peak_block_frames'] = block
        capacity = ceil(duration * self.rate) // block * block
        # PeaksBuffer multiplies its block count in signed 32 bits.
        capacity = ((capacity + (1 << 31)) & 0xffffffff) - (1 << 31)
        tick_rate = self.rate / TICKS_PER_SECOND
        period = 1.0 / tick_rate
        if stamp < round(self.origin + period) or stop >= round(self.origin + period * capacity):
            return result

        # PeaksBuffer subtracts the integer epoch before converting to double.
        first = max(ceil((stamp - self.origin) * tick_rate + 1), 0)
        last = min(floor((stop - self.origin) * tick_rate + 1), capacity - 1)
        bounds = [(0, 0)] * channels
        if first < last:
            start_block = first // block
            # GetMinMax seeds the first block and excludes the final crossed block.
            start_frame = start_block * block
            end_frame = max(start_block + 1, last // block) * block
            complete_frames = self.frames // block * block
            bounds = self.range_extrema(start_frame, end_frame, channels, [span.end for span in self.spans],
                                        written_end=complete_frames)
            result.update(start_frame=start_frame, end_frame=end_frame)
        result['channels'] = [pcm_level(low, high) for low, high in bounds]
        return result

    def level(self, seconds, channels, *, cursor_origin=None, analysis_duration_ticks=None):
        # OutputChannel.DoUpdate samples this many .NET ticks from the cursor.
        if cursor_origin is None:
            cursor_origin = self.origin
        stamp = cursor_origin + round(seconds * TICKS_PER_SECOND)
        stop = stamp + 6656
        result = dict(cursor_ticks=stamp, end_ticks=stop, start_frame=None, end_frame=None,
                      channels=[dict(minimum=None, maximum=None, peak_db=-64.0) for _ in range(channels)])
        lower_bound = self.origin
        if analysis_duration_ticks is not None:
            duration = analysis_duration_ticks * 1e-7
            block = analysis_peak_block_frames(duration)
            if block:
                return self.aggregate_level(result, duration, block, channels)
            # StaticArrayTree sets XMinimum at its first one-based sample.
            lower_bound = round(self.origin + 1.0 / (self.rate / TICKS_PER_SECOND))

        first, last = self.peak_indices(stamp, stop)
        first, last = max(first, 0), min(last, self.frames - 1)
        if lower_bound <= stamp and stop < self.audio_end_ticks() and first < last:
            bounds = self.tree_extrema(first, last, channels, [span.end for span in self.spans])
            result.update(start_frame=first, end_frame=last + 1,
                          channels=[pcm_level(low, high) for low, high in bounds])
        return result
