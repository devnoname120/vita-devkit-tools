"""Loss-aware decoding of native Performance Analyzer packets.

Layouts verified in PSP2Razor 3.60.0.5 with IDA:
  101BC930: bookmark timestamp, master, channel, FIFO and value;
  101BCC30: counted GPU samples (0x61), five then eight u16 counters;
  101BCD90: sampled GPU records (0x60), two then four u32 words.

This layer preserves hardware counters and native bookmarks. Interpretation of
their selections and payloads belongs to the metric and correlation layers.
"""
import struct


BLOCK_BYTES = 128
TIMESTAMP_MASK = (1 << 48) - 1


class PacketDecoder:
    """Decode sequential PA blocks, keeping incomplete packets across reads.

    A loss boundary invalidates every partial packet. A sequence number is a
    u16 and wraps normally. Segment changes are explicit boundaries, even when
    the next sequence happens to be contiguous.
    """

    def __init__(self, selects_a, selects_b):
        if len(selects_a) != 4 or len(selects_b) != 4:
            raise ValueError('PA counter selections require four GPU cores')
        if any(not 0 <= value <= 0xffffffff for value in (*selects_a, *selects_b)):
            raise ValueError('PA counter selection exceeds 32 bits')
        self.selections = [
            [(bank, bit) for bank, mask in enumerate((a, b))
             for bit in range(32) if mask & (1 << bit)]
            for a, b in zip(selects_a, selects_b)]
        self.counter_count = sum(map(len, self.selections))
        self.layout = [(core, bank, bit) for core, selections in enumerate(self.selections)
                       for bank, bit in selections]
        self.sequence = None
        self.segment = None
        self.partial = {}

    def _gap(self, reason, **fields):
        self.partial.clear()
        return dict(kind='gap', reason=reason, segment=self.segment, **fields)

    def feed(self, data, segment=0):
        """Yield records from complete blocks; reject truncated block input."""
        if len(data) % BLOCK_BYTES:
            raise ValueError('PA data ends within a 128-byte block')
        if self.segment is not None and segment != self.segment:
            yield self._gap('segment_change', next_segment=segment)
            self.sequence = None
        self.segment = segment
        for offset in range(0, len(data), BLOCK_BYTES):
            sequence, *tags = struct.unpack_from('<8H', data, offset)
            if self.sequence is not None:
                missing = (sequence - self.sequence - 1) & 0xffff
                if missing:
                    yield self._gap('block_sequence', sequence=sequence,
                                    previous_sequence=self.sequence, missing_blocks=missing)
            self.sequence = sequence
            for slot, tag in enumerate(tags):
                packet_type, index = (tag >> 8) & 0x7f, tag & 0xff
                payload = bytes(data[offset + 16 + slot * 16:offset + 32 + slot * 16])
                location = dict(segment=segment, sequence=sequence, slot=slot)
                if tag & 0x8000:
                    yield self._gap('packet_overflow', sequence=sequence, slot=slot,
                                    packet_type=packet_type, raw=payload.hex())
                    continue
                if packet_type == 0:
                    continue
                if packet_type == 0x7f:
                    ticks = int.from_bytes(payload[:6], 'little')
                    yield dict(kind='bookmark', ticks=ticks, master=payload[10] & 0x3f,
                               channel=payload[11] & 0xf, fifo=(payload[11] >> 4) & 1,
                               value=struct.unpack_from('<I', payload, 12)[0],
                               raw=payload.hex(), **location)
                    continue
                if packet_type not in (0x60, 0x61):
                    yield dict(kind='unknown', packet_type=packet_type, index=index,
                               raw=payload.hex(), **location)
                    continue
                width = 2 if packet_type == 0x61 else 4
                required = self.counter_count if width == 2 else 8
                if index == 0:
                    if packet_type in self.partial:
                        yield self._gap('unfinished_packet', sequence=sequence, slot=slot,
                                        packet_type=packet_type)
                    ticks = int.from_bytes(payload[:6], 'little')
                    values = list(struct.unpack_from('<5H' if width == 2 else '<2I',
                                                     payload, 6 if width == 2 else 8))
                    self.partial[packet_type] = dict(ticks=ticks, values=values,
                                                     next_index=1, **location)
                else:
                    current = self.partial.get(packet_type)
                    if current is None or index != current['next_index']:
                        yield self._gap('packet_continuation', sequence=sequence, slot=slot,
                                        packet_type=packet_type, index=index)
                        continue
                    current['values'].extend(struct.unpack('<8H' if width == 2 else '<4I', payload))
                    current['next_index'] += 1
                current = self.partial[packet_type]
                if len(current['values']) >= required:
                    del self.partial[packet_type]
                    values = current.pop('values')[:required]
                    current.pop('next_index')
                    if width == 2:
                        yield dict(kind='counter_sample', values=values, **current)
                    else:
                        yield dict(kind='gpu_sampled', words=values, **current)

    def finish(self):
        """Return explicit incomplete-packet records at the end of a capture."""
        records = [dict(kind='gap', reason='capture_end', packet_type=kind,
                        expected_index=packet['next_index'], segment=self.segment)
                   for kind, packet in self.partial.items()]
        self.partial.clear()
        return records
