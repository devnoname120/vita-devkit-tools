"""Check SceLibc free-list membership from already captured chunk records."""
from bisect import bisect_right
import struct


BIN_COUNT = 32
SMALL_BIN_OFFSET = 36
TREE_BIN_OFFSET = 300


def size_class(extent):
    if extent < 256:
        return 'small', extent >> 3
    group = extent >> 8
    if group > 0xffff:
        return 'tree', 31
    level = group.bit_length() - 1
    return 'tree', (level << 1) | ((extent >> (level + 7)) & 1)


class BinCheck:
    def __init__(self, chunks, excluded, read):
        self.chunks = chunks
        self.excluded = excluded
        self.links = {}
        self.members = {}
        self.member_extents = {}
        self.anchors = {}
        self.findings = []
        self.complete = True
        for address, (size, in_use) in chunks.items():
            if in_use or address in excluded:
                continue
            if size < 16:
                self.record('membership', 'An ordinary free chunk has no complete list record', incomplete=True)
                continue
            # A tree chunk stores fd, bk, two children, parent and index.
            # Read these fields only from validated chunks in the linear walk.
            extent = 8 if size < 256 else 24
            fields = read(address + 8, extent)
            if fields is None or len(fields) != extent:
                self.record('capture', 'A free chunk record is absent from the snapshot', incomplete=True)
                continue
            self.links[address] = tuple(value for (value,) in struct.iter_unpack('<I', fields))

    def record(self, area, message, *, incomplete=False):
        issue = dict(area=area, message=message)
        if issue not in self.findings:
            self.findings.append(issue)
        self.complete &= not incomplete

    def entry(self, address, classification):
        area, _ = classification
        if address in self.members:
            self.record(area, 'A free-list traversal revisits a chunk', incomplete=True)
            return None
        links = self.links.get(address)
        if links is None:
            if self.chunks.get(address, (0, False))[1]:
                message = 'An allocated chunk appears in a free list'
            elif address in self.excluded:
                message = 'A reserved chunk appears in a free list'
            else:
                message = 'A free-list link does not name a captured ordinary free chunk'
            self.record(area, message, incomplete=True)
            return None
        self.members[address] = classification
        if size_class(self.chunks[address][0]) != classification:
            self.record(area, 'A listed chunk does not match its bin size class')
        return links

    def ring(self, first, anchor, classification, *, last=None, extent=None):
        area, _ = classification
        current, previous = first, anchor if last is not None else None
        while True:
            if current == anchor and previous is not None:
                if last is None:
                    last = self.links[anchor][1]
                if previous != last:
                    self.record(area, 'Free-list endpoints disagree')
                return
            links = self.entry(current, classification)
            if links is None:
                return
            if previous is not None and links[1] != previous:
                self.record(area, 'Adjacent free-list links are not reciprocal')
            if extent is not None and self.chunks[current][0] != extent:
                self.record(area, 'Members of a tree-bin list have different chunk sizes')
            if extent is not None and len(links) == 6:
                self.member_extents[current] = extent
                if links[5] != classification[1]:
                    self.record(area, 'A tree-bin chunk records a different bin index')
                if current != anchor and any(links[2:5]):
                    self.record(area, 'A same-size list member has nonzero tree links')
            current, previous = links[0], current

    def small_bins(self, raw, address, bitmap):
        for index in range(BIN_COUNT):
            offset = SMALL_BIN_OFFSET + 8 * index
            anchor = address + offset
            first, last = struct.unpack_from('<2I', raw, offset + 8)
            self.anchors[anchor] = first, last
            if bitmap & (1 << index):
                if first == anchor:
                    self.record('small', 'A marked small bin has no members')
                self.ring(first, anchor, ('small', index), last=last)

    def tree_bins(self, raw, address, bitmap):
        for index in range(BIN_COUNT):
            if not bitmap & (1 << index):
                continue
            offset = TREE_BIN_OFFSET + 4 * index
            root, = struct.unpack_from('<I', raw, offset)
            shift = 0 if index == BIN_COUNT - 1 else 25 - (index >> 1)
            sizes = set()
            pending = [(root, address + offset, 0, 0)]
            while pending:
                current, parent, depth, prefix = pending.pop()
                links = self.links.get(current)
                if links is None or current in self.members:
                    self.entry(current, ('tree', index))
                    continue
                if len(links) != 6:
                    self.record('tree', 'A tree node does not have a tree-sized record', incomplete=True)
                    continue
                extent = self.chunks[current][0]
                if extent in sizes:
                    self.record('tree', 'A chunk size has multiple tree representatives', incomplete=True)
                sizes.add(extent)
                if links[4] != parent:
                    self.record('tree', 'A tree node records a different parent address')
                key = (extent << shift) & 0xffffffff
                if key >> (32 - depth) != prefix:
                    self.record('tree', 'A tree node is outside the size prefix of its branch')
                self.ring(current, current, ('tree', index), extent=extent)
                if depth == 32 and any(links[2:4]):
                    self.record('tree', 'Tree depth exceeds the chunk-size key', incomplete=True)
                    continue
                pending.extend((links[slot + 2], current, depth + 1, (prefix << 1) | slot)
                               for slot in (1, 0) if links[slot + 2])

    def stock_first_errors(self, segments, adjacent_findings):
        if not self.complete:
            return None
        local = {}
        for row in adjacent_findings:
            local.setdefault(row['segment_address'] + row['offset'], row['message'])
        bases = sorted(row['address'] for row in segments)
        first = {}
        for address, (extent, in_use) in self.chunks.items():
            base = bases[bisect_right(bases, address) - 1]
            if base in first:
                continue
            listed = (self.members.get(address) == size_class(extent) and
                      (extent < 256 or self.member_extents.get(address) == extent))
            if not in_use and not listed and address not in self.excluded:
                message = 'An ordinary free chunk is missing from its size-class list'
            else:
                message = local.get(address)
                if not message and not in_use and extent >= 16 and address not in self.excluded:
                    fd, bk = self.links[address][:2]
                    forward = self.links.get(fd, self.anchors.get(fd))
                    backward = self.links.get(bk, self.anchors.get(bk))
                    if forward is None:
                        return None
                    if forward[1] != address:
                        message = 'Forward chunk has a different back link'
                    elif backward is None:
                        return None
                    elif backward[0] != address:
                        message = 'Back chunk has a different forward link'
            if message:
                first[base] = dict(segment_address=base, offset=address - base, message=message)
        return list(first.values())

    def report(self):
        if self.complete and any(address not in self.members for address in self.links):
            self.record('membership', 'An ordinary free chunk is missing from its lists')
        return dict(available=True, complete=self.complete, findings=self.findings,
                    small_chunks=sum(area == 'small' for area, _ in self.members.values()),
                    tree_chunks=sum(area == 'tree' for area, _ in self.members.values()))


def check_free_lists(raw, address, chunks, excluded, read, *, segments=(), adjacent_findings=()):
    check = BinCheck(chunks, excluded, read)
    smallmap, treemap = struct.unpack_from('<2I', raw)
    check.small_bins(raw, address, smallmap)
    check.tree_bins(raw, address, treemap)
    result = check.report()
    if segments:
        result['stock_first_errors'] = check.stock_first_errors(segments, adjacent_findings)
    return result
