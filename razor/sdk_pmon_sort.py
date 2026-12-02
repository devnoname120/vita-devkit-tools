"""Sort projected PMON report rows as the SDK's draw and shader lists do."""
from functools import cmp_to_key


def sort_pmon_rows(rows, key):
    """Match the SDK's initial-list sort, including its ordering of tied keys.

    the reference GPU analyzer 0x10208f50 sorts draw rows and 0x10209260 sorts shader
    rows with the same STL algorithm. The input order matters for ties.
    """
    entries = [(key(row), row) for row in rows]

    def swap(left, right):
        entries[left], entries[right] = entries[right], entries[left]

    def median(first, middle, last):
        if entries[middle][0] < entries[first][0]:
            swap(first, middle)
        if entries[last][0] < entries[middle][0]:
            swap(middle, last)
            if entries[middle][0] < entries[first][0]:
                swap(first, middle)

    def partition(first, end):
        middle = first + (end - first) // 2
        last = end - 1
        if last - first > 40:
            step = (end - first) // 8
            median(first, first + step, first + 2 * step)
            median(middle - step, middle, middle + step)
            median(last - 2 * step, last - step, last)
            median(first + step, middle, last - step)
        else:
            median(first, middle, last)
        left, right = middle, middle + 1
        while first < left and entries[left - 1][0] == entries[left][0]:
            left -= 1
        while right < end and entries[right][0] == entries[left][0]:
            right += 1
        scan_left, scan_right = left, right
        while True:
            while scan_right < end and entries[scan_right][0] >= entries[left][0]:
                if entries[scan_right][0] == entries[left][0]:
                    swap(right, scan_right)
                    right += 1
                scan_right += 1
            while first < scan_left and entries[scan_left - 1][0] <= entries[left][0]:
                scan_left -= 1
                if entries[scan_left][0] == entries[left][0]:
                    left -= 1
                    swap(left, scan_left)
            if scan_left == first and scan_right == end:
                return left, right
            if scan_left == first:
                if right != scan_right:
                    swap(left, right)
                swap(left, scan_right)
                left += 1
                right += 1
                scan_right += 1
            elif scan_right == end:
                scan_left -= 1
                left -= 1
                swap(scan_left, left)
                right -= 1
                swap(left, right)
            else:
                scan_left -= 1
                swap(scan_left, scan_right)
                scan_right += 1

    def heap_adjust(first, hole, length, item):
        top = hole
        child = 2 * hole + 2
        while child < length:
            if entries[first + child][0] < entries[first + child - 1][0]:
                child -= 1
            entries[first + hole] = entries[first + child]
            hole = child
            child = 2 * hole + 2
        if child == length:
            entries[first + hole] = entries[first + child - 1]
            hole = child - 1
        while hole > top:
            parent = (hole - 1) // 2
            if entries[first + parent][0] >= item[0]:
                break
            entries[first + hole] = entries[first + parent]
            hole = parent
        entries[first + hole] = item

    def sort_range(first, end, budget):
        while end - first > 32:
            if budget == 0:
                length = end - first
                for hole in range(length // 2 - 1, -1, -1):
                    heap_adjust(first, hole, length, entries[first + hole])
                for length in range(length - 1, 0, -1):
                    item = entries[first + length]
                    entries[first + length] = entries[first]
                    heap_adjust(first, 0, length, item)
                return
            left, right = partition(first, end)
            budget = budget // 2 + budget // 4
            if left - first < end - right:
                sort_range(first, left, budget)
                first = right
            else:
                sort_range(right, end, budget)
                end = left
        # Use the same insertion comparisons as the SDK. Scene timings can
        # tie between scenes whose draws still compare by duration internally.
        for i in range(first + 1, end):
            item = entries[i]
            if item[0] < entries[first][0]:
                entries[first + 1:i + 1] = entries[first:i]
                entries[first] = item
                continue
            destination = i
            while destination > first and item[0] < entries[destination - 1][0]:
                entries[destination] = entries[destination - 1]
                destination -= 1
            entries[destination] = item

    sort_range(0, len(entries), len(entries))
    rows[:] = [row for _, row in entries]


def sort_pmon_scene_draws(rows):
    """Apply the SDK's scene comparator to draws in submission order."""
    def compare(left, right):
        left_group, right_group = left['native_scene_group'], right['native_scene_group']
        if left_group is None and right_group is None:
            same_scene = left['scene'] == right['scene']
        else:
            same_scene = left_group == right_group
        field = 'duration_ticks' if same_scene else 'scene_duration_ticks'
        left_ticks, right_ticks = left[field] or 0, right[field] or 0
        return (left_ticks < right_ticks) - (left_ticks > right_ticks)

    # the reference GPU analyzer 0x10209090 uses no secondary comparison between
    # different scenes of equal duration.
    sort_pmon_rows(rows, cmp_to_key(compare))
