"""Translate DateTime timestamps for the stock Sulpha time-range reader."""
from datetime import datetime, timedelta, timezone
from importlib import resources
import io
import os
from pathlib import Path
import struct
from zoneinfo import TZPATH, ZoneInfo


TICKS_PER_SECOND = 10_000_000
TICKS_PER_DAY = 86400 * TICKS_PER_SECOND
TICKS_CEILING = 1 << 62
LOCAL_KIND = 1 << 63
DATETIME_MAX_TICKS = 3155378975999999999
EPOCH = datetime(1, 1, 1)
UNIX_EPOCH_TICKS = 621355968000000000


def signed_binary(binary):
    return (binary & (LOCAL_KIND - 1)) - LOCAL_KIND if binary & LOCAL_KIND else binary


def last_tzif_transition(stream):
    stream.seek(0)
    header = stream.read(44)
    utc, standard, leaps, times, types, names = struct.unpack_from('>6I', header, 20)
    width = 4
    if header[4]:
        # Version 2 and later put their 64-bit transition table after the
        # legacy 32-bit block and a second header.
        stream.seek(utc + standard + leaps * 8 + times * 5 + types * 6 + names, 1)
        times, = struct.unpack_from('>I', stream.read(44), 32)
        width = 8
    if not times:
        return None
    stream.seek((times - 1) * width, 1)
    seconds = int.from_bytes(stream.read(width), 'big', signed=True)
    return UNIX_EPOCH_TICKS + seconds * TICKS_PER_SECOND


def local_timezone():
    name = os.environ.get('TZ', '/etc/localtime').removeprefix(':')
    zone_dir = os.environ.get('TZDIR')
    roots = (zone_dir,) if zone_dir else TZPATH
    paths = (Path(name),) if name.startswith('/') else (Path(root) / name for root in roots if name)
    for path in paths:
        try:
            with path.open('rb') as stream:
                zone = ZoneInfo.from_file(stream, key=name)
                return zone, last_tzif_transition(stream)
        except (OSError, ValueError):
            continue
    if name and not name.startswith('/'):
        try:
            raw = resources.files('tzdata.zoneinfo').joinpath(*name.split('/')).read_bytes()
            stream = io.BytesIO(raw)
            zone = ZoneInfo.from_file(stream, key=name)
            last = last_tzif_transition(stream)
            if last is not None:
                # PyPI tzdata ships slim TZif whose explicit table stops before 2038;
                # match fat TZif / .NET Windows adjustment-rule boundary through 2038.
                last = max(last, UNIX_EPOCH_TICKS + 0x7fffffff * TICKS_PER_SECOND)
            return zone, last
        except (ImportError, OSError, ValueError):
            pass
    return timezone.utc, None


def clock_date(ticks):
    return EPOCH + timedelta(microseconds=ticks // 10)


class StockDateTime:
    def __init__(self):
        self._zone = None

    @property
    def zone(self):
        if self._zone is None:
            self._zone, self._last_transition = local_timezone()
            current = datetime.now(self._zone)
            self._base_offset = int((current.utcoffset() - (current.dst() or timedelta(0))).total_seconds())
        return self._zone

    def offset_ticks(self, local):
        seconds = int(local.utcoffset().total_seconds())
        # TimeZoneInfo stores historical adjustments from the base in whole minutes.
        adjustment = int((seconds - self._base_offset) / 60) * 60
        return (self._base_offset + adjustment) * TICKS_PER_SECOND

    def folds(self, ticks):
        first = clock_date(ticks).replace(tzinfo=self.zone, fold=0)
        return first, first.replace(fold=1)

    def overlap_folds(self, ticks, folds):
        # TimeZoneInfo's TZif adjustment ends on the final tick before its
        # transition. The ambiguous wall-time interval is one tick earlier
        # than ZoneInfo's overlap. Future POSIX rules use the normal boundary.
        if (self._last_transition is not None and ticks % TICKS_PER_SECOND == TICKS_PER_SECOND - 1
                and ticks - self.offset_ticks(folds[0]) < self._last_transition):
            return self.folds(min(ticks + 1, DATETIME_MAX_TICKS))
        return folds

    def wall_offset(self, ticks, daylight_fold):
        first, second = self.folds(ticks)
        overlap_first, overlap_second = self.overlap_folds(ticks, (first, second))
        if overlap_first.utcoffset() > overlap_second.utcoffset():
            chosen = overlap_first if bool(overlap_first.dst()) == daylight_fold else overlap_second
        elif first.utcoffset() == second.utcoffset():
            return self.offset_ticks(first)
        else:
            # A missing spring-forward time uses standard time. The last
            # tick of a ZoneInfo overlap still uses the daylight offset.
            prefer_daylight = first.utcoffset() > second.utcoffset()
            chosen = first if bool(first.dst()) == prefer_daylight else second
        return self.offset_ticks(chosen)

    def decode(self, binary, *, track_fold=True):
        ticks = binary & (TICKS_CEILING - 1)
        daylight_fold = False
        if binary & LOCAL_KIND:
            if ticks > TICKS_CEILING - TICKS_PER_DAY:
                ticks -= TICKS_CEILING
            if not 0 <= ticks <= DATETIME_MAX_TICKS:
                offset = self.wall_offset(max(0, min(ticks, DATETIME_MAX_TICKS)), False)
            else:
                try:
                    local = clock_date(ticks).replace(tzinfo=timezone.utc).astimezone(self.zone)
                except OverflowError:
                    edge = max(TICKS_PER_DAY, min(ticks, DATETIME_MAX_TICKS - TICKS_PER_DAY))
                    local = clock_date(edge).replace(tzinfo=timezone.utc).astimezone(self.zone)
                offset = self.offset_ticks(local)
                if track_fold and local.dst() and 0 <= ticks + offset <= DATETIME_MAX_TICKS:
                    wall = ticks + offset
                    first, second = self.overlap_folds(wall, self.folds(wall))
                    daylight_fold = first.utcoffset() > second.utcoffset()
            ticks += offset
            if ticks < 0:
                ticks += TICKS_PER_DAY
        if not 0 <= ticks <= DATETIME_MAX_TICKS:
            raise ValueError('Invalid .NET DateTime in Sulpha event range')
        return ticks, daylight_fold

    def ticks(self, binary):
        return self.decode(binary, track_fold=False)[0]

    def encode(self, ticks, origin, daylight_fold):
        if not 0 <= ticks <= DATETIME_MAX_TICKS:
            raise ValueError('The stock event range exceeds the .NET DateTime limit')
        if origin & LOCAL_KIND:
            stored = ticks - self.wall_offset(ticks, daylight_fold)
            return (stored & (TICKS_CEILING - 1)) - LOCAL_KIND
        return ticks | (origin & TICKS_CEILING)
