"""Project one managed cold launch from native power and LOADP events."""

from contextlib import closing
from ipaddress import ip_address
import json
from os import fstat
from pathlib import Path
from secrets import token_hex
import sys
import time

from devkit_console import NODE_PC, POWER_CODES
from tm_network import POWER_COMPLETE, POWER_FAILED, POWER_PROGRESS, POWER_STARTED


def load_events(file):
    for line in file:
        yield json.loads(line)


class LoadingProjection:
    def __init__(self, publish):
        self.publish = publish
        self.percent = -1

    def add(self, phase, percent, **fields):
        if percent > self.percent:
            self.percent = percent
            self.publish(dict(phase=phase, percent=percent, **fields))

    def power(self, native):
        self.add('power_progress', min(native, 100) // 2, native_percent=native)

    def title(self, event):
        fields = {key: event[key] for key in ('phase', 'percent', 'native_percent') if key in event}
        self.add(**fields)


class BootProgress:
    def __init__(self):
        self.subject = None
        self.terminal = None
        self.observed_percent = False

    def observe(self, event):
        subject, phase = event['subject'], event['phase']
        if self.terminal is not None or subject not in (0, 1):
            return None
        if self.subject is None and phase == POWER_STARTED:
            self.subject = subject
        if subject != self.subject:
            return None
        if phase == POWER_PROGRESS:
            percent = event.get('percent')
            if type(percent) is not int or not 0 <= percent <= 255:
                raise ValueError('Invalid native cold-start percentage')
            self.observed_percent = True
            return percent
        if phase in (POWER_COMPLETE, POWER_FAILED):
            self.terminal = phase
        return None

    def validate(self):
        if self.terminal == POWER_FAILED:
            raise ValueError('The observed cold-start request failed')
        if self.terminal != POWER_COMPLETE:
            raise ValueError('No completed cold start for the selected relay session and request')
        # A completed standby resume can omit intermediate percentages.
        if self.subject == 0 and not self.observed_percent:
            raise ValueError('The selected relay session recorded no cold-start percentages')


def project_cold_loading(power, loading, *, unit, peer, tag, operation):
    """Join the accepted power request and title operation without mixing sessions."""
    result = []
    projection = LoadingProjection(result.append)
    projection.add('start', 0)
    projection.add('power_acknowledged', 2)
    boot = BootProgress()
    for event in power:
        if (event.get('kind') != 'target_power_progress' or event.get('unit') != unit
                or event.get('request_peer') != peer or event.get('request_tag') != tag
                or event.get('command') != POWER_CODES['on'] or event.get('subject') not in (0, 1)):
            continue
        native = boot.observe(event)
        if native is not None:
            projection.power(native)
        if boot.terminal is not None:
            break
    boot.validate()

    rows = [event for event in loading if event.get('kind') == 'target_operation_sdk_progress'
            and event.get('id') == operation]
    if (len(rows) < 3 or rows[0].get('phase') != 'start' or rows[0].get('percent') != 0
            or rows[1].get('phase') != 'target_ready' or rows[1].get('percent') != 50
            or rows[-1].get('percent') != 100):
        raise ValueError('No complete managed host0 load progress for this operation')

    common = {key: rows[0][key] for key in ('kind', 'queue', 'id', 'operation', 'task', 'request_id', 'path')}
    common.update(unit=unit, power_request_tag=tag, power_request_peer=peer, power_subject=boot.subject)
    for row in rows[1:]:
        projection.title(row)
    return [dict(common, **row) for row in result]


class ColdLoadingReport:
    """Project the power wait from its initiating TCP link or local relay journal."""

    def __init__(self, source, output, *, live_path=None):
        self.source, self.output = source, output
        self.tcp = source == Path('-')
        self.notices = []
        self.power = None
        self.operation = None
        self.live_path = live_path
        self.live_file = None
        self.live_tag = None
        self.live_ready = False

    def start(self, link, unit):
        if self.output.exists():
            raise FileExistsError(self.output)
        self.unit = unit
        self.peer = list(link.socket.getsockname()[:2])
        if self.tcp:
            if not link.connected or link.unit != unit:
                raise ValueError('The TCP loading reporter needs the connected DevKit unit')
            if self.live_path is not None:
                if self.live_path.resolve() == self.output.resolve():
                    raise ValueError('Use separate output paths for live and completed Loading progress')
                self.live_file = self.live_path.open('x', encoding='utf-8', buffering=1)
                self.loading_id = token_hex(8)
                self.live_boot = BootProgress()
                self.live_projection = LoadingProjection(self.publish_live)
                self.title_offset = 0
                self.title_metadata = {}
                self.live_projection.add('start', 0)
            return
        if not ip_address(link.socket.getpeername()[0]).is_loopback:
            raise ValueError('Cold loading progress requires a local loopback relay')
        if not self.source.is_file():
            raise ValueError('Cold loading progress requires the running relay JSONL file')
        with self.source.open('rb') as file:
            stat = fstat(file.fileno())
            self.source_id = stat.st_dev, stat.st_ino
            self.offset = file.seek(0, 2)

    def power_notice(self, unit, destination, payload):
        # The relay selects the recipient using its unit association. The byte
        # at offset 7 contains the percentage and does not identify the unit.
        if (unit != self.unit or destination not in (0, NODE_PC) or len(payload) != 8
                or payload[:4] != b'\x02\x04\0\0'):
            return
        subject, phase = payload[4:6]
        row = dict(subject=subject, phase=phase, detail=payload[6])
        if phase == POWER_PROGRESS:
            row['percent'] = payload[7]
        self.notices.append(row)
        if self.live_file is not None and self.live_tag is not None:
            native = self.live_boot.observe(row)
            if native is not None:
                self.live_projection.power(native)

    def acknowledge_power(self, mode, tag):
        if self.live_file is not None and mode == POWER_CODES['on']:
            self.live_tag = tag
            self.live_projection.add('power_acknowledged', 2)

    def power_request(self, mode, tag):
        self.power = mode, tag
        if self.live_file is not None and self.live_tag is not None:
            try:
                self.live_boot.validate()
            except ValueError as error:
                self.live_error(error)
            else:
                self.live_ready = True
                self.live_projection.add('target_ready', 50)

    def read_title_events(self):
        if self.live_file is None or not self.live_ready or self.operation is None:
            return
        try:
            with self.title_events.open('rb') as file:
                file.seek(self.title_offset)
                for line in file:
                    if not line.endswith(b'\n'):
                        break
                    self.title_offset += len(line)
                    event = json.loads(line)
                    if event.get('kind') == 'target_operation_sdk_progress' and event.get('id') == self.operation:
                        self.title_metadata = {key: event[key] for key in ('id', 'operation', 'path')}
                        self.live_projection.title(event)
        except (OSError, ValueError) as error:
            self.live_error(error)

    def publish_live(self, row):
        if self.live_file is None:
            return
        common = dict(kind='target_operation_sdk_progress', queue='title', task='Loading', request_id=0,
                      loading_id=self.loading_id, unit=self.unit, power_request_peer=self.peer,
                      time_monotonic_ns=time.monotonic_ns())
        if self.live_tag is not None:
            common['power_request_tag'] = self.live_tag
        if self.live_boot.subject is not None:
            common['power_subject'] = self.live_boot.subject
        try:
            self.live_file.write(json.dumps(dict(common, **self.title_metadata, **row), separators=(',', ':')) + '\n')
        except OSError as error:
            self.live_error(error)

    def live_error(self, error):
        print(f'Cannot write live Loading progress: {error}', file=sys.stderr)
        self.close_live()

    def close_live(self):
        if self.live_file is not None:
            file, self.live_file = self.live_file, None
            try:
                file.close()
            except OSError as error:
                print(f'Cannot close live Loading progress: {error}', file=sys.stderr)

    def power_events(self):
        if self.tcp:
            mode, tag = self.power
            for row in self.notices:
                yield dict(row, kind='target_power_progress', unit=self.unit, request_peer=self.peer,
                           request_tag=tag, command=mode)
            return
        with self.source.open('rb') as power:
            stat = fstat(power.fileno())
            if (stat.st_dev, stat.st_ino) != self.source_id or stat.st_size < self.offset:
                raise ValueError('The relay progress log changed during the launch')
            power.seek(self.offset)
            yield from load_events(power)

    def write(self):
        if self.power is None or self.power[0] != POWER_CODES['on']:
            raise ValueError('Cold loading progress requires native power-on from off or standby')
        with self.title_events.open('rb') as loading, closing(self.power_events()) as power:
            rows = project_cold_loading(power, load_events(loading), unit=self.unit,
                                        peer=self.peer, tag=self.power[1], operation=self.operation)
        with self.output.open('x', encoding='utf-8') as out:
            for row in rows:
                out.write(json.dumps(row, separators=(',', ':')) + '\n')
