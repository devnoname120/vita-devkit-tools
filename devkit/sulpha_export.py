"""Export the native Sulpha CSV plugin's event text."""
from datetime import datetime, timedelta
import math


TICKS_PER_SECOND = 10_000_000


def dotnet_ticks(value):
    return value & ((1 << 62) - 1)


def csv_timestamp(binary):
    seconds, fraction = divmod(dotnet_ticks(binary), TICKS_PER_SECOND)
    hours, seconds = divmod(seconds % 86400, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f'0:{hours:02d}:{minutes:02d}:{seconds:02d}.{fraction:07d}'


def csv_property(value, kind):
    if value is None:
        return ''
    if isinstance(value, bytes):
        # The SDK's analyzed event holds a lazy reader rather than the data.
        return 'SulphaTool.Data.LazySulphaEvent+ByteArrayReader'
    if kind == 255:
        seconds = dotnet_ticks(value) // TICKS_PER_SECOND
        date = datetime(1, 1, 1) + timedelta(seconds=seconds)
        hours = date.hour % 12 or 12
        meridiem = 'AM' if date.hour < 12 else 'PM'
        return f'{date.month}/{date.day}/{date.year:04d} {hours}:{date.minute:02d}:{date.second:02d} {meridiem}'
    if isinstance(value, float):
        if math.isnan(value):
            return 'NaN'
        if math.isinf(value):
            return '-Infinity' if value < 0 else 'Infinity'
        return format(value or 0.0, '.7G' if kind == 7 else '.15G')
    return str(value)


def write_csv(records, output):
    """Sulpha's exporter calls ToString() on each analyzed datastore event."""
    profiles = {}
    count = 0
    for row in records:
        if row['kind'] == 'profile':
            profiles[row['agent_id']] = row
            continue
        if row['kind'] != 'event':
            continue
        agent = profiles.get(row['agent_id'], {})
        event = agent.get('events', {}).get(row['event_id'])
        if event is None:
            raise ValueError(f"No Sulpha CSV profile for agent {row['agent_id']} event {row['event_id']}")
        native = 'dotnet_time' in row
        stamp = row['dotnet_time'] if native else (row['timestamp'] + 50) // 100
        fields = [csv_timestamp(stamp), event['name'], agent['name']]
        values = {prop['id']: prop['value'] for prop in row['properties']}
        for identifier, prop in sorted(event['properties'].items()):
            kind = prop['type']
            value = values.get(identifier)
            if not native and value is not None and kind == 255:
                value = (value + 50) // 100
            fields.append(f"{prop['name']}: {csv_property(value, kind)}")
        output.write(', '.join(fields) + ', \r\n')
        count += 1
    return count
