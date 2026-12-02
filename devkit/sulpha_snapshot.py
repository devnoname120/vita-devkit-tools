"""Read the SDK's serialized Sulpha context and trace-node snapshot records."""
from io import BytesIO


def snapshot_records(stream, header, profiles, *, include_records=False):
    from netfleece.netfleece import DNBinary, RecordStream

    class SnapshotRecordStream(RecordStream):
        def datetime(self):
            # DateTime stores its Kind in the high two bits. Older
            # PrimitiveStream implementations mask the low bits instead.
            return self.uint64()

    offset, size = header['SnapshotOffset'], header['SnapshotSize']
    if not size:
        return
    minimum = header['EventOffsetsTableOffset'] + 16 * header['EventOffsetsCount']
    if not minimum <= offset < offset + size <= header['AgentOffset']:
        raise ValueError('Invalid Sulpha snapshot extent')
    stream.seek(offset)
    snapshot = BytesIO(stream.read(size))

    def parse():
        decoder = DNBinary(snapshot, expand=True)
        decoder.f = SnapshotRecordStream(snapshot, expand=True)
        decoder.parse()
        decoder.backfill()
        return decoder.crunch()

    root = parse()
    if root.get('<Version>k__BackingField') != '1.0.1':
        raise ValueError('Unsupported Sulpha context snapshot version')
    mask = (1 << 62) - 1
    stamp = root['<Timestamp>k__BackingField'] & mask
    remaining = root['m_nodeCount']
    parents = [(0, remaining)]
    seen = set()
    while parents:
        parent, count = parents[-1]
        if count == 0:
            parents.pop()
            continue
        if count < 0 or snapshot.tell() >= size:
            raise ValueError('Invalid Sulpha snapshot node count')
        parents[-1] = parent, count - 1
        item = parse()
        if item.get('<Version>k__BackingField') != '1.0.2':
            raise ValueError('Unsupported Sulpha trace-node snapshot version')
        node = item['<ObjectId>k__BackingField']
        if node in seen:
            raise ValueError('Duplicate node in Sulpha snapshot')
        seen.add(node)
        parents.append((node, item['<ChildCount>k__BackingField']))
        created_data = item['<Timestamp>k__BackingField']
        destroyed_data = item['<DestructionTime>k__BackingField']
        created, destroyed = created_data & mask, destroyed_data & mask
        if not created <= stamp <= destroyed:
            continue
        agent_id, event_id = item['<AgentId>k__BackingField'], item['<EventId>k__BackingField']
        agent = profiles.get(agent_id, {})
        schema = agent.get('events', {}).get(event_id)
        if schema is None or not schema['node_type']:
            raise ValueError(f'Sulpha snapshot has no node schema for {agent_id}:{event_id}')
        props = []
        for pair in item['<PropertyValues>k__BackingField'].get('KeyValuePairs', []):
            identifier, value = pair['key'], pair['value']
            prop = schema['properties'][identifier]
            if prop['type'] == 254:
                value = bytes(value)
            props.append(dict(id=identifier, name=prop['name'], value=value))
        row = dict(kind='snapshot', agent_id=agent_id, agent=agent['name'], event_id=event_id, event=schema['name'],
                   node_state=0, node=node, parent=parent, timestamp=stamp, dotnet_time=stamp, properties=props,
                   creation_ticks=created, destruction_ticks=destroyed,
                   snapshot_name=item.get('<Name>k__BackingField', schema['name']))
        if include_records:
            # NRBF stores CLR dateData (wall ticks and kind), not ToBinary.
            row.update(creation_date_data=created_data, destruction_date_data=destroyed_data)
        yield row
    if snapshot.tell() != size:
        raise ValueError('Trailing bytes in Sulpha snapshot')
