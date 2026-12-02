"""Pure-Python MS-NRBF (BinaryFormatter) reader for saved .sulpha datastores.

Parses data records only without instantiating CLR objects, and stops right
after MessageEnd (0x0b) so callers can read concatenated NRBF streams or check
the stream position after a header.
"""
from dataclasses import dataclass
import struct


# RecordTypeEnumeration (MS-NRBF 2.1.2.1)
REC_HEADER = 0
REC_CLASS_WITH_ID = 1
REC_SYSTEM_CLASS_MEMBERS_TYPES = 4
REC_CLASS_MEMBERS_TYPES = 5
REC_BINARY_OBJECT_STRING = 6
REC_BINARY_ARRAY = 7
REC_MEMBER_PRIMITIVE_TYPED = 8
REC_MEMBER_REFERENCE = 9
REC_OBJECT_NULL = 10
REC_MESSAGE_END = 11
REC_BINARY_LIBRARY = 12
REC_OBJECT_NULL_MULTIPLE_256 = 13
REC_OBJECT_NULL_MULTIPLE = 14
REC_ARRAY_SINGLE_PRIMITIVE = 15
REC_ARRAY_SINGLE_OBJECT = 16
REC_ARRAY_SINGLE_STRING = 17

# BinaryTypeEnumeration (MS-NRBF 2.1.2.2)
BT_PRIMITIVE = 0
BT_STRING = 1
BT_OBJECT = 2
BT_SYSTEM_CLASS = 3
BT_CLASS = 4
BT_OBJECT_ARRAY = 5
BT_STRING_ARRAY = 6
BT_PRIMITIVE_ARRAY = 7

# PrimitiveTypeEnumeration (MS-NRBF 2.1.2.3)
PRIM_BOOL = 1
PRIM_BYTE = 2
PRIM_CHAR = 3
PRIM_DECIMAL = 5
PRIM_DOUBLE = 6
PRIM_INT16 = 7
PRIM_INT32 = 8
PRIM_INT64 = 9
PRIM_SBYTE = 10
PRIM_SINGLE = 11
PRIM_TIMESPAN = 12
PRIM_DATETIME = 13
PRIM_UINT16 = 14
PRIM_UINT32 = 15
PRIM_UINT64 = 16
PRIM_NULL = 17
PRIM_STRING = 18

PRIMITIVE_STRUCTS = {
    PRIM_BOOL: struct.Struct('<?'),
    PRIM_BYTE: struct.Struct('<B'),
    PRIM_DOUBLE: struct.Struct('<d'),
    PRIM_INT16: struct.Struct('<h'),
    PRIM_INT32: struct.Struct('<i'),
    PRIM_INT64: struct.Struct('<q'),
    PRIM_SBYTE: struct.Struct('<b'),
    PRIM_SINGLE: struct.Struct('<f'),
    PRIM_TIMESPAN: struct.Struct('<q'),
    # Preserve raw 64-bit CLR dateData (ticks in low 62 bits, DateTimeKind in high 2 bits).
    PRIM_DATETIME: struct.Struct('<Q'),
    PRIM_UINT16: struct.Struct('<H'),
    PRIM_UINT32: struct.Struct('<I'),
    PRIM_UINT64: struct.Struct('<Q'),
}

HEADER_STRUCT = struct.Struct('<iiii')
INT32_STRUCT = struct.Struct('<i')
CLASS_WITH_ID_STRUCT = struct.Struct('<ii')
MAX_NESTING = 128


@dataclass(frozen=True)
class _Ref:
    object_id: int


@dataclass(frozen=True)
class _ClassSchema:
    name: str
    member_names: tuple
    member_types: tuple  # tuple of (binary_type, additional_info)


class _NrbfReader:
    def __init__(self, stream):
        self.stream = stream
        self.objects = {}
        self.metadata = {}
        self.libraries = {}
        self.depth = 0

    def read_exact(self, size):
        if size < 0:
            raise ValueError(f'Negative MS-NRBF read size: {size}')
        data = self.stream.read(size)
        if len(data) != size:
            raise ValueError(f'Unexpected EOF in MS-NRBF stream (expected {size} bytes, got {len(data)})')
        return data

    def read_byte(self):
        return self.read_exact(1)[0]

    def read_int32(self):
        return INT32_STRUCT.unpack(self.read_exact(4))[0]

    def read_7bit_int(self):
        value = 0
        shift = 0
        for _ in range(5):
            byte = self.read_byte()
            value |= (byte & 0x7f) << shift
            if not (byte & 0x80):
                return value
            shift += 7
        raise ValueError('Malformed 7-bit length prefix in MS-NRBF string')

    def read_string(self):
        length = self.read_7bit_int()
        return self.read_exact(length).decode('utf-8')

    def read_utf8_char(self):
        first = self.read_byte()
        if first < 0x80:
            raw = bytes((first,))
        elif first < 0xe0:
            raw = bytes((first,)) + self.read_exact(1)
        elif first < 0xf0:
            raw = bytes((first,)) + self.read_exact(2)
        elif first < 0xf8:
            raw = bytes((first,)) + self.read_exact(3)
        else:
            raise ValueError(f'Invalid UTF-8 lead byte 0x{first:02x} in MS-NRBF Char')
        return raw.decode('utf-8')

    def read_primitive(self, prim_type):
        fmt = PRIMITIVE_STRUCTS.get(prim_type)
        if fmt is not None:
            return fmt.unpack(self.read_exact(fmt.size))[0]
        if prim_type == PRIM_CHAR:
            return self.read_utf8_char()
        if prim_type in (PRIM_DECIMAL, PRIM_STRING):
            return self.read_string()
        if prim_type == PRIM_NULL:
            return None
        raise ValueError(f'Unsupported MS-NRBF primitive type {prim_type}')

    def read_additional_info(self, binary_type):
        if binary_type in (BT_PRIMITIVE, BT_PRIMITIVE_ARRAY):
            return self.read_byte()
        if binary_type == BT_SYSTEM_CLASS:
            return self.read_string()
        if binary_type == BT_CLASS:
            name = self.read_string()
            library_id = self.read_int32()
            return name, library_id
        if binary_type in (BT_STRING, BT_OBJECT, BT_OBJECT_ARRAY, BT_STRING_ARRAY):
            return None
        raise ValueError(f'Unsupported MS-NRBF binary type {binary_type}')

    def read_class_schema(self, *, has_library):
        object_id = self.read_int32()
        name = self.read_string()
        member_count = self.read_int32()
        if member_count < 0:
            raise ValueError(f'Negative MS-NRBF member count {member_count}')
        member_names = tuple(self.read_string() for _ in range(member_count))
        binary_types = tuple(self.read_exact(member_count))
        member_types = tuple((btype, self.read_additional_info(btype)) for btype in binary_types)
        if has_library:
            self.read_int32()  # library_id
        schema = _ClassSchema(name, member_names, member_types)
        self.metadata[object_id] = schema
        return object_id, schema

    def read_class_values(self, object_id, schema):
        values = {}
        self.objects[object_id] = values
        for member_name, (btype, info) in zip(schema.member_names, schema.member_types):
            if btype == BT_PRIMITIVE:
                values[member_name] = self.read_primitive(info)
            else:
                values[member_name] = self.read_nested_value()
        return values

    def read_nested_value(self):
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise ValueError('MS-NRBF nesting limit exceeded')
        try:
            while True:
                rec_type = self.read_byte()
                if rec_type == REC_BINARY_LIBRARY:
                    self.read_library()
                    continue
                if rec_type == REC_OBJECT_NULL:
                    return None
                if rec_type == REC_MEMBER_REFERENCE:
                    return _Ref(self.read_int32())
                if rec_type == REC_MEMBER_PRIMITIVE_TYPED:
                    return self.read_primitive(self.read_byte())
                if rec_type == REC_BINARY_OBJECT_STRING:
                    _, text = self.read_object_string()
                    return text
                if rec_type in (REC_CLASS_WITH_ID, REC_SYSTEM_CLASS_MEMBERS_TYPES, REC_CLASS_MEMBERS_TYPES,
                                REC_BINARY_ARRAY, REC_ARRAY_SINGLE_PRIMITIVE, REC_ARRAY_SINGLE_OBJECT,
                                REC_ARRAY_SINGLE_STRING):
                    _, value = self.read_object_record(rec_type)
                    return value
                raise ValueError(f'Unexpected MS-NRBF nested record type {rec_type}')
        finally:
            self.depth -= 1

    def read_library(self):
        library_id = self.read_int32()
        library_name = self.read_string()
        self.libraries[library_id] = library_name
        return library_id, library_name

    def read_object_string(self):
        object_id = self.read_int32()
        text = self.read_string()
        self.objects[object_id] = text
        return object_id, text

    def read_array_items(self, total, btype, info):
        if btype == BT_PRIMITIVE:
            if info == PRIM_BYTE:
                return list(self.read_exact(total))
            return [self.read_primitive(info) for _ in range(total)]
        items = []
        while len(items) < total:
            rec_type = self.read_byte()
            if rec_type == REC_BINARY_LIBRARY:
                self.read_library()
                continue
            if rec_type == REC_OBJECT_NULL:
                items.append(None)
            elif rec_type == REC_OBJECT_NULL_MULTIPLE_256:
                count = self.read_byte()
                if len(items) + count > total:
                    raise ValueError('MS-NRBF null run exceeds array length')
                items.extend([None] * count)
            elif rec_type == REC_OBJECT_NULL_MULTIPLE:
                count = self.read_int32()
                if count < 0 or len(items) + count > total:
                    raise ValueError('MS-NRBF null run exceeds array length')
                items.extend([None] * count)
            elif rec_type == REC_MEMBER_REFERENCE:
                items.append(_Ref(self.read_int32()))
            elif rec_type == REC_MEMBER_PRIMITIVE_TYPED:
                items.append(self.read_primitive(self.read_byte()))
            elif rec_type == REC_BINARY_OBJECT_STRING:
                _, text = self.read_object_string()
                items.append(text)
            elif rec_type in (REC_CLASS_WITH_ID, REC_SYSTEM_CLASS_MEMBERS_TYPES, REC_CLASS_MEMBERS_TYPES,
                              REC_BINARY_ARRAY, REC_ARRAY_SINGLE_PRIMITIVE, REC_ARRAY_SINGLE_OBJECT,
                              REC_ARRAY_SINGLE_STRING):
                self.depth += 1
                if self.depth > MAX_NESTING:
                    raise ValueError('MS-NRBF nesting limit exceeded')
                try:
                    _, value = self.read_object_record(rec_type)
                finally:
                    self.depth -= 1
                items.append(value)
            else:
                raise ValueError(f'Unexpected MS-NRBF array item record type {rec_type}')
        return items

    @staticmethod
    def _reshape(items, lengths):
        if len(lengths) <= 1:
            return items
        stride = 1
        for dim in lengths[1:]:
            stride *= dim
        return [_NrbfReader._reshape(items[i * stride:(i + 1) * stride], lengths[1:])
                for i in range(lengths[0])]

    def read_binary_array(self):
        object_id = self.read_int32()
        array_type = self.read_byte()
        rank = self.read_int32()
        if rank <= 0:
            raise ValueError(f'Invalid MS-NRBF BinaryArray rank {rank}')
        lengths = [self.read_int32() for _ in range(rank)]
        if any(length < 0 for length in lengths):
            raise ValueError(f'Negative MS-NRBF BinaryArray length in {lengths}')
        if array_type in (3, 4, 5):  # SingleOffset, JaggedOffset, RectangularOffset
            for _ in range(rank):
                self.read_int32()
        elif array_type not in (0, 1, 2):
            raise ValueError(f'Unsupported MS-NRBF BinaryArrayType {array_type}')
        btype = self.read_byte()
        info = self.read_additional_info(btype)
        total = 1
        for length in lengths:
            total *= length
        items = self.read_array_items(total, btype, info)
        if rank > 1:
            items = self._reshape(items, lengths)
        self.objects[object_id] = items
        return object_id, items

    def read_object_record(self, rec_type):
        if rec_type == REC_CLASS_WITH_ID:
            object_id, metadata_id = CLASS_WITH_ID_STRUCT.unpack(self.read_exact(8))
            schema = self.metadata.get(metadata_id)
            if schema is None:
                raise ValueError(f'Unknown MS-NRBF metadata id {metadata_id}')
            return object_id, self.read_class_values(object_id, schema)
        if rec_type == REC_SYSTEM_CLASS_MEMBERS_TYPES:
            object_id, schema = self.read_class_schema(has_library=False)
            return object_id, self.read_class_values(object_id, schema)
        if rec_type == REC_CLASS_MEMBERS_TYPES:
            object_id, schema = self.read_class_schema(has_library=True)
            return object_id, self.read_class_values(object_id, schema)
        if rec_type == REC_BINARY_ARRAY:
            return self.read_binary_array()
        if rec_type == REC_ARRAY_SINGLE_PRIMITIVE:
            object_id = self.read_int32()
            length = self.read_int32()
            if length < 0:
                raise ValueError(f'Negative MS-NRBF ArraySinglePrimitive length {length}')
            prim_type = self.read_byte()
            items = self.read_array_items(length, BT_PRIMITIVE, prim_type)
            self.objects[object_id] = items
            return object_id, items
        if rec_type == REC_ARRAY_SINGLE_OBJECT:
            object_id = self.read_int32()
            length = self.read_int32()
            if length < 0:
                raise ValueError(f'Negative MS-NRBF ArraySingleObject length {length}')
            items = self.read_array_items(length, BT_OBJECT, None)
            self.objects[object_id] = items
            return object_id, items
        if rec_type == REC_ARRAY_SINGLE_STRING:
            object_id = self.read_int32()
            length = self.read_int32()
            if length < 0:
                raise ValueError(f'Negative MS-NRBF ArraySingleString length {length}')
            items = self.read_array_items(length, BT_STRING, None)
            self.objects[object_id] = items
            return object_id, items
        raise ValueError(f'Unsupported MS-NRBF record type {rec_type}')

    def _resolve_refs(self, root):
        visited = set()
        stack = [root]
        while stack:
            current = stack.pop()
            ident = id(current)
            if ident in visited:
                continue
            if isinstance(current, dict):
                visited.add(ident)
                for key, value in list(current.items()):
                    if isinstance(value, _Ref):
                        if value.object_id not in self.objects:
                            raise ValueError(f'Unresolved MS-NRBF MemberReference {value.object_id}')
                        value = self.objects[value.object_id]
                        current[key] = value
                    if isinstance(value, (dict, list)):
                        stack.append(value)
            elif isinstance(current, list):
                visited.add(ident)
                for index, value in enumerate(current):
                    if isinstance(value, _Ref):
                        if value.object_id not in self.objects:
                            raise ValueError(f'Unresolved MS-NRBF MemberReference {value.object_id}')
                        value = self.objects[value.object_id]
                        current[index] = value
                    if isinstance(value, (dict, list)):
                        stack.append(value)

    def parse(self):
        first = self.read_byte()
        if first != REC_HEADER:
            raise ValueError(f'Expected MS-NRBF SerializedStreamHeader (0), got {first}')
        root_id, _header_id, major, minor = HEADER_STRUCT.unpack(self.read_exact(16))
        if (major, minor) != (1, 0):
            raise ValueError(f'Unsupported MS-NRBF version {major}.{minor}')
        first_object_id = None
        while True:
            rec_type = self.read_byte()
            if rec_type == REC_MESSAGE_END:
                break
            if rec_type == REC_BINARY_LIBRARY:
                self.read_library()
                continue
            if rec_type == REC_BINARY_OBJECT_STRING:
                object_id, _ = self.read_object_string()
            elif rec_type in (REC_CLASS_WITH_ID, REC_SYSTEM_CLASS_MEMBERS_TYPES, REC_CLASS_MEMBERS_TYPES,
                              REC_BINARY_ARRAY, REC_ARRAY_SINGLE_PRIMITIVE, REC_ARRAY_SINGLE_OBJECT,
                              REC_ARRAY_SINGLE_STRING):
                object_id, _ = self.read_object_record(rec_type)
            else:
                raise ValueError(f'Unsupported top-level MS-NRBF record type {rec_type}')
            if first_object_id is None:
                first_object_id = object_id
        target_id = root_id if root_id in self.objects else first_object_id
        if target_id not in self.objects:
            raise ValueError(f'MS-NRBF root object {root_id} not found')
        root = self.objects[target_id]
        self._resolve_refs(root)
        return root


def parse(stream):
    """Parse one MS-NRBF document from a binary stream, leaving it right after MessageEnd."""
    return _NrbfReader(stream).parse()
