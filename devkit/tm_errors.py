"""Describe Target Manager HRESULTs using SDK enum names or a provided DLL."""
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import struct

from a9_sdk import RETURN, STACK, map_pe_image


SDK_SHA256 = '86d084cd74d3f17194c50c509f334a70a75113defe08f06d384eb491a8221928'
SERVER_SHA256 = 'a561b86e37ed56750cf3c28a7f2bc9273e10d6a0b56010d51602a43673cdb2e7'
SDK_VERSION = (3, 60, 0, 2)
SDK_REVISION = 18
SDK_FEATURE = 32
SDK_LOOKUP = {'english': 0x1800a8ff0, 'japanese': 0x1800abf80}
SDK_ASSIGN_LITERAL = (0x180014e70, 0x18005f5c0)


@lru_cache(maxsize=1)
def error_symbols():
    return json.loads(Path(__file__).with_name('tm_error_codes.json').read_text(encoding='utf-8'))


def read_sdk_image(path, expected_hash, name):
    data = Path(path).read_bytes()
    if sha256(data).hexdigest() != expected_hash:
        raise ValueError(f'Expected the audited {name} version 3.60.0.2')
    return data


def sdk_info(library, server=None, expected_revision=None):
    read_sdk_image(library, SDK_SHA256, 'psp2tmapi_x64.dll')
    report = dict(automation_version=SDK_VERSION, feature_number=SDK_FEATURE, compatibility_revision=SDK_REVISION)
    if server is not None:
        read_sdk_image(server, SERVER_SHA256, 'psp2tm.exe')
        report['server_version'] = SDK_VERSION
    if expected_revision is not None:
        if not 0 <= expected_revision < 1 << 32:
            raise ValueError('Expected an unsigned 32-bit SDK interface revision')
        result = (0x800402a0 if expected_revision < SDK_REVISION
                  else 0x800402a1 if expected_revision > SDK_REVISION else 0)
        report['compatibility_check'] = dict(expected=expected_revision, compatible=result == 0,
                                             **error_description(result))
    return report


class SDKErrorDescriptions:
    def __init__(self, path, language='english'):
        image = read_sdk_image(path, SDK_SHA256, 'psp2tmapi_x64.dll')
        try:
            from unicorn import Uc, UcError, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
            from unicorn import x86_const
        except ImportError as error:
            raise ValueError('Stock error descriptions require the Unicorn Python package') from error
        self.entry = SDK_LOOKUP[language]
        self.registers, self.emulation_error = x86_const, UcError
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        map_pe_image(self.uc, image)
        self.uc.mem_map(STACK, 0x100000)
        for address in SDK_ASSIGN_LITERAL:
            self.uc.hook_add(UC_HOOK_CODE, self.capture, begin=address, end=address)

    def capture(self, uc, _address, _size, _user_data):
        # Both lookup functions pass the text to a std::wstring initializer.
        # Stop before the initializer so the Windows runtime is unnecessary.
        self.literal = uc.reg_read(self.registers.UC_X86_REG_RDX)
        uc.emu_stop()

    def describe(self, code):
        regs = self.registers
        stack = STACK + 0xefff8
        self.literal = None
        self.uc.mem_write(stack, struct.pack('<Q', RETURN) + bytes(32))
        self.uc.reg_write(regs.UC_X86_REG_RSP, stack)
        self.uc.reg_write(regs.UC_X86_REG_RCX, STACK)
        self.uc.reg_write(regs.UC_X86_REG_RDX, code)
        try:
            self.uc.emu_start(self.entry, RETURN, count=10000)
            if self.literal is None:
                raise ValueError('The SDK did not return a Target Manager error description')
            text = bytearray()
            for offset in range(0, 8192, 2):
                char = self.uc.mem_read(self.literal + offset, 2)
                if char == bytes(2):
                    description = text.decode('utf-16le')
                    sdk_dir = os.environ.get('SCE_PSP2_SDK_DIR')
                    return description.replace('%SCE_PSP2_SDK_DIR%', sdk_dir) if sdk_dir else description
                text.extend(char)
        except self.emulation_error as error:
            raise ValueError(f'SDK error description lookup failed: {error}') from error
        raise ValueError('Expected a NUL-terminated SDK error description')


def error_description(result, sdk=None):
    if not -(1 << 31) <= result < 1 << 32:
        raise ValueError('Expected a signed or unsigned 32-bit result')
    result &= 0xffffffff
    text_code = f'{result:#010x}'
    names = error_symbols().get(text_code, [])
    if sdk is not None:
        description = sdk.describe(result)
    elif names:
        description = names[0].removeprefix('TMAPI_').replace('_', ' ').capitalize()
    else:
        description = '<unknown>'
    return dict(result=result, hex=text_code, symbols=names, description=description,
                description_source='sdk' if sdk is not None else 'enum')
