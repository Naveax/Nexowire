"""Narrow x64 RIP-relative guard reference decoder; not function coverage."""
import re

_LINE = re.compile(r'^\s*([0-9A-Fa-f]{8,16}):\s+((?:[0-9A-Fa-f]{2}\s+)+)(.*)$')


def rip_guard_reference(address, instruction):
    """Recognize FF /2 or /4 [RIP+disp32], with zero or one REX prefix."""
    start = 1 if instruction and 0x40 <= instruction[0] <= 0x4F else 0
    if len(instruction) != start + 6 or instruction[start:start + 2] not in (b'\xff\x15', b'\xff\x25'):
        return None
    if not 0 <= address <= 0xFFFFFFFFFFFFFFFF - len(instruction):
        return None
    target = address + len(instruction) + int.from_bytes(instruction[start + 2:], 'little', signed=True)
    return target if 0 <= target <= 0xFFFFFFFFFFFFFFFF else None


def parse_guard_reference(line, pointers, continuation=None):
    """Return address and exact bytes only for a matching disassembled reference."""
    match = _LINE.match(line)
    if match is None:
        return None
    address = int(match[1], 16)
    instruction = bytes.fromhex(match[2])
    # DUMPBIN prints at most six bytes on the addressed line, with the
    # seventh byte on a separate byte-only continuation line.
    if len(instruction) == 6 and 0x40 <= instruction[0] <= 0x4F and instruction[1:3] in (b'\xff\x15', b'\xff\x25'):
        tail = re.fullmatch(r'\s+([0-9A-Fa-f]{2})\s*', continuation or '')
        if tail is None:
            return None
        instruction += bytes.fromhex(tail[1])
    target = rip_guard_reference(address, instruction)
    if target is None or target not in pointers:
        return None
    start = len(instruction) - 6
    mnemonic = 'call' if instruction[start + 1] == 0x15 else 'jmp'
    if not re.match(r'^\s*' + mnemonic + r'\b', match[3], re.IGNORECASE):
        return None
    return address, instruction
