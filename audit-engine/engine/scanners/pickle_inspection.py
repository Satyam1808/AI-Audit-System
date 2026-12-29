"""Bounded static inspection. No model classes, reducers or loaders are invoked."""

import bz2
import io
import lzma
import pickletools
import zlib
from pickle import HIGHEST_PROTOCOL


MAX_BYTES = 64 * 1024 * 1024
MAX_OPS = 1_000_000
MAX_STACK = 100_000
MAX_MEMO = 200_000
MAX_GLOBALS = 10_000
MAX_MEMBERS = 512
MARK = object()


def _unpack(data):
    if len(data) > MAX_BYTES:
        raise ValueError("pickle input exceeds the static inspection limit")
    if data.startswith(b"BZh"):
        decoder = bz2.BZ2Decompressor()
    elif data.startswith(b"\xfd7zXZ\x00"):
        decoder = lzma.LZMADecompressor(memlimit=MAX_BYTES)
    elif data.startswith(b"\x1f\x8b"):
        decoder = zlib.decompressobj(31)
    elif len(data) >= 2 and data[0] & 15 == 8 and int.from_bytes(data[:2], "big") % 31 == 0:
        decoder = zlib.decompressobj()
    else:
        return data
    content = decoder.decompress(data, MAX_BYTES + 1)
    if len(content) > MAX_BYTES or not decoder.eof or decoder.unused_data:
        raise ValueError("compressed stream is truncated, oversized or has trailing data")
    return content


def scan_pickle_stream(fh):
    """Track literal names through the stack and memo across concatenated records."""
    found = []
    try:
        data = _unpack(fh.read(MAX_BYTES + 1))
        if not data:
            raise ValueError("empty pickle")
        stream = io.BytesIO(data)
        memo = {}
        operations = 0
        while stream.tell() < len(data):
            stack = []
            marks = []
            frame_end = None
            for op, arg, position in pickletools.genops(stream):
                operations += 1
                if (operations > MAX_OPS or len(stack) > MAX_STACK or len(memo) > MAX_MEMO
                        or len(found) > MAX_GLOBALS):
                    raise ValueError("pickle inspection budget exceeded")
                name = op.name
                if frame_end == position:
                    frame_end = None
                if frame_end is not None and (stream.tell() > frame_end or name == "FRAME"):
                    raise ValueError("invalid frame boundary")
                if name == "FRAME":
                    frame_end = stream.tell() + arg
                    if frame_end > len(data):
                        raise ValueError("truncated frame")
                    continue
                if name == "PROTO" and arg > HIGHEST_PROTOCOL:
                    raise ValueError("unsupported pickle protocol")
                if name in ("EXT1", "EXT2", "EXT4", "NEXT_BUFFER", "READONLY_BUFFER"):
                    raise ValueError("external registry or out-of-band buffer required")
                if name == "MARK":
                    marks.append(len(stack))
                    stack.append(MARK)
                    continue
                if name == "STOP":
                    if len(stack) != 1 or marks or frame_end not in (None, stream.tell()):
                        raise ValueError("invalid stack or frame at end of record")
                    break
                if name in ("MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT"):
                    if not stack or stack[-1] is MARK:
                        raise ValueError("missing memo value")
                    memo[len(memo) if name == "MEMOIZE" else arg] = stack[-1]
                    continue
                if name in ("GET", "BINGET", "LONG_BINGET"):
                    stack.append(memo[arg])
                    continue
                if name == "POP" and stack and stack[-1] is MARK:
                    marks.pop()
                    stack.pop()
                    continue
                before = op.stack_before
                if pickletools.markobject in before:
                    start = marks.pop() - before.index(pickletools.markobject)
                else:
                    start = len(stack) - len(before)
                if start < 0 or (marks and start <= marks[-1]):
                    raise ValueError("invalid opcode stack")
                value = None
                if name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8",
                            "SHORT_BINSTRING", "BINSTRING", "STRING"):
                    value = arg
                elif name in ("DUP", "BUILD"):
                    value = stack[start]
                elif name in ("GLOBAL", "INST", "STACK_GLOBAL"):
                    if name == "STACK_GLOBAL":
                        module, symbol = stack[-2:]
                    else:
                        module, _, symbol = arg.partition(" ")
                    if not all(isinstance(s, str) and 0 < len(s) <= 512 for s in (module, symbol)):
                        raise ValueError("could not resolve a global reference")
                    found.append({"module": module, "name": symbol})
                del stack[start:]
                stack.extend([value] * len(op.stack_after))
        return found, None
    except (ValueError, KeyError, IndexError, TypeError, OverflowError, OSError, EOFError,
            lzma.LZMAError, zlib.error) as exc:
        return found, f"{type(exc).__name__}: {str(exc)[:160]}"
