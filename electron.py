"""Read an Electron app's fuses: build-time switches that decide whether the
app can be turned into a Node.js interpreter (Lesson 5).

An Electron app with the RunAsNode fuse on runs any script it's handed when
started with ELECTRON_RUN_AS_NODE=1, and that script carries the app's TCC
grants. This module only reads the fuse bytes from the app's files. It never
runs the app.

The layout, from Electron's @electron/fuses source and docs (checked
2026-12-05), and confirmed in the four Electron apps on this Mac:

    ...binary | sentinel (32 bytes) | version (1 byte) | length (1 byte) |
    one byte per fuse | ...binary

Fuse bytes: '1' on, '0' off, 'r' removed (the feature is gone). A universal
binary has one wire per architecture slice, so at most two sentinels.
"""

import os
import stat
from dataclasses import dataclass
from typing import List, Optional, Set

SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
WIRE_VERSION = 1
RUN_AS_NODE = 0                  # FuseV1Options.RunAsNode
NODE_OPTIONS = 2                 # FuseV1Options.EnableNodeOptionsEnvironmentVariable
NODE_CLI_INSPECT = 3             # FuseV1Options.EnableNodeCliInspectArguments

FRAMEWORK_DIR = os.path.join("Contents", "Frameworks", "Electron Framework.framework")
FRAMEWORK_BINARY = os.path.join(FRAMEWORK_DIR, "Electron Framework")
MAX_BYTES = 1 << 30              # the biggest here is ~400 MB (VS Code)
CHUNK_SIZE = 4 << 20
MAX_SENTINELS = 2                # one per slice of a universal binary


@dataclass(frozen=True)
class Fuses:
    """Each is True (on), False (off or removed) or None (couldn't tell)."""

    run_as_node: Optional[bool]
    node_options: Optional[bool]
    node_cli_inspect: Optional[bool]


def is_electron(app_path: str) -> bool:
    if not os.path.isabs(app_path):
        return False
    return os.path.isdir(os.path.join(app_path, FRAMEWORK_DIR))


def _find_sentinels(f, size: int, chunk_size: int) -> List[int]:
    """Absolute offsets of every sentinel, reading `size` bytes in chunks."""
    found: Set[int] = set()
    overlap = len(SENTINEL) - 1
    pos = 0          # file offset of buf[0]
    buf = b""
    while pos + len(buf) < size:
        chunk = f.read(min(chunk_size, size - pos - len(buf)))
        if not chunk:
            break
        buf += chunk
        i = buf.find(SENTINEL)
        while i != -1:
            found.add(pos + i)
            if len(found) > MAX_SENTINELS:
                return sorted(found)
            i = buf.find(SENTINEL, i + 1)
        # Keep the tail, so a sentinel split across two chunks is found.
        keep = min(overlap, len(buf))
        pos += len(buf) - keep
        buf = buf[len(buf) - keep:]
    return sorted(found)


def _state(byte: int) -> Optional[bool]:
    if byte == ord("1"):
        return True
    if byte in (ord("0"), ord("r")):
        return False
    return None


def _read_wire(f, offset: int) -> Optional[bytes]:
    f.seek(offset + len(SENTINEL))
    header = f.read(2)
    if len(header) < 2 or header[0] != WIRE_VERSION:
        return None
    wire = f.read(header[1])
    return wire if len(wire) == header[1] else None


def _combine(values: List[Optional[bool]]) -> Optional[bool]:
    # A slice that's on is enough; "off" only if every slice says so.
    if any(v is True for v in values):
        return True
    if values and all(v is False for v in values):
        return False
    return None


def _inside(path: str, folder: str) -> bool:
    return os.path.commonpath([path, folder]) == folder


def read_fuses(app_path: str, max_bytes: int = MAX_BYTES,
               chunk_size: int = CHUNK_SIZE) -> Optional[Fuses]:
    """The app's fuses, or None if they can't be read with confidence."""
    if not is_electron(app_path):
        return None
    app_real = os.path.realpath(app_path)
    binary = os.path.realpath(os.path.join(app_path, FRAMEWORK_BINARY))
    # The framework's own symlinks stay inside the app; anything pointing
    # outside it (another file, /dev/zero) isn't read.
    if not _inside(binary, app_real):
        return None
    try:
        fd = os.open(binary, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            offsets = _find_sentinels(f, st.st_size, chunk_size)
            if not offsets or len(offsets) > MAX_SENTINELS:
                return None
            wires = [_read_wire(f, off) for off in offsets]
    except OSError:
        return None
    if any(w is None for w in wires):
        return None

    def fuse(index: int) -> Optional[bool]:
        return _combine([_state(w[index]) if index < len(w) else None for w in wires])

    return Fuses(run_as_node=fuse(RUN_AS_NODE),
                 node_options=fuse(NODE_OPTIONS),
                 node_cli_inspect=fuse(NODE_CLI_INSPECT))
