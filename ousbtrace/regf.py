from __future__ import annotations
from .deps import Dict, Iterator, List, Optional, Tuple, datetime, struct, timedelta, timezone
#  REGISTRY HIVE READER
#
#  Reads the regf format itself and only reads: the file is opened once,
#  nothing is written next to the evidence.

class HiveError(Exception):
    """The file is no registry hive, or cannot be read."""

def filetime(value: int) -> Optional[datetime]:
    """100-ns steps since 1601; None for an empty or impossible one."""
    try:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=value // 10_000_000) if value else None
    except OverflowError:
        return None

class Hive:
    def __init__(self, path: str) -> None:
        try:
            with open(path, "rb") as fh:
                self.data = fh.read()
        except OSError as e:
            raise HiveError(f"{path}: {e.strerror or e}") from e
        if self.data[:4] != b"regf" or len(self.data) < 4096 + 32:
            raise HiveError(f"{path} is no registry hive")
        first, second = struct.unpack_from("<II", self.data, 4)
        self.dirty    = first != second         # changes still wait in the .LOG files
        self.damaged  = 0
        self.root     = self._key(struct.unpack_from("<I", self.data, 36)[0], frozenset())
        if self.root is None:
            raise HiveError(f"{path}: the root key is damaged")

    def cell(self, offset: int) -> bytes:
        """Content of a cell; b"" and a count if it lies outside the file."""
        at = offset + 4096
        if offset in (0, 0xFFFFFFFF) or at + 4 > len(self.data):
            self.damaged += 1
            return b""
        size = abs(struct.unpack_from("<i", self.data, at)[0])
        if size < 8 or at + size > len(self.data):
            self.damaged += 1
            return b""
        return self.data[at + 4:at + size]

    def _key(self, offset: int, above: frozenset) -> Optional["Key"]:
        raw = self.cell(offset)
        if raw[:2] != b"nk" or len(raw) < 76 or offset in above:
            self.damaged += raw != b""
            return None
        return Key(self, raw, above | {offset})

    def open(self, path: str) -> Optional["Key"]:
        key = self.root
        for part in path.split("\\"):
            key = next((k for k in key.subkeys() if k.name.lower() == part.lower()), None)
            if key is None:
                return None
        return key

class Key:
    def __init__(self, hive: Hive, raw: bytes, above: frozenset) -> None:
        self.hive, self.raw, self.above = hive, raw, above
        size  = struct.unpack_from("<H", raw, 72)[0]
        name  = raw[76:76 + size]
        self.name  = name.decode("latin-1") if raw[2] & 0x20 else name.decode("utf-16-le", "replace")
        self.wrote = filetime(struct.unpack_from("<Q", raw, 4)[0])

    def _offsets(self, offset: int, depth: int = 0) -> Iterator[int]:
        raw = self.hive.cell(offset)
        if len(raw) < 4:
            return
        kind, count = raw[:2], struct.unpack_from("<H", raw, 2)[0]
        step = 8 if kind in (b"lf", b"lh") else 4
        if kind not in (b"lf", b"lh", b"li", b"ri") or depth > 2:
            self.hive.damaged += 1
            return
        for i in range(min(count, (len(raw) - 4) // step)):
            at = struct.unpack_from("<I", raw, 4 + i * step)[0]
            if kind == b"ri":
                yield from self._offsets(at, depth + 1)
            else:
                yield at

    def subkeys(self) -> List["Key"]:
        count, offset = struct.unpack_from("<I", self.raw, 20)[0], struct.unpack_from("<I", self.raw, 28)[0]
        if not count or offset == 0xFFFFFFFF:
            return []
        return [k for k in (self.hive._key(o, self.above) for o in self._offsets(offset)) if k]

    def values(self) -> Dict[str, Tuple[int, bytes]]:
        """name → (type, raw data); the default value has the name \"\"."""
        count, offset = struct.unpack_from("<II", self.raw, 36)
        found: Dict[str, Tuple[int, bytes]] = {}
        if not count or offset == 0xFFFFFFFF:
            return found
        table = self.hive.cell(offset)
        for i in range(min(count, len(table) // 4)):
            vk = self.hive.cell(struct.unpack_from("<I", table, i * 4)[0])
            if vk[:2] != b"vk" or len(vk) < 20:
                self.hive.damaged += 1
                continue
            name_size, size, at, kind, flags = struct.unpack_from("<HIIIH", vk, 2)
            name = vk[20:20 + name_size]
            found[name.decode("latin-1") if flags & 1 else name.decode("utf-16-le", "replace")] = (kind, self._data(size, at))
        return found

    def _data(self, size: int, at: int) -> bytes:
        if size & 0x80000000:                   # up to four bytes lie in the offset itself
            return struct.pack("<I", at)[:size & 0x7FFFFFFF]
        if not size:
            return b""
        raw = self.hive.cell(at)
        if size > 16344 and raw[:2] == b"db":
            parts = struct.unpack_from("<H", raw, 2)[0]
            table = self.hive.cell(struct.unpack_from("<I", raw, 4)[0])
            raw = b"".join(self.hive.cell(struct.unpack_from("<I", table, i * 4)[0])[:16344] for i in range(min(parts, len(table) // 4)))
        return raw[:size]

    def text(self, name: str) -> Optional[str]:
        """A value as text; the parts of a list are joined."""
        for n, (kind, raw) in self.values().items():
            if n.lower() == name.lower():
                return as_text(kind, raw)
        return None

def as_text(kind: int, raw: bytes) -> str:
    if kind in (1, 2, 7):
        return "; ".join(p for p in raw.decode("utf-16-le", "replace").split("\0") if p)
    if kind == 4 and len(raw) >= 4:
        return str(struct.unpack_from("<I", raw)[0])
    return raw.hex()
