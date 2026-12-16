# Volatility 3 plugin: recover the Windows clipboard.
#
# Volatility 2 did this by walking tagWINDOWSTATION.pClipBase. Volatility 3
# still has no clipboard plugin, and the GUI symbol tables it does ship place
# pClipBase / cNumClipFormats on top of each other for every Windows 8+ profile.
# Plugins that trust those offsets, or that only scan the system process
# address space, come back empty on current memory images.
#
# This plugin enumerates window stations, tries the layouts observed from
# Windows 7 through Windows 11 24H2/25H2, and keeps the layout whose handles
# match tagCLIPDATA objects (pool tag "Uscb") in that session.
#
# Keep this file directly in the --plugin-dirs folder. A windows\ subfolder
# replaces Volatility's own windows package and breaks imports such as
# poolscanner. Volatility then loads this module as clipboard.Clipboard.

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

vollog = logging.getLogger(__name__)

# tagCLIPDATA is a win32k USER object. "Uscb" is the pool tag. The high bit of
# the first character is set when the allocation is charged as a protected tag.
CLIPDATA_TAGS = (b"Uscb", b"\xd5scb")
MAX_FORMATS = 128
MAX_CLIP_BYTES = 32 * 1024 * 1024
# Small-pool blocks are BlockSize * 16 and stay under one page on x64.
MIN_POOL_BLOCK = 0x30
MAX_POOL_BLOCK = 0xFF0
POOL_HEADER_SIZE = 0x10

# Offsets are relative to tagWINDOWSTATION. The tail itself is stable:
# pClipBase, then cNumClipFormats at +8, iClipSerialNumber at +0xC,
# iClipSequenceNumber at +0x10. What changes is where that tail sits and how
# large each tagCLIP is.
#   Windows 7 through Windows 10 x64: pClipBase at 0x58, tagCLIP is 0x18
#   Windows 11 24H2/25H2 (win32kfull 10.0.26100): pClipBase at 0x80, tagCLIP is 0x20
KNOWN_LAYOUTS = (
    # name, pClipBase, cNumClipFormats, iClipSerialNumber, iClipSequenceNumber, tagCLIP size
    ("win7-win10", 0x58, 0x60, 0x64, 0x68, 0x18),
    ("win11-26100", 0x80, 0x88, 0x8C, 0x90, 0x20),
    ("win7-win10-wide", 0x58, 0x60, 0x64, 0x68, 0x20),
    ("win11-narrow", 0x80, 0x88, 0x8C, 0x90, 0x18),
)

FORMAT_NAMES = {
    1: "CF_TEXT",
    2: "CF_BITMAP",
    3: "CF_METAFILEPICT",
    4: "CF_SYLK",
    5: "CF_DIF",
    6: "CF_TIFF",
    7: "CF_OEMTEXT",
    8: "CF_DIB",
    9: "CF_PALETTE",
    10: "CF_PENDATA",
    11: "CF_RIFF",
    12: "CF_WAVE",
    13: "CF_UNICODETEXT",
    14: "CF_ENHMETAFILE",
    15: "CF_HDROP",
    16: "CF_LOCALE",
    17: "CF_DIBV5",
    0x80: "CF_OWNERDISPLAY",
    0x81: "CF_DSPTEXT",
    0x82: "CF_DSPBITMAP",
    0x83: "CF_DSPMETAFILEPICT",
    0x8E: "CF_DSPENHMETAFILE",
}

TEXT_FORMATS = {
    1: "latin-1",
    7: "latin-1",
    13: "utf-16-le",
    0x81: "latin-1",
}

# These formats store a GDI handle, not a tagCLIPDATA object.
GDI_FORMATS = {2, 3, 9, 14, 0x82, 0x83, 0x8E}

DUMMY_HANDLES = {1: "DUMMY_TEXT_HANDLE", 2: "DUMMY_DIB_HANDLE"}

Reader = Callable[[int, int], Optional[bytes]]


@dataclass(frozen=True)
class StationLayout:
    """Where one tagWINDOWSTATION keeps its clipboard array."""

    name: str
    clip_base: int
    clip_count: int
    clip_serial: int
    clip_sequence: int
    entry_size: int


@dataclass(frozen=True)
class ClipFormat:
    fmt: int
    handle: int
    global_handle: int


@dataclass(frozen=True)
class ClipArray:
    layout: StationLayout
    address: int
    count: int
    serial: Optional[int]
    sequence: Optional[int]
    formats: Tuple[ClipFormat, ...]


@dataclass(frozen=True)
class ClipData:
    """One tagCLIPDATA object. ``offset`` is the object, not the pool header."""

    offset: int
    handle: int
    size: int


def _known_layouts() -> List[StationLayout]:
    return [StationLayout(*item) for item in KNOWN_LAYOUTS]


def is_canonical_address(value: int) -> bool:
    """True for an 8-byte-aligned x64 kernel pointer."""
    return 0xFFFF800000000000 <= value <= 0xFFFFFFFFFFFFFFFF and (value & 0x7) == 0


def is_valid_format(fmt: int) -> bool:
    """Clipboard formats are 16-bit. Registered formats start at 0xC000."""
    if fmt <= 0 or fmt > 0xFFFF:
        return False
    if fmt in FORMAT_NAMES:
        return True
    if 0x200 <= fmt <= 0x3FF:
        return True
    return 0xC000 <= fmt <= 0xFFFF


def format_name(fmt: int) -> str:
    if fmt in FORMAT_NAMES:
        return FORMAT_NAMES[fmt]
    if 0xC000 <= fmt <= 0xFFFF:
        return f"Registered ({fmt:#x})"
    if 0x200 <= fmt <= 0x2FF:
        return f"CF_PRIVATE ({fmt:#x})"
    if 0x300 <= fmt <= 0x3FF:
        return f"CF_GDIOBJ ({fmt:#x})"
    return f"Unknown ({fmt:#x})"


def _read_u32(read: Reader, address: int) -> Optional[int]:
    raw = read(address, 4)
    if raw is None or len(raw) != 4:
        return None
    return struct.unpack("<I", raw)[0]


def _read_u64(read: Reader, address: int) -> Optional[int]:
    raw = read(address, 8)
    if raw is None or len(raw) != 8:
        return None
    return struct.unpack("<Q", raw)[0]


def _counter(value: Optional[int]) -> Optional[int]:
    """Sequence numbers are small. A pointer-sized value is a misaligned field."""
    if value is None or value > 0x1000000:
        return None
    return value


def _parse_layout(
    read: Reader, station: int, layout: StationLayout
) -> Optional[ClipArray]:
    base = _read_u64(read, station + layout.clip_base)
    count = _read_u32(read, station + layout.clip_count)
    if base is None or count is None or count > MAX_FORMATS:
        return None

    serial = (
        _counter(_read_u32(read, station + layout.clip_serial))
        if layout.clip_serial >= 0
        else None
    )
    sequence = (
        _counter(_read_u32(read, station + layout.clip_sequence))
        if layout.clip_sequence >= 0
        else None
    )

    if count == 0:
        # Probed offsets are only trusted when they describe real formats.
        if layout.name.startswith("probe"):
            return None
        if base not in (0,) and not is_canonical_address(base):
            return None
        return ClipArray(layout, base, 0, serial, sequence, ())

    if not is_canonical_address(base):
        return None

    raw = read(base, count * layout.entry_size)
    if raw is None or len(raw) != count * layout.entry_size:
        return None

    formats: List[ClipFormat] = []
    for index in range(count):
        start = index * layout.entry_size
        chunk = raw[start : start + layout.entry_size]
        if len(chunk) < 0x14:
            return None
        fmt, handle, global_handle = struct.unpack_from("<I 4x Q I", chunk)
        if not is_valid_format(fmt):
            return None
        if not _handle_plausible(handle):
            return None
        formats.append(ClipFormat(fmt, handle, global_handle))
    return ClipArray(layout, base, count, serial, sequence, tuple(formats))


def _handle_plausible(handle: int) -> bool:
    if handle in (0, 1, 2):
        return True
    if is_canonical_address(handle):
        return True
    # USER handles are a 16-bit index plus a 16-bit uniqueness count.
    return 0 < handle <= 0xFFFFFFFF and (handle & 0xFFFF) != 0


def _layout_score(array: ClipArray, handles: Set[int]) -> Optional[int]:
    matches = 0
    for entry in array.formats:
        if entry.handle in handles or (entry.handle & 0xFFFFFFFF) in handles:
            matches += 1

    probed = array.layout.name.startswith("probe")
    if probed:
        only_dummy = all(entry.handle in (0, 1, 2) for entry in array.formats)
        if array.count == 0 or (matches == 0 and not only_dummy):
            return None

    score = matches * 100
    if not probed:
        score += 50
    score += sum(5 for entry in array.formats if entry.fmt in TEXT_FORMATS)
    # Count == 1 cannot tell a 0x18 entry from a 0x20 entry. Prefer the size
    # that belongs with each known base.
    if array.layout.clip_base == 0x58 and array.layout.entry_size == 0x18:
        score += 2
    if array.layout.clip_base == 0x80 and array.layout.entry_size == 0x20:
        score += 2
    if array.count == 0 and array.address == 0:
        score += 10
    # A layout that matches none of the Uscb objects in this session is the
    # bundled-symbol failure mode: the fields parsed, but they are not the clipboard.
    if (
        handles
        and matches == 0
        and any(entry.handle not in (0, 1, 2) for entry in array.formats)
    ):
        score -= 1000
    return score


def choose_layout(
    read: Reader,
    station: int,
    handles: Set[int],
    extra_layouts: Iterable[StationLayout] = (),
) -> Optional[ClipArray]:
    """Pick the clipboard layout that agrees with the Uscb objects in this session.

    ``handles`` contains tagCLIPDATA handle values and object addresses found
    for the station's session. An empty set still allows a layout whose formats
    all validate, which covers a clipboard whose data pages are not resident.
    """
    layouts: List[StationLayout] = list(_known_layouts())
    layouts.extend(extra_layouts)
    for base in range(0x58, 0x100, 8):
        for entry_size in (0x18, 0x20, 0x28):
            layouts.append(
                StationLayout(
                    f"probe-{base:#x}-{entry_size:#x}",
                    base,
                    base + 8,
                    base + 0xC,
                    base + 0x10,
                    entry_size,
                )
            )

    best: Optional[ClipArray] = None
    best_score = -10**9
    for layout in layouts:
        parsed = _parse_layout(read, station, layout)
        if parsed is None:
            continue
        score = _layout_score(parsed, handles)
        if score is None or score < best_score:
            continue
        # Strict greater-than keeps the earlier, more specific layout on a tie.
        if score > best_score:
            best = parsed
            best_score = score
    # A negative score means every candidate contradicted the Uscb objects.
    if best_score < 0:
        return None
    return best


def _parse_clipdata_prefix(blob: bytes) -> Optional[Tuple[int, int]]:
    """Return (handle, cbData) from the start of a tagCLIPDATA."""
    if len(blob) < 0x14:
        return None
    handle, lock, size = struct.unpack_from("<Q I 4x I", blob)
    if lock > 0x10000:
        return None
    if handle > 0xFFFFFFFF or (handle & 0xFFFF) == 0:
        return None
    if not 0 < size <= MAX_CLIP_BYTES:
        return None
    return int(handle), int(size)


def parse_pool_clipdata(header: int, block: bytes) -> Optional[ClipData]:
    """Find tagCLIPDATA inside one small-pool allocation.

    The object usually starts at header+0x10. Quota allocations insert a
    process pointer first, so header+0x18 and header+0x20 are checked too.
    The object has to fill the block, otherwise the tag hit is payload that
    happens to contain the bytes "Uscb".
    """
    if len(block) < MIN_POOL_BLOCK or block[4:8] not in CLIPDATA_TAGS:
        return None
    block_size = block[2] * 0x10
    if not MIN_POOL_BLOCK <= block_size <= MAX_POOL_BLOCK:
        return None
    limit = min(len(block), block_size)

    best: Optional[ClipData] = None
    best_slack: Optional[int] = None
    for start in (POOL_HEADER_SIZE, POOL_HEADER_SIZE + 8, POOL_HEADER_SIZE + 0x10):
        if start + 0x14 > limit:
            continue
        parsed = _parse_clipdata_prefix(block[start : start + 0x14])
        if parsed is None:
            continue
        handle, size = parsed
        end = start + 0x14 + size
        if end > limit:
            continue
        slack = limit - end
        if slack > 0x20:
            continue
        if best is None or best_slack is None or slack < best_slack:
            best = ClipData(header + start, handle, size)
            best_slack = slack
    return best


def parse_object_clipdata(
    address: int, blob: bytes, allocation_size: Optional[int]
) -> Optional[ClipData]:
    """Parse a big-pool allocation, which has no pool header in front of the object."""
    parsed = _parse_clipdata_prefix(blob)
    if parsed is None:
        return None
    handle, size = parsed
    if allocation_size is not None and 0x14 + size > allocation_size:
        return None
    return ClipData(address, handle, size)


def _mostly_printable(text: str) -> bool:
    if len(text) < 4:
        return False
    good = 0
    for char in text:
        if char.isprintable() or char in "\r\n\t":
            good += 1
    return good / len(text) >= 0.9


def _decode_text(data: bytes, encoding: str) -> str:
    raw = data[: len(data) & ~1] if encoding == "utf-16-le" else data
    return raw.decode(encoding, errors="replace").split("\x00", 1)[0]


def _decode_hdrop(data: bytes) -> Optional[str]:
    """DROPFILES then a double-NUL-terminated list of paths."""
    if len(data) < 20:
        return None
    files_offset, wide = struct.unpack_from("<I 12x I", data)
    if not 20 <= files_offset < len(data):
        return None
    payload = data[files_offset:]
    if wide:
        names = payload[: len(payload) & ~1].decode("utf-16-le", errors="replace")
    else:
        names = payload.decode("latin-1", errors="replace")
    # After decoding, each NUL character is one separator. The list ends at a blank.
    parts = [name for name in names.split("\x00") if name]
    if not parts:
        return None
    return "; ".join(parts)


def _sniff_text(data: bytes) -> Optional[str]:
    if data.startswith((b"Version:", b"{\\rtf", b"<html", b"<!DOCTYPE", b"<?xml")):
        return data.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
    if len(data) >= 8 and not (len(data) & 1) and data[1] == 0 and data[3] == 0:
        text = _decode_text(data, "utf-16-le")
        if _mostly_printable(text):
            return text
    sample = data.split(b"\x00", 1)[0]
    if sample and _mostly_printable(sample.decode("latin-1", errors="replace")):
        return sample.decode("latin-1")
    return None


def _binary_label(data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"BM"):
        return "BMP"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "GIF"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if len(data) >= 8 and data[4:8] == b"RIFF":
        return "RIFF"
    return ""


def render_clipboard(fmt: Optional[int], data: bytes, limit: int) -> str:
    """Text for text formats, a path list for CF_HDROP, hex otherwise."""
    text: Optional[str] = None
    if fmt in TEXT_FORMATS:
        text = _decode_text(data, TEXT_FORMATS[int(fmt)])
    elif fmt == 15:
        text = _decode_hdrop(data)
    elif fmt == 16 and len(data) >= 4:
        lcid = struct.unpack_from("<I", data)[0]
        text = f"LCID {lcid:#x}"
    elif fmt not in GDI_FORMATS and fmt not in (8, 17):
        text = _sniff_text(data)

    if text is not None:
        if limit and len(text) > limit:
            return text[:limit] + "..."
        return text

    label = _binary_label(data)
    shown = data[:limit] if limit else data
    hex_text = shown.hex(" ")
    if limit and len(data) > limit:
        hex_text += " ..."
    if label:
        return f"{label}: {hex_text}"
    return hex_text


def symbol_layouts(
    clip_base: Optional[int],
    clip_count: Optional[int],
    clip_serial: Optional[int],
    clip_sequence: Optional[int],
) -> List[StationLayout]:
    """Turn GUI-symbol offsets into candidate layouts.

    The Windows 8+ tables shipped with Volatility 3 give ``cNumClipFormats`` and
    ``iClipSequenceNumber`` the same offset. Those values are still tried, and
    ``choose_layout`` drops them when the formats are not real.
    """
    if clip_base is None or clip_count is None or clip_base == clip_count:
        return []
    if clip_sequence == clip_count:
        clip_sequence = -1
    if clip_serial in (None, clip_base, clip_count):
        clip_serial = -1
    if clip_sequence is None:
        clip_sequence = -1
    layouts = []
    for entry_size in (0x18, 0x20):
        layouts.append(
            StationLayout(
                f"symbols-{entry_size:#x}",
                clip_base,
                clip_count,
                int(clip_serial),
                int(clip_sequence),
                entry_size,
            )
        )
    return layouts


try:
    from volatility3.framework import exceptions, interfaces, renderers
    from volatility3.framework.configuration import requirements
    from volatility3.framework.layers import scanners
    from volatility3.framework.renderers import format_hints
    from volatility3.plugins.windows import bigpools, modules, windowstations
except ImportError:  # pragma: no cover - unit tests exercise the parser without Volatility
    _HAS_VOLATILITY = False
else:
    _HAS_VOLATILITY = True


if _HAS_VOLATILITY:

    class Clipboard(interfaces.plugins.PluginInterface):
        """Recovers clipboard contents from Windows window stations."""

        _required_framework_version = (2, 26, 0)
        _version = (1, 0, 0)

        @classmethod
        def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
            return [
                requirements.ModuleRequirement(
                    name="kernel",
                    description="Windows kernel",
                    architectures=["Intel64"],
                ),
                requirements.VersionRequirement(
                    name="windowstations",
                    component=windowstations.WindowStations,
                    version=(1, 0, 0),
                ),
                requirements.VersionRequirement(
                    name="modules",
                    component=modules.Modules,
                    version=(3, 0, 0),
                ),
                requirements.VersionRequirement(
                    name="bigpools",
                    component=bigpools.BigPools,
                    version=(2, 0, 0),
                ),
                requirements.IntRequirement(
                    name="data-limit",
                    description="Maximum characters of text, or bytes of binary, to print (0 shows everything)",
                    default=256,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="dump",
                    description="Write each clipboard object to a file",
                    default=False,
                    optional=True,
                ),
                requirements.BooleanRequirement(
                    name="skip-remnants",
                    description="Hide clipboard objects that no window station currently references",
                    default=False,
                    optional=True,
                ),
            ]

        @staticmethod
        def _reader(layer: interfaces.layers.DataLayerInterface) -> Reader:
            def read(offset: int, size: int) -> Optional[bytes]:
                try:
                    data = layer.read(offset, size)
                except exceptions.InvalidAddressException:
                    return None
                if not data or len(data) < size:
                    return None
                return bytes(data[:size])

            return read

        @classmethod
        def _read_payload(
            cls,
            layer: interfaces.layers.DataLayerInterface,
            offset: int,
            size: int,
        ) -> bytes:
            """Read clipboard bytes, stopping at the first unmapped page."""
            data = bytearray()
            remaining = size
            cursor = offset
            while remaining:
                chunk = min(remaining, 0x1000 - (cursor & 0xFFF))
                try:
                    data += layer.read(cursor, chunk)
                except exceptions.InvalidAddressException:
                    break
                cursor += chunk
                remaining -= chunk
            return bytes(data)

        def _session_layers(self, kernel_module_name: str) -> Dict[int, str]:
            try:
                return modules.Modules.get_session_layers_map(
                    self.context, kernel_module_name
                )
            except (
                AttributeError,
                exceptions.SymbolError,
                exceptions.InvalidAddressException,
            ):
                vollog.debug("Session layers are not available", exc_info=True)
                return {}

        def _scan_layer(
            self,
            layer_name: str,
            session_id: Optional[int],
            found: Dict[Tuple[int, int, int], Tuple[Optional[int], str, ClipData]],
        ) -> None:
            layer = self.context.layers[layer_name]
            read = self._reader(layer)
            # "scb" is the common tail of "Uscb" and the protected tag "\xd5scb".
            for hit in layer.scan(
                self.context,
                scanners.BytesScanner(b"scb"),
                progress_callback=self._progress_callback,
            ):
                tag_at = hit - 1
                header = tag_at - 4
                if header < 0 or header & 0xF:
                    continue
                prefix = read(header, 8)
                if prefix is None or prefix[4:8] not in CLIPDATA_TAGS:
                    continue
                block_units = prefix[2]
                block_size = block_units * 0x10
                if not MIN_POOL_BLOCK <= block_size <= MAX_POOL_BLOCK:
                    continue
                block = read(header, block_size)
                if block is None:
                    continue
                clipdata = parse_pool_clipdata(header, block)
                if clipdata is None:
                    continue
                self._keep(found, session_id, layer_name, clipdata)

        @staticmethod
        def _keep(
            found: Dict[Tuple[int, int, int], Tuple[Optional[int], str, ClipData]],
            session_id: Optional[int],
            layer_name: str,
            clipdata: ClipData,
        ) -> None:
            key = (clipdata.offset, clipdata.handle, clipdata.size)
            current = found.get(key)
            if current is None or (
                current[0] is None and session_id is not None
            ):
                found[key] = (session_id, layer_name, clipdata)

        def _scan_big_pools(
            self,
            kernel_module_name: str,
            session_layers: Dict[int, str],
            found: Dict[Tuple[int, int, int], Tuple[Optional[int], str, ClipData]],
        ) -> None:
            kernel = self.context.modules[kernel_module_name]
            layer_by_name = {name: sid for sid, name in session_layers.items()}
            ordered = list(dict.fromkeys(list(session_layers.values()) + [kernel.layer_name]))
            try:
                pools = bigpools.BigPools.list_big_pools(
                    self.context, kernel_module_name
                )
                for big_pool in pools:
                    if big_pool.is_free():
                        continue
                    raw_key = int(big_pool.Key) & 0xFFFFFFFF
                    if raw_key.to_bytes(4, "little") not in CLIPDATA_TAGS:
                        continue
                    address = int(big_pool.Va) & ~0x1
                    if not is_canonical_address(address):
                        continue
                    allocation = big_pool.get_number_of_bytes()
                    if isinstance(allocation, interfaces.renderers.BaseAbsentValue):
                        allocation_size: Optional[int] = None
                    else:
                        allocation_size = int(allocation)
                    located = self._read_from_layers(
                        ordered, address, 0x14, allocation_size
                    )
                    if located is None:
                        continue
                    layer_name, blob = located
                    clipdata = parse_object_clipdata(address, blob, allocation_size)
                    if clipdata is None:
                        continue
                    self._keep(
                        found, layer_by_name.get(layer_name), layer_name, clipdata
                    )
            except (
                exceptions.SymbolError,
                exceptions.InvalidAddressException,
                AttributeError,
            ):
                vollog.warning(
                    "The big pool table could not be walked, so clipboard objects larger than one page may be missed."
                )

        def _read_from_layers(
            self,
            layer_names: Sequence[str],
            address: int,
            minimum: int,
            allocation_size: Optional[int],
        ) -> Optional[Tuple[str, bytes]]:
            size = minimum
            if allocation_size:
                size = min(max(allocation_size, minimum), minimum + MAX_CLIP_BYTES)
            for layer_name in layer_names:
                layer = self.context.layers[layer_name]
                try:
                    if not layer.is_valid(address):
                        continue
                    blob = layer.read(address, min(size, max(minimum, 0x14)))
                except exceptions.InvalidAddressException:
                    continue
                if blob and len(blob) >= minimum:
                    return layer_name, bytes(blob)
            return None

        def _symbol_layouts(self, winsta: interfaces.objects.ObjectInterface) -> List[StationLayout]:
            try:
                station_type = winsta._context.symbol_space.get_type(winsta.vol.type_name)
            except exceptions.SymbolError:
                return []

            def offset_of(name: str) -> Optional[int]:
                if not station_type.has_member(name):
                    return None
                return int(station_type.relative_child_offset(name))

            return symbol_layouts(
                offset_of("pClipBase"),
                offset_of("cNumClipFormats"),
                offset_of("iClipSerialNumber"),
                offset_of("iClipSequenceNumber"),
            )

        def _collect_clipdata(
            self, kernel_module_name: str, session_layers: Dict[int, str]
        ) -> Dict[Tuple[int, int, int], Tuple[Optional[int], str, ClipData]]:
            found: Dict[Tuple[int, int, int], Tuple[Optional[int], str, ClipData]] = {}
            kernel_layer = self.context.modules[kernel_module_name].layer_name
            scanned = set()
            for session_id, layer_name in session_layers.items():
                if layer_name in scanned:
                    continue
                scanned.add(layer_name)
                self._scan_layer(layer_name, int(session_id), found)
            if kernel_layer not in scanned:
                self._scan_layer(kernel_layer, None, found)
            self._scan_big_pools(kernel_module_name, session_layers, found)
            return found

        def _handles_for_session(
            self,
            found: Dict[Tuple[int, int, int], Tuple[Optional[int], str, ClipData]],
            session_id: int,
        ) -> Set[int]:
            handles: Set[int] = set()
            for owner, _layer_name, clipdata in found.values():
                if owner not in (None, session_id):
                    continue
                handles.add(clipdata.handle)
                handles.add(clipdata.offset)
            return handles

        def _objects_for(
            self,
            entry: ClipFormat,
            session_id: int,
            found: Dict[Tuple[int, int, int], Tuple[Optional[int], str, ClipData]],
        ) -> List[Tuple[Optional[int], str, ClipData]]:
            if entry.handle in (0, 1, 2):
                return []
            wanted = {entry.handle, entry.handle & 0xFFFFFFFF}
            same_session = []
            unknown_session = []
            for item in found.values():
                owner, _layer_name, clipdata = item
                if clipdata.handle not in wanted and clipdata.offset not in wanted:
                    continue
                if owner == session_id:
                    same_session.append(item)
                elif owner is None:
                    unknown_session.append(item)
            return same_session or unknown_session

        def _describe(
            self,
            fmt: Optional[int],
            handle: Optional[int],
            clipdata: Optional[ClipData],
            layer_name: Optional[str],
            limit: int,
        ) -> Tuple[object, object, str, str]:
            """Return object address, size, rendered data, and dump path."""
            if clipdata is None or layer_name is None:
                if handle in DUMMY_HANDLES:
                    shown = DUMMY_HANDLES[int(handle)]
                elif handle == 0:
                    shown = "Delayed render"
                elif fmt in GDI_FORMATS:
                    shown = "GDI handle"
                else:
                    shown = renderers.NotAvailableValue()
                return (
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                    str(shown) if isinstance(shown, str) else shown,
                    renderers.NotApplicableValue(),
                )

            layer = self.context.layers[layer_name]
            payload = self._read_payload(
                layer, clipdata.offset + 0x14, clipdata.size
            )
            if len(payload) < clipdata.size:
                vollog.debug(
                    "Clipboard object at %#x has %d of %d bytes resident",
                    clipdata.offset,
                    len(payload),
                    clipdata.size,
                )
            shown = render_clipboard(fmt, payload, limit)
            if len(payload) < clipdata.size:
                shown = f"{shown} [truncated]"
            file_output: object = renderers.NotApplicableValue()
            if self.config.get("dump") and payload:
                file_name = f"clipboard.{clipdata.handle:#x}.{clipdata.offset:#x}.dat"
                with self.open(file_name) as handle_out:
                    handle_out.write(payload)
                    file_output = handle_out.preferred_filename
            return (
                format_hints.Hex(clipdata.offset),
                clipdata.size,
                shown,
                file_output,
            )

        def _generator(self):
            kernel_module_name = self.config["kernel"]
            limit = int(self.config.get("data-limit") or 0)
            session_layers = self._session_layers(kernel_module_name)

            stations = []
            symbol_layout: List[StationLayout] = []
            for winsta, name, session_id in windowstations.WindowStations.scan_window_stations(
                self.context, self.config_path, kernel_module_name
            ):
                stations.append((winsta, str(name), int(session_id)))
                if not symbol_layout:
                    symbol_layout = self._symbol_layouts(winsta)
                layer_name = winsta.vol.layer_name
                session_layers.setdefault(int(session_id), layer_name)

            if not stations:
                vollog.warning(
                    "No window stations were found, so the current clipboard cannot be located."
                )

            found = self._collect_clipdata(kernel_module_name, session_layers)
            used: Set[Tuple[int, int, int]] = set()
            # pClipBase is sometimes allocated with the same pool tag as the data.
            clip_arrays: Set[int] = set()
            reported = False

            for winsta, name, session_id in stations:
                layer = self.context.layers[winsta.vol.layer_name]
                chosen = choose_layout(
                    self._reader(layer),
                    int(winsta.vol.offset),
                    self._handles_for_session(found, session_id),
                    symbol_layout,
                )
                if chosen is None:
                    vollog.debug(
                        "Window station %s in session %s at %#x has no readable clipboard",
                        name,
                        session_id,
                        winsta.vol.offset,
                    )
                    continue
                reported = True
                if chosen.address:
                    clip_arrays.add(chosen.address)
                vollog.debug(
                    "Window station %s in session %s uses clipboard layout %s (%d formats)",
                    name,
                    session_id,
                    chosen.layout.name,
                    chosen.count,
                )
                sequence: object = (
                    chosen.sequence
                    if chosen.sequence is not None
                    else renderers.NotAvailableValue()
                )
                if chosen.count == 0:
                    yield (
                        0,
                        (
                            session_id,
                            name,
                            sequence,
                            "(empty)",
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            "empty",
                            "",
                            renderers.NotApplicableValue(),
                        ),
                    )
                    continue

                for entry in chosen.formats:
                    matches = self._objects_for(entry, session_id, found)
                    handle_value: object = format_hints.Hex(entry.handle & 0xFFFFFFFF)
                    if is_canonical_address(entry.handle):
                        handle_value = format_hints.Hex(entry.handle)
                    emitted = False
                    for _owner, layer_name, clipdata in matches:
                        if clipdata.offset in clip_arrays:
                            continue
                        emitted = True
                        used.add((clipdata.offset, clipdata.handle, clipdata.size))
                        offset, size, shown, file_output = self._describe(
                            entry.fmt, entry.handle, clipdata, layer_name, limit
                        )
                        yield (
                            0,
                            (
                                session_id,
                                name,
                                sequence,
                                format_name(entry.fmt),
                                handle_value,
                                offset,
                                size,
                                "current",
                                shown,
                                file_output,
                            ),
                        )
                    if emitted:
                        continue
                    _offset, _size, shown, file_output = self._describe(
                        entry.fmt, entry.handle, None, None, limit
                    )
                    state = (
                        "synthesized"
                        if entry.handle in DUMMY_HANDLES or entry.handle == 0
                        else "unavailable"
                    )
                    yield (
                        0,
                        (
                            session_id,
                            name,
                            sequence,
                            format_name(entry.fmt),
                            handle_value,
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            state,
                            shown,
                            file_output,
                        ),
                    )

            if stations and not reported:
                vollog.warning(
                    "Window stations were found, but none had a readable clipboard."
                )

            if self.config.get("skip-remnants"):
                return

            for owner, layer_name, clipdata in sorted(
                found.values(), key=lambda item: item[2].offset
            ):
                key = (clipdata.offset, clipdata.handle, clipdata.size)
                if key in used or clipdata.offset in clip_arrays:
                    continue
                offset, size, shown, file_output = self._describe(
                    None, clipdata.handle, clipdata, layer_name, limit
                )
                session: object = (
                    owner if owner is not None else renderers.NotAvailableValue()
                )
                yield (
                    0,
                    (
                        session,
                        renderers.NotAvailableValue(),
                        renderers.NotAvailableValue(),
                        "Unknown",
                        format_hints.Hex(clipdata.handle),
                        offset,
                        size,
                        "remnant",
                        shown,
                        file_output,
                    ),
                )

        def run(self):
            return renderers.TreeGrid(
                [
                    ("Session", int),
                    ("WindowStation", str),
                    ("Sequence", int),
                    ("Format", str),
                    ("Handle", format_hints.Hex),
                    ("Object", format_hints.Hex),
                    ("Size", int),
                    ("State", str),
                    ("Data", str),
                    ("File output", str),
                ],
                self._generator(),
            )
