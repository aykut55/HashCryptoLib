"""Generate the MSVC module definition for the vendored CPython x86 DLL."""

from pathlib import Path
import struct
root = Path(__file__).resolve().parent / "scripts/python312/Win32"
data = (root / "bin/python312.dll").read_bytes()

def unpack(fmt, offset):
    return struct.unpack_from("<" + fmt, data, offset)

pe, = unpack("I", 60)
machine, count, _, _, _, optional_size, _ = unpack("HHIIIHH", pe + 4)
if data[pe:pe + 4] != b"PE\0\0" or machine != 0x14C:
    raise ValueError("Expected an x86 PE image for python312.dll")
optional = pe + 24
export, export_size = unpack("II", optional + 96)
sections = []
for index in range(count):
    pos = optional + optional_size + index * 40
    size, rva, raw_size, raw_start = unpack("IIII", pos + 8)
    flags, = unpack("I", pos + 36)
    sections.append((rva, rva + max(size, raw_size), raw_start, flags))


def section(address):
    return next(item for item in sections if item[0] <= address < item[1])


def offset(address):
    start, _, raw, _ = section(address)
    return raw + address - start


_, _, _, _, _, base, _, names, function_rva, name_rva, ordinal_rva = unpack(
    "IIHHIIIIIII", offset(export)
)
lines = ["LIBRARY python312.dll", "EXPORTS"]
for index in range(names):
    name_address, = unpack("I", offset(name_rva) + index * 4)
    start = offset(name_address)
    name = data[start:data.index(b"\0", start)].decode("ascii")
    ordinal, = unpack("H", offset(ordinal_rva) + index * 2)
    address, = unpack("I", offset(function_rva) + ordinal * 4)
    # Forwarders live in the export directory. Other non-executable exports are data.
    is_forwarder = export <= address < export + export_size
    is_data = not is_forwarder and (section(address)[3] & 0x20000000) == 0
    lines.append(f"    {name} @{ordinal + base}" + (" DATA" if is_data else ""))
(root / "libs/python312.def").write_text("\n".join(lines) + "\n", encoding="ascii")
