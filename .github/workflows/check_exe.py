# Fails if a 64-bit Windows program was linked without the flags in
# .cargo/config.toml: a separate C runtime DLL, or no System32-only DLL search.
import struct
import sys

C_RUNTIME = ("vcruntime", "msvcp", "ucrtbase", "api-ms-win-crt")
SYSTEM32_ONLY = 0x800


def check(path):
    with open(path, "rb") as file:
        data = file.read()

    def number(fmt, at):
        return struct.unpack_from("<" + fmt, data, at)[0]

    header = number("I", 0x3C)
    optional = header + 24
    if data[header : header + 4] != b"PE\0\0" or number("H", optional) != 0x20B:
        return ["not a 64-bit Windows program"]
    first_section = optional + number("H", header + 20)
    sections = [first_section + 40 * i for i in range(number("H", header + 6))]

    def offset(address):
        for section in sections:
            start = number("I", section + 12)
            if start <= address < start + number("I", section + 16):
                return address - start + number("I", section + 20)
        raise ValueError(f"{path}: address {address:#x} is in no section")

    def directory(index):
        return number("I", optional + 112 + 8 * index)

    problems = []
    at = offset(directory(1))
    while name_address := number("I", at + 12):
        start = offset(name_address)
        name = data[start : data.index(b"\0", start)].decode()
        print(f"{path} imports {name}")
        if name.lower().startswith(C_RUNTIME):
            problems.append(f"needs {name}")
        at += 20

    load_config = directory(10)
    flags = number("H", offset(load_config) + 78) if load_config else 0
    if flags != SYSTEM32_ONLY:
        problems.append(f"DLL search flags are {flags:#x}, expected {SYSTEM32_ONLY:#x}")
    return problems


failed = False
for path in sys.argv[1:]:
    for problem in check(path):
        print(f"::error::{path}: {problem}")
        failed = True
sys.exit(failed or len(sys.argv) < 2)
