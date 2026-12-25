import os, re, sys, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32

target = sys.argv[1]
tag = sys.argv[2] if len(sys.argv) > 2 else "dump"
root = os.environ.get("GITHUB_WORKSPACE", ".")
rep = os.path.join(root, "reports")
os.makedirs(rep, exist_ok=True)

data = open(target, "rb").read()
pe = pefile.PE(data=data, fast_load=False)
md = Cs(CS_ARCH_X86, CS_MODE_64 if pe.FILE_HEADER.Machine == 0x8664 else CS_MODE_32)
IB = pe.OPTIONAL_HEADER.ImageBase

def rva_of(off):
    try: return pe.get_rva_from_offset(off)
    except Exception: return None

def find_all(needle):
    out, s = [], 0
    while True:
        i = data.find(needle, s)
        if i < 0: return out
        r = rva_of(i)
        if r is not None: out.append(r)
        s = i + 1

def ctx(off, n=32):
    return data[max(0, off-n):off+n].hex()

L = [f"TARGET {os.path.basename(target)}",
     f"SHA256 {hashlib.sha256(data).hexdigest()}",
     f"MACHINE {hex(pe.FILE_HEADER.Machine)} IMAGEBASE {hex(IB)} "
     f"EP {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}",
     f"SUBSYSTEM {pe.OPTIONAL_HEADER.Subsystem} SECTIONS {pe.FILE_HEADER.NumberOfSections}", ""]
L.append("== SECTIONS ==")
for s in pe.sections:
    L.append(f"{s.Name.rstrip(chr(0).encode()).decode(errors='replace')} va={hex(s.VirtualAddress)} "
             f"vs={hex(s.Misc_VirtualSize)} raw={hex(s.PointerToRawData)} rs={hex(s.SizeOfRawData)}")
L.append("")
L.append("== IMPORTS ==")
iat = {}
for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    L.append(f"[{e.dll.decode(errors='replace')}]")
    for imp in e.imports:
        nm = imp.name.decode(errors="replace") if imp.name else f"ord{imp.ordinal}"
        iat[imp.address] = nm
        L.append(f"  {hex(imp.address)} {nm}")
open(os.path.join(rep, f"{tag}-01-pe.txt"), "w").write("\n".join(L))

KEY = {"watermark": ["www.bandicam.com"],
       "trial": ["Trial", "trial version", "Unregistered", "unregistered"],
       "reg": ["Registration", "registration", "Serial", "serial number", "Register"],
       "limit": ["10 minutes", "10 min", "time limit", "Recording Time"]}
L = ["== KEY STRINGS =="]
sites = []
for label, needles in KEY.items():
    for n in needles:
        for enc, t in ((n.encode(), "a"), (n.encode("utf-16-le"), "u")):
            for r in find_all(enc):
                L.append(f"{label:10} {t} rva={hex(r)}")
                sites.append((label, r))
open(os.path.join(rep, f"{tag}-02-strings.txt"), "w").write("\n".join(L) or "none")

L = ["== FILTERED STRINGS =="]
for m in re.finditer(rb"[\x20-\x7e]{6,}", data):
    s = m.group().decode("ascii")
    if re.search(r"(?i)trial|watermark|bandicam|regist|serial|licen|expire|purchase|10 min", s):
        r = rva_of(m.start())
        if r is not None: L.append(f"{hex(r)} {s[:110]}")
    if len(L) > 4000: break
open(os.path.join(rep, f"{tag}-03-filtered-strings.txt"), "w").write("\n".join(L))

secs = list(pe.sections)
t = next((s for s in secs if s.Name.rstrip(b"\x00") == b".text"), None)
if t is None: sys.exit("no .text")

def func_start(addr):
    lo = max(IB + t.VirtualAddress, addr - 600)
    try:
        a = pe.get_offset_from_rva(lo - IB)
        b = pe.get_offset_from_rva(addr - IB)
    except Exception:
        return addr
    chunk = data[a:b]
    last = 0
    for m in re.finditer(rb"\xcc{2,}", chunk):
        last = m.end()
    return lo + last if last else lo

def scan(section):
    code = data[section.PointerToRawData:section.PointerToRawData + section.SizeOfRawData]
    base = IB + section.VirtualAddress
    return md.disasm(code, base)

want = {r: lab for lab, r in sites}
refs, iatrefs, imms = [], [], []
IMMS = {0x258, 0x927c0, 600, 600000, 10, 3600, 0xE10}

for section in secs:
    if section.SizeOfRawData == 0: continue
    try:
        for ins in scan(section):
            o = ins.op_str
            tgt = None
            if "rip" in o:
                m = re.search(r"rip \+ (0x[0-9a-f]+)", o)
                if m: tgt = ins.address + ins.size + int(m.group(1), 16)
                else:
                    m = re.search(r"rip - (0x[0-9a-f]+)", o)
                    if m: tgt = ins.address + ins.size - int(m.group(1), 16)
            if tgt is not None:
                rv = tgt - IB
                if rv in want:
                    refs.append((want[rv], rv, ins.address, ins.mnemonic, o))
                if tgt in iat:
                    iatrefs.append((iat[tgt], ins.address, ins.mnemonic, o))
            if ins.mnemonic in ("cmp", "sub", "add", "mov", "lea"):
                m = re.search(r", (0x[0-9a-f]+)$", o)
                if m and int(m.group(1), 16) in IMMS:
                    imms.append((int(m.group(1), 16), ins.address, ins.mnemonic, o))
    except Exception as ex:
        print("scan error", section.Name, ex)

L = ["== STRING XREFS =="]
for lab, rv, a, mn, o in refs[:600]:
    try: off = pe.get_offset_from_rva(a - IB)
    except Exception: continue
    L.append(f"{lab} -> str@{hex(rv)} at {hex(a)} func~{hex(func_start(a))} : {mn} {o}")
    L.append(f"   ctx {ctx(off)}")
open(os.path.join(rep, f"{tag}-04-string-xrefs.txt"), "w").write("\n".join(L) or "none")

L = ["== IAT XREFS =="]
for nm, a, mn, o in iatrefs[:3000]:
    L.append(f"{nm} at {hex(a)} func~{hex(func_start(a))} : {mn} {o}")
open(os.path.join(rep, f"{tag}-05-iat-xrefs.txt"), "w").write("\n".join(L) or "none")

L = ["== IMMEDIATES =="]
for v, a, mn, o in imms[:3000]:
    try: off = pe.get_offset_from_rva(a - IB)
    except Exception: continue
    L.append(f"{hex(v)} at {hex(a)} func~{hex(func_start(a))} : {mn} {o}")
    L.append(f"   ctx {ctx(off)}")
open(os.path.join(rep, f"{tag}-06-immediates.txt"), "w").write("\n".join(L) or "none")
print("done", tag, len(refs), len(iatrefs), len(imms))
