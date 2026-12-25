import sys, re, os, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

target = sys.argv[1]
data = open(target, "rb").read()
pe = pefile.PE(data=data, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_64)
rep = os.path.join(os.environ.get("GITHUB_WORKSPACE", "."), "reports")
os.makedirs(rep, exist_ok=True)
L = []

def secname(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + max(s.SizeOfRawData, 1):
            return s.Name.rstrip(b"\x00").decode(errors="replace") or "<unnamed>"
    return "?"

L.append("== PER-SECTION DECODE STATS ==")
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode(errors="replace") or "<unnamed>"
    if s.SizeOfRawData == 0:
        L.append(f"{nm:14} skipped (rs=0)"); continue
    code = data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
    n = 0; nrip = 0; tgts = collections.Counter()
    for ins in md.disasm(code, IB + s.VirtualAddress):
        n += 1
        o = ins.op_str
        if "rip" in o:
            m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", o)
            if m:
                d = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                tgts[ins.address + ins.size + d] += 1
                nrip += 1
    top = ", ".join(f"0x{t:x}x{c}" for t, c in tgts.most_common(8))
    L.append(f"{nm:14} insn={n} ripref={nrip} top=[{top}]")

L.append("")
n_imp = sum(len(e.imports) for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
L.append(f"== IMPORTS parsed: {n_imp} ==")
idata = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".idata"), None)
if idata:
    L.append("idata head: " + data[idata.PointerToRawData:idata.PointerToRawData + 64].hex())

L.append("== 'bandicam' HITS ==")
hits = 0
pats = [(re.compile(rb"bandicam", re.I), "a"),
        (re.compile(b"b\x00a\x00n\x00d\x00i\x00c\x00a\x00m\x00"), "u")]
for rx, lab in pats:
    for m in rx.finditer(data):
        if hits > 200: break
        hits += 1
        off = m.start()
        try: rva = pe.get_rva_from_offset(off)
        except Exception: continue
        raw = data[max(0, off - 40):off + 80]
        txt = raw.decode("utf-16-le" if lab == "u" else "ascii", errors="replace")
        txt = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in txt)
        L.append(f"[{lab}] rva=0x{rva:x} sec={secname(off)} :: {txt}")
open(os.path.join(rep, "13-diag.txt"), "w").write("\n".join(L))
print("\n".join(L[:80]))
