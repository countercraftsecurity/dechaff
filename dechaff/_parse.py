"""Shared byte-level parsing: PE and ELF headers, section/overlay map, small helpers. Never executes anything."""
import hashlib
import re
import struct


def _tolerant(fn):
    """Malformed or truncated headers mean 'not this format', never a crash."""
    def wrap(b, *a):
        try:
            return fn(b, *a)
        except (struct.error, IndexError, ValueError):
            return None
    wrap.__name__, wrap.__doc__ = fn.__name__, fn.__doc__
    return wrap


def align(v, a):
    return (v + a - 1) // a * a


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def entropy(buf):
    import math
    if not buf:
        return 0.0
    c = [0] * 256
    for x in buf[:1 << 20]:
        c[x] += 1
    n = min(len(buf), 1 << 20)
    return -sum(k / n * math.log2(k / n) for k in c if k)


GO_MAGIC = bytes.fromhex("ff20476f206275696c64696e663a")


URLISH = rb"[a-z][a-z0-9+.-]{1,9}:/{1,2}[^\s\x00\"'<>]{4,200}"


@_tolerant
def pe_parse(b):
    if len(b) < 0x100 or b[:2] != b"MZ":
        return None
    lf = struct.unpack_from("<I", b, 0x3c)[0]
    if lf + 24 > len(b) or b[lf:lf + 4] != b"PE\0\0":
        return None
    nsec, = struct.unpack_from("<H", b, lf + 6)
    optsz, = struct.unpack_from("<H", b, lf + 20)
    opt = lf + 24
    magic, = struct.unpack_from("<H", b, opt)
    pe32p = magic == 0x20b
    ddoff = opt + (112 if pe32p else 96)
    ndd, = struct.unpack_from("<I", b, ddoff - 4)
    dds = [struct.unpack_from("<II", b, ddoff + 8 * i) for i in range(min(ndd, 16))]
    st = opt + optsz
    secs = []
    for i in range(nsec):
        o = st + 40 * i
        name = b[o:o + 8].rstrip(b"\0").decode("latin1")
        vs, va, rs, rp = struct.unpack_from("<IIII", b, o + 8)
        ch, = struct.unpack_from("<I", b, o + 36)
        secs.append(dict(i=i, hdr=o, name=name, vsize=vs, va=va, rawsize=rs, rawptr=rp, flags=ch))
    return dict(lfanew=lf, opt=opt, nsec=nsec, sectab=st, secs=secs, dds=dds,
                entry=struct.unpack_from("<I", b, opt + 16)[0],
                salign=struct.unpack_from("<I", b, opt + 32)[0], falign=struct.unpack_from("<I", b, opt + 36)[0],
                sizeofimage=struct.unpack_from("<I", b, opt + 56)[0], checksum=struct.unpack_from("<I", b, opt + 64)[0])


def pe_checksum(b, ck_off):
    """Standard PE image checksum (what the linker writes with /RELEASE); the CheckSum field counts as 0."""
    s = 0
    data = b[:ck_off] + b"\0\0\0\0" + b[ck_off + 4:]
    if len(data) % 2:
        data += b"\0"
    for (w,) in struct.iter_unpack("<H", data):
        s += w
        s = (s & 0xffff) + (s >> 16)
    return ((s & 0xffff) + (s >> 16)) + len(b)


@_tolerant
def elf_parse(b):
    if b[:4] != b"\x7fELF":
        return None
    c64 = b[4] == 2
    e = "<" if b[5] == 1 else ">"
    if c64:
        phoff, shoff = struct.unpack_from(e + "QQ", b, 32)
        phes, phn, shes, shn, shstr = struct.unpack_from(e + "HHHHH", b, 54)
    else:
        phoff, shoff = struct.unpack_from(e + "II", b, 28)
        phes, phn, shes, shn, shstr = struct.unpack_from(e + "HHHHH", b, 42)
    end = max(phoff + phes * phn, shoff + shes * shn, 64 if c64 else 52)
    phs, shs = [], []
    for i in range(phn):
        o = phoff + i * phes
        if c64:
            typ, fl, off, va, pa, fsz, msz, al = struct.unpack_from(e + "IIQQQQQQ", b, o)
        else:
            typ, off, va, pa, fsz, msz, fl, al = struct.unpack_from(e + "IIIIIIII", b, o)
        phs.append((typ, off, fsz))
        end = max(end, off + fsz)
    for i in range(shn):
        o = shoff + i * shes
        if c64:
            nm, typ, fl, ad, off, sz = struct.unpack_from(e + "IIQQQQ", b, o)
        else:
            nm, typ, fl, ad, off, sz = struct.unpack_from(e + "IIIIII", b, o)
        shs.append(dict(nm=nm, type=typ, off=off, size=sz, flags=fl))
        if typ != 8:  # SHT_NOBITS
            end = max(end, off + sz)
    if shs and shstr < len(shs):
        st = shs[shstr]
        tab = b[st["off"]:st["off"] + st["size"]]
        for s in shs:
            s["name"] = tab[s["nm"]:tab.find(b"\0", s["nm"])].decode("latin1", "replace")
    return dict(end=end, secs=shs, phs=phs)


def region_map(b):
    """[(start, end, name)] for sections, plus where the overlay (data nothing maps) starts."""
    pe = pe_parse(b)
    if pe:
        regs = [(s["rawptr"], s["rawptr"] + s["rawsize"], s["name"] or "?") for s in pe["secs"] if s["rawptr"] and s["rawsize"]]
        end = max([r[1] for r in regs] + [0])
        # Authenticode signature lives in the overlay legitimately
        cert_rva, cert_sz = pe["dds"][4] if len(pe["dds"]) > 4 else (0, 0)
        return regs, end, (cert_rva, cert_rva + cert_sz) if cert_sz else None
    elf = elf_parse(b)
    if elf:
        regs = [(s["off"], s["off"] + s["size"], s.get("name") or "?") for s in elf["secs"] if s["type"] != 8 and s["size"]]
        return regs, elf["end"], None
    return [], len(b), None


def where(off, regs, ov):
    if off >= ov:
        return "overlay"
    for a, z, n in regs:
        if a <= off < z:
            return n
    return "headers/gap"


def strings_of(buf, minlen=6):
    s = [m.group().decode("latin1") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, buf)]
    return s


