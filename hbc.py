#!/usr/bin/env python3
"""
hbc.py - Hermes 바이트코드(HBC) 파일 파서·디스어셈블러 (파이썬 표준 라이브러리만 사용)

파일 구조는 facebook/hermes(MIT)의 BytecodeFileFormat.h / SerializedLiteralParser.h 를 따른다.
opcode 표는 processor/hermes_opcodes.json (Hermes BytecodeList.def 에서 추출).

    from hbc import HBCFile
    f = HBCFile("index.android.bundle")
    for fn in f.functions:
        for ins in f.disassemble(fn):
            print(ins.offset, ins.name, ins.operands)
"""
import json
import os
import struct

MAGIC = bytes.fromhex("c61fbc03c103191f")
TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "processor", "hermes_opcodes.json")

OPERAND_SIZES = {"Reg8": 1, "UInt8": 1, "Addr8": 1, "UInt16": 2,
                 "Reg32": 4, "UInt32": 4, "Addr32": 4, "Imm32": 4, "Double": 8}
OPERAND_FMT = {"Reg8": "<B", "UInt8": "<B", "Addr8": "<b", "UInt16": "<H",
               "Reg32": "<I", "UInt32": "<I", "Addr32": "<i", "Imm32": "<i", "Double": "<d"}

# 직렬화 리터럴 태그 (SerializedLiteralGenerator)
TAG_NULL, TAG_TRUE, TAG_FALSE, TAG_NUMBER = 0x00, 0x10, 0x20, 0x30
TAG_LONG_STRING, TAG_SHORT_STRING, TAG_6, TAG_INTEGER = 0x40, 0x50, 0x60, 0x70

_TABLE_CACHE = None


def opcode_table():
    global _TABLE_CACHE
    if _TABLE_CACHE is None:
        with open(TABLE, encoding="utf-8") as fp:
            _TABLE_CACHE = json.load(fp)["versions"]
    return _TABLE_CACHE


class Function:
    __slots__ = ("id", "offset", "size", "name_id", "name", "param_count", "frame_size", "flags")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)


class Instruction:
    """offset: 함수 시작 기준 상대 오프셋. operands: [(type, value, meaning)]"""
    __slots__ = ("offset", "opcode", "name", "operands", "size")

    def __init__(self, offset, opcode, name, operands, size):
        self.offset, self.opcode, self.name, self.operands, self.size = offset, opcode, name, operands, size


class HBCError(Exception):
    pass


class HBCFile:
    def __init__(self, path):
        with open(path, "rb") as fp:
            self.data = fp.read()
        d = self.data
        if d[:8] != MAGIC:
            raise HBCError("Hermes 바이트코드가 아닙니다 (매직 불일치)")
        self.version = self._u32(8)
        table = opcode_table().get(str(self.version))
        if table is None:
            raise HBCError("v%d opcode 표가 없습니다" % self.version)
        self.opcodes = []
        for e in table["opcodes"]:
            ops = e[1]
            self.opcodes.append((e[0], ops, e[2] if len(e) > 2 else [None] * len(ops)))
        self._parse_header()
        self._parse_layout()
        self._parse_functions()
        self._parse_strings()

    # ---- 기본 읽기 ----
    def _u32(self, off):
        return struct.unpack_from("<I", self.data, off)[0]

    # ---- 헤더 ----
    def _parse_header(self):
        v = self.version
        names = ["fileLength", "globalCodeIndex", "functionCount", "stringKindCount",
                 "identifierCount", "stringCount", "overflowStringCount", "stringStorageSize"]
        if v >= 87:
            names += ["bigIntCount", "bigIntStorageSize"]
        names += ["regExpCount", "regExpStorageSize"]
        if v < 97:
            names += ["arrayBufferSize", "objKeyBufferSize", "objValueBufferSize"]
        else:
            names += ["literalValueBufferSize", "objKeyBufferSize", "objShapeTableCount"]
            if v >= 98:
                names += ["numStringSwitchImms"]
        names += ["segmentID", "cjsModuleCount"]
        if v >= 84:
            names += ["functionSourceCount"]
        names += ["debugInfoOffset"]
        h = {}
        for i, n in enumerate(names):
            h[n] = self._u32(32 + i * 4)
        self.header = h

    def _parse_layout(self):
        """각 세그먼트의 파일 오프셋. 헤더는 128바이트, 이후 세그먼트는 4바이트 정렬."""
        h, v = self.header, self.version
        pos = 128
        seg = {}

        def take(name, size):
            nonlocal pos
            pos += -pos % 4
            seg[name] = pos
            pos += size

        self.small_header_size = 12 if v >= 97 else 16
        take("functions", h["functionCount"] * self.small_header_size)
        take("stringKinds", h["stringKindCount"] * 4)
        take("identifierHashes", h["identifierCount"] * 4)
        take("smallStrings", h["stringCount"] * 4)
        take("overflowStrings", h["overflowStringCount"] * 8)
        take("stringStorage", h["stringStorageSize"])
        if v < 97:
            take("arrayBuffer", h["arrayBufferSize"])
            take("objKeyBuffer", h["objKeyBufferSize"])
            take("objValueBuffer", h["objValueBufferSize"])
        else:
            take("literalValueBuffer", h["literalValueBufferSize"])
            take("objKeyBuffer", h["objKeyBufferSize"])
            take("objShapeTable", h["objShapeTableCount"] * 8)
        if seg["stringStorage"] + h["stringStorageSize"] > len(self.data):
            raise HBCError("세그먼트가 파일 범위를 벗어남 (손상되었거나 지원하지 않는 형식)")
        self.segments = seg

    # ---- 함수 헤더 ----
    def _parse_functions(self):
        v, d = self.version, self.data
        base = self.segments["functions"]
        funcs = []
        for i in range(self.header["functionCount"]):
            off = base + i * self.small_header_size
            if v <= 96:
                w0, w1, w2 = struct.unpack_from("<III", d, off)
                flags = d[off + 15]
                f = dict(offset=w0 & 0x1FFFFFF, param_count=w0 >> 25,
                         size=w1 & 0x7FFF, name_id=w1 >> 15, frame_size=w2 >> 25)
                large = (w2 & 0x1FFFFFF) << 16 | f["offset"] if flags & 0x20 else None
            elif v == 97:
                w0, w1 = struct.unpack_from("<II", d, off)
                flags = d[off + 11]
                f = dict(offset=w0 & 0x1FFFFFF, param_count=w0 >> 25,
                         size=w1 & 0x7FFF, name_id=w1 >> 15, frame_size=d[off + 8])
                large = (f["name_id"] << 16) | (f["offset"] & 0xFFFF) if flags & 0x20 else None
            else:
                w0, w1 = struct.unpack_from("<II", d, off)
                flags = d[off + 11]
                f = dict(offset=w0 & 0x1FFFFFF, param_count=(w0 >> 25) & 0x1F,
                         size=w1 & 0x3FFF, name_id=(w1 >> 14) & 0xFF, frame_size=d[off + 8])
                large = (f["name_id"] << 24) | (f["offset"] & 0xFFFFFF) if flags & 0x20 else None
            if large is not None:
                f, flags = self._large_header(large)
            funcs.append(Function(id=i, flags=flags, name=None, **f))
        self.functions = funcs

    def _large_header(self, off):
        v, d = self.version, self.data
        if v <= 96:
            vals = struct.unpack_from("<7I", d, off)
            f = dict(offset=vals[0], param_count=vals[1], size=vals[2], name_id=vals[3], frame_size=vals[5])
            flags = d[off + 30]
        elif v == 97:
            vals = struct.unpack_from("<5I", d, off)
            f = dict(offset=vals[0], param_count=vals[1], size=vals[2], name_id=vals[3], frame_size=vals[4])
            flags = d[off + 22]
        else:
            # Offset, ParamCount, LoopDepth, BytecodeSize, FunctionName, NumberRegCount, NonPtrRegCount, FrameSize
            vals = struct.unpack_from("<8I", d, off)
            f = dict(offset=vals[0], param_count=vals[1], size=vals[3], name_id=vals[4], frame_size=vals[7])
            flags = d[off + 32 + (4 if v == 98 else 3)]
        return f, flags

    # ---- 문자열 ----
    def _parse_strings(self):
        d, v = self.data, self.version
        small, ovf, base = (self.segments["smallStrings"], self.segments["overflowStrings"],
                            self.segments["stringStorage"])
        self.string_layout, self.strings = [], []
        for i in range(self.header["stringCount"]):
            e = self._u32(small + i * 4)
            utf16 = e & 1
            if v >= 56:
                soff, length = (e >> 1) & 0x7FFFFF, e >> 24
            else:
                soff, length = (e >> 2) & 0x3FFFFF, e >> 24
            if length == 0xFF:
                soff, length = struct.unpack_from("<II", d, ovf + soff * 8)
            size = length * (2 if utf16 else 1)
            start = base + soff
            raw = d[start:start + size]
            self.strings.append(raw.decode("utf-16-le", errors="surrogatepass") if utf16
                                else raw.decode("latin-1"))
            self.string_layout.append([start, size, utf16])
        # string kind (런 길이 인코딩): 상위 1비트 = Identifier, 하위 31비트 = 개수
        self.string_is_identifier = []
        kb = self.segments["stringKinds"]
        for i in range(self.header["stringKindCount"]):
            e = self._u32(kb + i * 4)
            self.string_is_identifier += [bool(e >> 31)] * (e & 0x7FFFFFFF)
        self.string_is_identifier += [False] * (len(self.strings) - len(self.string_is_identifier))
        for f in self.functions:
            f.name = self.strings[f.name_id] if f.name_id < len(self.strings) else ""

    # ---- 디스어셈블 ----
    def disassemble(self, func):
        d, end = self.data, func.offset + func.size
        pos, out = func.offset, []
        while pos < end:
            opcode = d[pos]
            if opcode >= len(self.opcodes):
                raise HBCError("함수 #%d +0x%x: 알 수 없는 opcode 0x%02x" % (func.id, pos - func.offset, opcode))
            name, types, meanings = self.opcodes[opcode]
            p = pos + 1
            operands = []
            for t, m in zip(types, meanings):
                operands.append((t, struct.unpack_from(OPERAND_FMT[t], d, p)[0], m))
                p += OPERAND_SIZES[t]
            out.append(Instruction(pos - func.offset, opcode, name, operands, p - pos))
            pos = p
        return out

    # ---- 리터럴 버퍼 ----
    def _parse_literals(self, seg, offset, count, is_key=False):
        d, v = self.data, self.version
        pos = self.segments[seg] + offset
        vals = []
        while count > 0:
            tag = d[pos]
            pos += 1
            if tag & 0x80:
                n = ((tag & 0x0F) << 8) | d[pos]
                pos += 1
            else:
                n = tag & 0x0F
            n = min(n, count)
            count -= n
            kind = tag & 0x70
            for _ in range(n):
                if kind == TAG_SHORT_STRING:
                    vals.append(("s", struct.unpack_from("<H", d, pos)[0])); pos += 2
                elif kind == TAG_LONG_STRING:
                    vals.append(("s", self._u32(pos))); pos += 4
                elif kind == TAG_6 and v <= 97:              # ByteString (v97 까지)
                    vals.append(("s", d[pos])); pos += 1
                elif kind == TAG_6:                          # Undefined (v98 부터)
                    vals.append(("u", None))
                elif kind == TAG_NUMBER:
                    vals.append(("n", struct.unpack_from("<d", d, pos)[0])); pos += 8
                elif kind == TAG_INTEGER:
                    vals.append(("n", struct.unpack_from("<i", d, pos)[0])); pos += 4
                elif kind == TAG_NULL:
                    vals.append(("z", None))
                elif kind == TAG_TRUE:
                    vals.append(("b", True))
                elif kind == TAG_FALSE:
                    vals.append(("b", False))
        return vals

    def _lit_text(self, item):
        k, val = item
        if k == "s":
            s = self.strings[val] if val < len(self.strings) else "?"
            return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"
        if k == "n":
            return str(int(val)) if isinstance(val, float) and val.is_integer() and abs(val) < 1e15 else repr(val)
        return {"u": "undefined", "z": "null"}.get(k, "true" if val else "false")

    def literal_text(self, ins):
        """NewObjectWithBuffer / NewArrayWithBuffer 의 리터럴 내용을 텍스트로. 해당 없으면 None."""
        try:
            vals = [v for _, v, _ in ins.operands]
            if ins.name.startswith("NewArrayWithBuffer"):
                seg = "arrayBuffer" if self.version < 97 else "literalValueBuffer"
                items = self._parse_literals(seg, vals[3], vals[2])
                return "Array", "[" + ", ".join(self._lit_text(x) for x in items) + "]"
            if ins.name.startswith("NewObjectWithBuffer"):
                if self.version < 97:
                    n, kidx, vidx = vals[2], vals[3], vals[4]
                    keys = self._parse_literals("objKeyBuffer", kidx, n, True)
                    values = self._parse_literals("objValueBuffer", vidx, n)
                else:
                    shape, vidx = vals[1], vals[2]
                    koff, n = struct.unpack_from("<II", self.data, self.segments["objShapeTable"] + shape * 8)
                    keys = self._parse_literals("objKeyBuffer", koff, n, True)
                    values = self._parse_literals("literalValueBuffer", vidx, n)
                return "Object", "{" + ", ".join("%s: %s" % (self._lit_text(k), self._lit_text(x))
                                                 for k, x in zip(keys, values)) + "}"
        except Exception:
            return None
        return None


def main(argv=None):
    """`python hbc.py <번들>`: HBC 버전과 지원 여부, 함수·문자열 수를 출력한다."""
    import argparse
    import struct
    ap = argparse.ArgumentParser(description="Hermes 번들의 HBC 버전과 기본 정보를 출력합니다")
    ap.add_argument("bundle")
    args = ap.parse_args(argv)
    with open(args.bundle, "rb") as fp:
        head = fp.read(12)
    if len(head) < 12 or head[:8] != MAGIC:
        print("Hermes 바이트코드가 아닙니다. (평문 JS 번들이거나 다른 형식)")
        return 1
    ver = struct.unpack_from("<I", head, 8)[0]
    print("HBC 버전 : v%d" % ver)
    if str(ver) not in opcode_table():
        print("지원     : 아니오 - tools/extract_opcodes.py 로 표를 추가하세요")
        return 2
    hf = HBCFile(args.bundle)
    print("지원     : 예")
    print("함수     : %d" % len(hf.functions))
    print("문자열   : %d" % len(hf.strings))
    print("Ghidra   : Hermes:LE:32:v%d" % ver)
    print("프로세서 : cd processor && python gen_hermes_sleigh.py -v %d --ghidra <GHIDRA_HOME>" % ver)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
