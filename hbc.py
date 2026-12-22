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

# ---- 명령별 레지스터 읽기/쓰기 (변환기와 SLEIGH 생성기가 함께 쓴다) ----
# 첫 Reg 오퍼랜드가 목적지가 아닌(입력인) 명령 접두사
NO_DST = ("Put", "J", "Ret", "StoreTo", "StoreNP", "Store8", "Store16", "Store32", "DefineOwn",
          "SwitchImm", "UIntSwitchImm", "StringSwitchImm", "IteratorClose", "CacheNewObject",
          "AddOwnPrivateBySym", "FastArrayStore", "FastArrayPush", "FastArrayAppend")
NO_DST_EXACT = ("Throw", "ThrowIfUndefinedInst", "ThrowIfThisInitialized")
# 목적지 말고도 결과를 쓰는 레지스터 오퍼랜드 번호. 값: (오퍼랜드 번호, 이전 값도 읽는지)
EXTRA_WRITES = {"ResumeGenerator": ((1, False),),
                "IteratorBegin": ((1, True),), "IteratorNext": ((1, True),),
                "GetPNameList": ((2, False), (3, False)), "GetNextPName": ((3, True),),
                "CreateBaseClass": ((1, False),), "CreateBaseClassLongIndex": ((1, False),),
                "CreateDerivedClass": ((1, False),), "CreateDerivedClassLongIndex": ((1, False),)}
IN_OUT_DST = ("ReifyArguments",)
# 인자를 오퍼랜드가 아니라 프레임 끝 레지스터로 넘기는 호출 -> 인자 개수(this 포함) 오퍼랜드 번호
FRAME_CALLS = {"Call": 2, "CallLong": 2, "Construct": 2, "ConstructLong": 2,
               "CallBuiltin": 2, "CallBuiltinLong": 2, "CallDirect": 1, "CallDirectLongIndex": 1,
               "CallWithNewTarget": 3}
SWITCH_OPS = ("SwitchImm", "UIntSwitchImm", "StringSwitchImm")
END_OPS = ("Ret", "Throw", "Unreachable", "Jmp", "JmpLong") + SWITCH_OPS


def has_dst(name, types):
    """첫 오퍼랜드가 결과를 받는 레지스터인가."""
    return (bool(types) and types[0] in ("Reg8", "Reg32") and name not in NO_DST_EXACT
            and not name.startswith(NO_DST))


def this_reg_distance(version):
    """호출 프레임에서 this 인자의 위치 = frame_size - 이 값 (StackFrameLayout.h 의 ThisArg).
    n번째 인자는 this 보다 n 만큼 낮은 번호의 레지스터에 있다."""
    return 7 if version < 97 else 8


_TABLE_CACHE = None


def opcode_table():
    global _TABLE_CACHE
    if _TABLE_CACHE is None:
        with open(TABLE, encoding="utf-8") as fp:
            _TABLE_CACHE = json.load(fp)["versions"]
    return _TABLE_CACHE


class Function:
    __slots__ = ("id", "offset", "size", "name_id", "name", "param_count", "frame_size", "flags",
                 "info_offset")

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
        if len(d) < 128:
            raise HBCError("파일이 헤더(128바이트)보다 짧습니다 (잘린 파일)")
        self.version = self._u32(8)
        table = opcode_table().get(str(self.version))
        if table is None:
            raise HBCError("v%d opcode 표가 없습니다" % self.version)
        self.opcodes = []
        for e in table["opcodes"]:
            ops = e[1]
            self.opcodes.append((e[0], ops, e[2] if len(e) > 2 else [None] * len(ops)))
        try:
            self._parse_header()
            self._parse_layout()
            self._parse_functions()
            self._parse_strings()
        except (struct.error, IndexError):
            raise HBCError("헤더나 테이블이 파일 범위를 벗어남 (손상되었거나 지원하지 않는 형식)")

    # ---- 기본 읽기 ----
    def _u32(self, off):
        return struct.unpack_from("<I", self.data, off)[0]

    # ---- 헤더 ----
    def _parse_header(self):
        v = self.version
        names = ["fileLength", "globalCodeIndex", "functionCount", "stringKindCount",
                 "identifierCount", "stringCount", "overflowStringCount", "stringStorageSize"]
        if v < 56:                          # 문자열 종류 표(stringKinds)가 없던 형식
            names = ["fileLength", "globalCodeIndex", "functionCount", "stringCount",
                     "overflowStringCount", "identifierCount", "stringStorageSize"]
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
        h.setdefault("stringKindCount", 0)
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
        if v < 56:
            take("smallStrings", h["stringCount"] * 4)
            take("overflowStrings", h["overflowStringCount"] * 8)
            take("identifierHashes", h["identifierCount"] * 4)
        else:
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
            f["info_offset"] = w2 & 0x1FFFFFF if v <= 96 else None
            if large is not None:
                f, flags = self._large_header(large)
            funcs.append(Function(id=i, flags=flags, name=None, **f))
        self.functions = funcs

    def _large_header(self, off):
        v, d = self.version, self.data
        if v <= 96:
            vals = struct.unpack_from("<7I", d, off)
            f = dict(offset=vals[0], param_count=vals[1], size=vals[2], name_id=vals[3], frame_size=vals[5])
            flag_off = off + 30
        elif v == 97:
            vals = struct.unpack_from("<5I", d, off)
            f = dict(offset=vals[0], param_count=vals[1], size=vals[2], name_id=vals[3], frame_size=vals[4])
            flag_off = off + 22
        else:
            # Offset, ParamCount, LoopDepth, BytecodeSize, FunctionName, NumberRegCount, NonPtrRegCount, FrameSize
            vals = struct.unpack_from("<8I", d, off)
            f = dict(offset=vals[0], param_count=vals[1], size=vals[3], name_id=vals[4], frame_size=vals[7])
            flag_off = off + 32 + (4 if v == 98 else 3)
        f["info_offset"] = flag_off + 1               # 예외 표는 큰 헤더 바로 뒤 (4바이트 정렬)
        return f, d[flag_off]

    # ---- 예외 처리 표 ----
    def exception_handlers(self, func):
        """[(start, end, target)] 함수 시작 기준 상대 오프셋. 안쪽 try 가 먼저 나온다."""
        if not func.flags & 0x08 or func.info_offset is None:
            return []
        pos = func.info_offset + (-func.info_offset % 4)
        try:
            count = self._u32(pos)
            if count > func.size:
                raise HBCError("함수 #%d: 예외 처리 표가 손상됨" % func.id)
            return [struct.unpack_from("<III", self.data, pos + 4 + i * 12) for i in range(count)]
        except struct.error:
            raise HBCError("함수 #%d: 예외 처리 표가 파일 범위를 벗어남" % func.id)

    # ---- switch 점프 테이블 ----
    def switch_table(self, func, ins):
        """(기본 대상, [(case 값, 대상)]). 대상은 함수 시작 기준 상대 오프셋.
        StringSwitchImm 의 case 값은 string_id, 나머지는 정수."""
        v = [x for _, x, _ in ins.operands]
        if ins.name == "StringSwitchImm":
            rel, default, count = v[2], v[3], v[4]
        else:
            rel, default, count = v[1], v[2], v[4] - v[3] + 1
        pos = func.offset + ins.offset + rel
        pos += -pos % 4
        step = 8 if ins.name == "StringSwitchImm" else 4
        if count < 0 or pos + count * step > len(self.data):
            raise HBCError("함수 #%d +0x%x: switch 표가 파일 범위를 벗어남" % (func.id, ins.offset))
        if step == 8:
            pairs = struct.iter_unpack("<Ii", self.data[pos:pos + count * 8])
            cases = [(sid, ins.offset + t) for sid, t in pairs]
        else:
            cases = [(v[3] + i, ins.offset + t[0])
                     for i, t in enumerate(struct.iter_unpack("<i", self.data[pos:pos + count * 4]))]
        return ins.offset + default, cases

    # ---- 레지스터 사용과 제어 흐름 ----
    def this_reg(self, func):
        """이 함수가 호출할 때 this 를 넣는 레지스터 번호. 프레임이 작아 호출할 수 없으면 None."""
        r = func.frame_size - this_reg_distance(self.version)
        return r if r >= 0 else None

    def reg_effects(self, func, ins):
        """(읽는 레지스터 집합, 쓰는 레지스터 집합)."""
        types = [t for t, _, _ in ins.operands]
        regs = {i: v for i, (t, v, _) in enumerate(ins.operands) if t in ("Reg8", "Reg32")}
        writes, reads = set(), set(regs)
        if has_dst(ins.name, types):
            writes.add(0)
            if not ins.name.startswith(IN_OUT_DST):
                reads.discard(0)
        for i, also_read in EXTRA_WRITES.get(ins.name, ()):
            writes.add(i)
            if not also_read:
                reads.discard(i)
        r, w = {regs[i] for i in reads}, {regs[i] for i in writes}
        top = self.this_reg(func)
        if ins.name in FRAME_CALLS and top is not None:
            first = 1 if ins.name.startswith("CallBuiltin") else 0
            argc = ins.operands[FRAME_CALLS[ins.name]][1]
            r |= {top - k for k in range(first, min(argc, top + 1))}
        elif ins.name == "CallWithNewTargetLong" and top is not None:
            r |= set(range(top + 1))                 # 인자 개수가 레지스터에 있어 모두 읽는다고 본다
        return r, w

    def catch_points(self, func, code):
        """디컴파일러에 catch 로 가는 흐름을 넣을 지점 [(명령 오프셋, 핸들러 오프셋)].

        예외는 try 안 어디서든 날 수 있지만 모든 명령에 분기를 넣으면 읽을 수 없다.
        핸들러가 받는 레지스터 값이 달라지는 곳(그 try 에 처음 들어온 곳, 핸들러가 읽는
        레지스터를 쓴 직후)에만 넣어도 핸들러에 도달하는 값은 빠지지 않는다."""
        table = self.exception_handlers(func)
        if not table or not code:
            return []
        index = {ins.offset: i for i, ins in enumerate(code)}
        active = [next((t for s, e, t in table if s <= ins.offset < e and t in index), None) for ins in code]
        effects = [self.reg_effects(func, ins) for ins in code]
        succ = []
        for i, ins in enumerate(code):
            out = [] if ins.name in END_OPS else [ins.offset + ins.size]
            if ins.name in SWITCH_OPS:
                default, cases = self.switch_table(func, ins)
                out += [default] + [t for _, t in cases]
            else:
                out += [ins.offset + v for t, v, _ in ins.operands if t.startswith("Addr")]
            if active[i] is not None:
                out.append(active[i])
            succ.append([index[o] for o in out if o in index])
        live = [set() for _ in code]                 # 명령 직전에 살아 있는 레지스터
        changed = True
        while changed:
            changed = False
            for i in range(len(code) - 1, -1, -1):
                r, w = effects[i]
                after = set().union(*(live[j] for j in succ[i])) if succ[i] else set()
                new = r | (after - w)
                if active[i] is not None:            # 예외가 나면 쓰기 전에 빠져나갈 수 있다
                    new |= live[index[active[i]]]
                if new != live[i]:
                    live[i], changed = new, True
        points, prev = [], None
        for i, ins in enumerate(code):
            t = active[i]
            if t is not None and (t != prev or effects[i - 1][1] & live[index[t]]):
                points.append((ins.offset, t))
            prev = t
        return points

    # ---- 문자열 ----
    def _parse_strings(self):
        d, v = self.data, self.version
        small, ovf, base = (self.segments["smallStrings"], self.segments["overflowStrings"],
                            self.segments["stringStorage"])
        self.string_layout, self.strings, self.string_is_identifier = [], [], []
        for i in range(self.header["stringCount"]):
            e = self._u32(small + i * 4)
            utf16 = e & 1
            if v >= 56:
                soff, length = (e >> 1) & 0x7FFFFF, e >> 24
            else:
                soff, length = (e >> 2) & 0x3FFFFF, e >> 24
                self.string_is_identifier.append(bool(e & 2))
            if length == 0xFF:
                soff, length = struct.unpack_from("<II", d, ovf + soff * 8)
            size = length * (2 if utf16 else 1)
            start = base + soff
            raw = d[start:start + size]
            self.strings.append(raw.decode("utf-16-le", errors="surrogatepass") if utf16
                                else raw.decode("latin-1"))
            self.string_layout.append([start, size, utf16])
        if v < 56:
            return self._name_functions()
        # string kind (런 길이 인코딩): 상위 비트 = 종류(0 이면 String, 아니면 Identifier), 나머지 = 개수
        bits = 30 if v <= 70 else 31                  # v70 까지는 종류가 2비트 (Predefined 포함)
        self.string_is_identifier = []
        kb = self.segments["stringKinds"]
        for i in range(self.header["stringKindCount"]):
            e = self._u32(kb + i * 4)
            n = e & ((1 << bits) - 1)
            if len(self.string_is_identifier) + n > len(self.strings):
                raise HBCError("문자열 종류 표가 문자열 개수와 맞지 않음 (손상되었거나 지원하지 않는 형식)")
            self.string_is_identifier += [bool(e >> bits)] * n
        self.string_is_identifier += [False] * (len(self.strings) - len(self.string_is_identifier))
        self._name_functions()

    def _name_functions(self):
        for f in self.functions:
            f.name = self.strings[f.name_id] if f.name_id < len(self.strings) else ""

    # ---- 디스어셈블 ----
    def disassemble(self, func):
        d, end = self.data, func.offset + func.size
        if end > len(d):
            raise HBCError("함수 #%d: 코드가 파일 범위를 벗어남" % func.id)
        pos, out = func.offset, []
        while pos < end:
            opcode = d[pos]
            if opcode >= len(self.opcodes):
                raise HBCError("함수 #%d +0x%x: 알 수 없는 opcode 0x%02x" % (func.id, pos - func.offset, opcode))
            name, types, meanings = self.opcodes[opcode]
            p = pos + 1
            if p + sum(OPERAND_SIZES[t] for t in types) > end:
                raise HBCError("함수 #%d +0x%x: 명령이 함수 끝을 넘어감" % (func.id, pos - func.offset))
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
            return "'" + (s.replace("\\", "\\\\").replace("'", "\\'")
                          .replace("\n", "\\n").replace("\r", "\\r")) + "'"
        if k == "n":
            return str(int(val)) if isinstance(val, float) and val.is_integer() and abs(val) < 1e15 else repr(val)
        return {"u": "undefined", "z": "null"}.get(k, "true" if val else "false")

    def literal(self, ins):
        """NewObjectWithBuffer / NewArrayWithBuffer 의 리터럴. 항목은 (종류, 값).
        반환: ("Array", [항목]) 또는 ("Object", [(키, 항목)]). 해당 없거나 읽을 수 없으면 None."""
        try:
            vals = [v for _, v, _ in ins.operands]
            if ins.name.startswith("NewArrayWithBuffer"):
                seg = "arrayBuffer" if self.version < 97 else "literalValueBuffer"
                return "Array", self._parse_literals(seg, vals[3], vals[2])
            if ins.name.startswith("NewObjectWithBuffer"):
                if self.version < 97:
                    n, kidx, vidx = vals[2], vals[3], vals[4]
                    keys = self._parse_literals("objKeyBuffer", kidx, n, True)
                    values = self._parse_literals("objValueBuffer", vidx, n)
                else:
                    shape, vidx = vals[-2:]     # NewObjectWithBufferAndParent 는 그 앞에 부모 레지스터가 더 있다
                    koff, n = struct.unpack_from("<II", self.data, self.segments["objShapeTable"] + shape * 8)
                    keys = self._parse_literals("objKeyBuffer", koff, n, True)
                    values = self._parse_literals("literalValueBuffer", vidx, n)
                return "Object", list(zip(keys, values))
        except Exception:
            return None
        return None

    def literal_text(self, ins):
        """리터럴 내용을 텍스트로. (종류, 텍스트) 또는 None."""
        lit = self.literal(ins)
        if lit is None:
            return None
        if lit[0] == "Array":
            return "Array", "[" + ", ".join(self._lit_text(x) for x in lit[1]) + "]"
        return "Object", "{" + ", ".join("%s: %s" % (self._lit_text(k), self._lit_text(x)) for k, x in lit[1]) + "}"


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
    try:
        hf = HBCFile(args.bundle)
    except HBCError as e:
        print("[!] %s" % e)
        return 1
    print("지원     : 예")
    print("함수     : %d" % len(hf.functions))
    print("문자열   : %d" % len(hf.strings))
    print("Ghidra   : Hermes:LE:32:v%d" % ver)
    print("프로세서 : cd processor && python gen_hermes_sleigh.py -v %d --ghidra <GHIDRA_HOME>" % ver)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
