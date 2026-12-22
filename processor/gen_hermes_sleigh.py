#!/usr/bin/env python3
"""
gen_hermes_sleigh.py - Hermes opcode 표(hermes_opcodes.json)로 Ghidra용 Hermes 프로세서 모듈을 생성한다.

opcode 표는 Meta Hermes(MIT) 소스의 BytecodeList.def 에서 추출한 것이다 (tools/extract_opcodes.py).
외부 의존성 없음 (파이썬 표준 라이브러리만 사용).

사용법:
    python gen_hermes_sleigh.py                       # v96 생성
    python gen_hermes_sleigh.py -v 96,98              # 여러 버전
    python gen_hermes_sleigh.py --all                 # 표에 있는 전 버전
    python gen_hermes_sleigh.py --ghidra <GHIDRA_HOME>   # 생성 후 .sla 컴파일까지

산출물:
    ./Hermes/                      <- <GHIDRA_HOME>/Ghidra/Processors/Hermes 로 복사
        Module.manifest
        data/languages/Hermes.ldefs
        data/languages/HermesNN.slaspec / .pspec / .cspec (/ .sla)

설계:
  - 오퍼랜드마다 전용 토큰(크기별)을 두어 멀티바이트 값(UInt32, string_id 등)이
    리틀엔디안으로 정확히 표시되도록 했다.
  - Reg8 오퍼랜드만 r0..r255 레지스터로 매핑하고, UInt8 등은 숫자로 표시한다.
  - Ret            -> return
  - Jmp/JmpLong    -> 무조건 분기
  - 그 밖의 J* 분기 -> 조건 분기 (fall-through 유지, Function Graph 가 올바르게 그려짐)
  - 나머지 opcode 는 이름 그대로의 사용자 정의 연산(pcodeop) 호출로 표현한다.
  - *SwitchImm     -> 점프 테이블을 읽는 간접 분기 (디컴파일러가 switch 로 복원)
  - SaveGenerator  -> 재개 지점으로 가는 조건 분기 (yield)
  - 인자를 프레임 끝 레지스터로 넘기는 호출(Call, Construct, CallBuiltin 등)과 try/catch 는
    명령만 봐서는 알 수 없으므로, 임포터가 컨텍스트 레지스터에 넣어 주는 값을 쓴다.
      hasframe/top : 이 함수가 호출할 때 this 를 넣는 레지스터 번호
      intry/catchto: 이 명령 앞에서 예외가 나면 갈 catch 블록 주소
      last         : 돌아오지 않는 호출로 끝나는 함수의 마지막 명령 (뒤로 흐르지 않게 막는다)
    값이 없으면(임포터를 돌리지 않으면) 인자 개수만 표시한다.
"""
import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from hbc import EXTRA_WRITES, FRAME_CALLS, IN_OUT_DST, SWITCH_OPS, has_dst  # noqa: E402

TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hermes_opcodes.json")

SIZES = {"Reg8": 1, "UInt8": 1, "Addr8": 1, "UInt16": 2,
         "Reg32": 4, "UInt32": 4, "Addr32": 4, "Imm32": 4, "Double": 8}
SIGNED = {"Addr8", "Addr32", "Imm32"}


_TABLE_CACHE = None


def _table():
    global _TABLE_CACHE
    if _TABLE_CACHE is None:
        with open(TABLE, encoding="utf-8") as fp:
            _TABLE_CACHE = json.load(fp)["versions"]
    return _TABLE_CACHE


def load_opcodes(ver):
    """[(opcode, name, [operand types])] 목록."""
    t = _table().get(str(ver))
    if t is None:
        sys.exit("[!] v%d opcode 표가 없습니다 (지원: %s). tools/extract_opcodes.py 로 추가하세요."
                 % (ver, ", ".join(sorted(_table(), key=int))))
    out = []
    for i, e in enumerate(t["opcodes"]):
        name, ops = e[0], e[1]
        meanings = e[2] if len(e) > 2 else [None] * len(ops)
        out.append((i, name, ops, meanings))
    return out


# 프레임 인자를 모두 나열하는 최대 개수(this 포함). 넘으면 "이름_MoreArgs(인자 개수, 앞쪽 인자...)" 로 표시한다.
# Ghidra 11.3.2 네이티브 디컴파일러는 p-code 연산 하나의 입력이 16개를 넘으면 초기화되지 않은 메모리를 읽고 죽는다.
# CALLOTHER 는 연산 번호가 입력 하나를 차지하므로, 나머지(호출 대상, new.target, 인자 개수)를 합쳐 16개가 넘지 않게 한다.
MAX_FRAME_ARGS = 12
CONST_OPS = {"LoadConstUndefined": "undefined", "LoadConstNull": "null", "LoadConstTrue": "true",
             "LoadConstFalse": "false", "LoadConstEmpty": "empty"}


CMP_JUMPS = ("LessEqual", "GreaterEqual", "Less", "Greater", "StrictNotEqual", "StrictEqual",
             "NotEqual", "Equal")


def known_versions():
    return sorted(int(v) for v in _table())


def pcode_name(name):
    """같은 동작의 Short/Long 변형은 하나의 이름으로 (GetByIdShort -> GetById)."""
    for suf in ("LongIndex", "Short", "Long"):
        if name.endswith(suf) and len(name) > len(suf):
            return name[:-len(suf)]
    return name


def cond_jump(name):
    """조건 분기 -> (pcodeop 이름, 반전 여부)."""
    n = name[:-4] if name.endswith("Long") else name
    if n == "JmpTrue":
        return "truthy", False
    if n == "JmpFalse":
        return "truthy", True
    if n == "JmpUndefined":
        return "isUndefined", False
    if n.startswith("Jmp"):                     # JmpTypeOfIs, JmpBuiltinIs 등
        return n[3:], False
    n = n[1:]                                   # J 제거
    neg = n.startswith("Not")
    if neg:
        n = n[3:]
    if n.endswith("N"):                         # 숫자 전용 변형 (JLessN)
        n = n[:-1]
    if n == "StrictNotEqual":
        return "StrictEqual", not neg
    if n == "NotEqual":
        return "Equal", not neg
    return n, neg


# 결과에 영향이 없는 인라인 캐시 인덱스 오퍼랜드 (Get/Put*ById 의 UInt8)
def is_cache_index(name, ops, i):
    return ("ById" in name and ops[i] == "UInt8" and i == 2 and len(ops) == 4)


def semantics(name, ops, fields, pcodeops, meanings=None, frame_args=None, more_args=False):
    """명령의 p-code. 값은 8바이트 레지스터, JS 연산은 사용자 정의 pcodeop 호출로 표현한다.
    상수 오퍼랜드는 4바이트 이상 임시값으로 넘겨, 디컴파일러가 숫자(와 equate 이름)로 보이게 한다."""

    def op(n):
        pcodeops.add(n)
        return n

    dst = has_dst(name, ops)
    pre = []

    meanings = meanings or [None] * len(ops)

    def val(i):
        t = ops[i]
        if t in ("Reg8", "Reg32"):
            return fields[i]
        space = {"string_id": "strs", "function_id": "fnid"}.get(meanings[i])
        if space:
            # 문자열·함수 id 는 전용 주소 공간의 위치로 표현 -> 임포터가 그 주소에 이름 라벨을 붙인다
            if SIZES[t] < 4:
                pre.append("local t%d:%d = %s; local k%d:4 = zext(t%d);" % (i, SIZES[t], fields[i], i, i))
            else:
                pre.append("local k%d:4 = %s;" % (i, fields[i]))
            return "*[%s]:1 k%d" % (space, i)
        if t.startswith("Addr") and fields[i] in ("rel8", "rel32"):
            pre.append("local k%d:4 = inst_start;" % i)
            return "k%d" % i
        size = max(SIZES[t], 4)
        if SIZES[t] < size:
            ext = "sext" if t in SIGNED else "zext"
            pre.append("local t%d:%d = %s; local k%d:%d = %s(t%d);" % (i, SIZES[t], fields[i], i, size, ext, i))
        else:
            pre.append("local k%d:%d = %s;" % (i, size, fields[i]))
        return "k%d" % i

    def args(idxs):
        return ", ".join(val(i) for i in idxs if not is_cache_index(name, ops, i))

    def emit(s):
        return " ".join(pre + [s])

    if name == "Ret":
        return "rv = %s; return [pc];" % fields[0]
    if name in ("Jmp", "JmpLong"):
        return "goto %s;" % fields[0]
    if name.startswith("J") and ops and ops[0].startswith("Addr"):
        fn, neg = cond_jump(name)
        a_ = args(range(1, len(ops)))
        return emit("local c:1 = %s(%s); if (c %s 0) goto %s;" % (op(fn), a_, "==" if neg else "!=", fields[0]))
    if name == "Mov":
        return "%s = %s;" % (fields[0], fields[1])
    if name == "LoadConstZero":
        return "%s = 0;" % fields[0]
    if name in CONST_OPS:
        return "%s = %s();" % (fields[0], op(CONST_OPS[name]))
    if name in ("LoadConstUInt8", "LoadConstInt", "LoadConstDouble"):
        v = val(1)
        return emit("%s = %s;" % (fields[0], v) if name == "LoadConstDouble"
                    else "%s = %s(%s);" % (fields[0], "sext" if name == "LoadConstInt" else "zext", v))
    if name.startswith("LoadConstString"):
        v = val(1)
        return emit("%s = %s(%s);" % (fields[0], op("String"), v))
    if name.startswith("LoadConstBigInt"):
        v = val(1)
        return emit("%s = %s(%s);" % (fields[0], op("BigInt"), v))
    if name == "Throw":
        return "%s(%s); return [pc];" % (op("Throw"), fields[0])
    if name == "Unreachable":
        return "%s(); return [pc];" % op("Unreachable")
    if name in SWITCH_OPS:
        # fields: 표 주소와 기본 분기는 하위 테이블(jt*, rel32_*)이 절대 주소로 계산한다
        if name == "StringSwitchImm":
            table, default, step, off = fields[2], fields[3], 8, 4
            first = "local n:4 = %s; local i:4 = %s(%s);" % (fields[4], op("StringSwitchIndex"), fields[0])
            guard = "if (i >= n) goto %s;" % default
        else:
            table, default, step, off = fields[1], fields[2], 4, 0
            first = "local v:4 = %s(%s); local i:4 = v - %s;" % (op("SwitchIndex"), fields[0], fields[3])
            guard = "if (i > %s - %s) goto %s;" % (fields[4], fields[3], default)
        return ("%s %s local p:4 = %s + i * %d + %d; local o:4 = *[ram]:4 p; "
                "local t:4 = inst_start + o; goto [t];" % (first, guard, table, step, off))
    if name.startswith("SaveGenerator"):
        return "local c:1 = %s(); if (c != 0) goto %s;" % (op("SaveGenerator"), fields[0])
    if name == "ResumeGenerator":
        return "%s = %s(); %s = %s();" % (fields[0], op("ResumeGenerator"), fields[1], op("ResumeIsReturn"))
    if name == "MovLong":
        return "%s = %s;" % (fields[0], fields[1])
    if name in EXTRA_WRITES:
        # 결과가 여럿인 명령: 첫 결과를 구한 뒤 나머지 레지스터를 "이름_출력" 연산으로 갱신한다
        outs = {i: rd for i, rd in EXTRA_WRITES[name]}
        ins_ = [i for i in range(1, len(ops)) if outs.get(i, True)]
        body = " ".join("local a%d:8 = %s;" % (i, fields[i]) for i in ins_)
        body += " local d:8 = %s(%s);" % (op(name), ", ".join("a%d" % i for i in ins_))
        if name.startswith(("CreateBaseClass", "CreateDerivedClass")):
            return emit("%s = %s(%s); %s = %s(%s);" % (
                fields[0], op(name.replace("LongIndex", "")), args(range(2, len(ops))),
                fields[1], op("HomeObject"), fields[0]))
        label = {("IteratorBegin", 1): "IteratorSource", ("IteratorNext", 1): "IteratorState",
                 ("GetPNameList", 2): "PNameIndex", ("GetPNameList", 3): "PNameSize",
                 ("GetNextPName", 3): "PNameIndex"}
        for i, rd in EXTRA_WRITES[name]:
            body += " %s = %s(%s);" % (fields[i], op(label[(name, i)]), "a%d, d" % i if rd else "d")
        return body + " %s = d;" % fields[0]
    pn = pcode_name(name)
    if frame_args is not None:
        ac = FRAME_CALLS[name]
        head = [val(i) for i in range(1, len(ops)) if i != ac]
        if more_args:
            head.append(val(ac))
            pn += "_MoreArgs"
        return emit("%s = %s(%s);" % (fields[0], op(pn), ", ".join(head + frame_args)))
    if dst and name.startswith(IN_OUT_DST):
        return "%s = %s(%s);" % (fields[0], op(pn), fields[0])
    if dst:
        a_ = args(range(1, len(ops)))
        return emit("%s = %s(%s);" % (fields[0], op(pn), a_))
    a_ = args(range(len(ops)))
    return emit("%s(%s);" % (op(pn), a_))


def gen_slaspec(ver):
    insns = load_opcodes(ver)
    max_ops = max(len(ops) for _, _, ops, _ in insns)
    regs = " ".join("r%d" % i for i in range(256))
    L = []
    a = L.append
    a("# Hermes bytecode v%d -- generated by gen_hermes_sleigh.py" % ver)
    a("# opcode table: facebook/hermes BytecodeList.def (MIT), commit %s" % _table()[str(ver)]["source_commit"])
    a("define endian=little;")
    a("define alignment=1;")
    a("define space ram type=ram_space size=4 default;")
    a("define space register type=register_space size=4;")
    a("define space strs type=ram_space size=4;   # address = string_id")
    a("define space fnid type=ram_space size=4;   # address = function_id")
    a("define register offset=0x0 size=4 [ pc sp ];")
    a("define register offset=0x10 size=8 [ rv ];")
    a("define register offset=0x1000 size=8 [ %s ];" % regs)
    a("")
    a("define register offset=0x100 size=12 [ ctx ];")
    a("# filled in by HermesImportDisasm.java")
    a("define context ctx hasframe=(0,0) noflow intry=(1,1) noflow last=(2,2) noflow top=(32,63) noflow catchto=(64,95) noflow;")
    a("")
    a("define token opc (8) op=(0,7);")
    for k in range(max_ops):
        a("define token tb%d (8)  R%d=(0,7) B%d=(0,7) SB%d=(0,7) signed NB%d=(0,7);" % (k, k, k, k, k))
        a("define token th%d (16) H%d=(0,15);" % (k, k))
        a("define token tw%d (32) W%d=(0,31) SW%d=(0,31) signed NW%d=(0,31);" % (k, k, k, k))
        a("define token tq%d (64) Q%d=(0,63);" % (k, k))
    a("")
    a("attach variables [ %s ] [ %s ];" % (" ".join("R%d" % k for k in range(max_ops)), regs))
    a("")
    a("rel8:  reloc is SB0 [ reloc = inst_start + SB0; ] { export *[ram]:1 reloc; }")
    a("rel32: reloc is SW0 [ reloc = inst_start + SW0; ] { export *[ram]:1 reloc; }")
    for k in range(1, max_ops):
        a("rel32_%d: reloc is SW%d [ reloc = inst_start + SW%d; ] { export *[ram]:1 reloc; }" % (k, k, k))
        a("jt%d: tbl is W%d [ tbl = (inst_start + W%d + 3) $and 0xfffffffc; ] { export *[const]:4 tbl; }" % (k, k, k))
    for k in range(max_ops):
        a("wr%d: off is W%d [ off = 0x1000 + W%d * 8; ] { export *[register]:8 off; }" % (k, k, k))
    a("catchdst: reloc is catchto [ reloc = catchto + 0; ] { export *[ram]:1 reloc; }")
    for k in range(MAX_FRAME_ARGS):
        a("arg%d: off is top [ off = 0x1000 + (top - %d) * 8; ] { export *[register]:8 off; }" % (k, k))
    a("")

    body_lines = []
    pcodeops = set()
    for opcode, name, ops, meanings in insns:
        disp, match = [], ["op=0x%02x" % opcode]
        for k, t in enumerate(ops):
            if k == 0 and t == "Addr8":
                field = "rel8"
            elif k == 0 and t == "Addr32":
                field = "rel32"
            elif t == "Addr32":
                field = "rel32_%d" % k
            elif name in SWITCH_OPS and k == (2 if name == "StringSwitchImm" else 1):
                field = "jt%d" % k
            elif t == "Reg8":
                field = "R%d" % k
            elif t == "Reg32":
                field = "wr%d" % k
            elif SIZES[t] == 1:
                field = ("SB%d" if t in SIGNED else "B%d") % k
            elif SIZES[t] == 2:
                field = "H%d" % k
            elif SIZES[t] == 4:
                field = ("SW%d" if t in SIGNED else "W%d") % k
            else:
                field = "Q%d" % k
            disp.append(field)
            match.append(field if t != "Reg32" else "W%d & %s" % (k, field))
        # Reg32 는 레지스터 번호로 표시한다 (하위 테이블 wr* 의 표시값은 내부 주소)
        d = ", ".join('"r"^W%d' % k if t == "Reg32" else disp[k] for k, t in enumerate(ops))
        m = " ; ".join(match)
        body = semantics(name, ops, disp, pcodeops, meanings)
        if name not in FRAME_CALLS:
            body_lines.append(":%s %s is %s { %s }" % (name, d, m, body))
            continue
        # 프레임 인자 호출: 인자 개수마다 생성자를 하나씩 만들어 인자 레지스터를 나열한다
        ac = FRAME_CALLS[name]
        body_lines.append(":%s %s is hasframe=0 & %s { %s }" % (name, d, m, body))
        first = 1 if name.startswith("CallBuiltin") else 0       # this 는 항상 undefined 라 프레임에 쓰지 않는다
        for argc in list(range(MAX_FRAME_ARGS + 1)) + [None]:
            ks = range(first, MAX_FRAME_ARGS if argc is None else argc)
            pat = list(match)
            tail = "".join(" & arg%d" % k for k in ks)
            pat[ac + 1] = (disp[ac] if argc is None else "%s & N%s=%d" % (disp[ac], disp[ac], argc)) + tail
            body = semantics(name, ops, disp, pcodeops, meanings, ["arg%d" % k for k in ks], argc is None)
            body_lines.append(":%s %s is hasframe=1 & %s { %s }" % (name, d, " ; ".join(pat), body))
    pcodeops.add("Exception")
    for n in sorted(pcodeops):
        a("define pcodeop %s;" % n)
    a("")
    a("# last instruction of a function that ends in a call which never returns")
    a(":^instruction is last=1 & instruction [ last=0; ] { build instruction; return [pc]; }")
    a("# inside try: add a flow edge to the catch block before the instruction")
    a(":^instruction is last=0 & intry=1 & catchdst & instruction [ intry=0; ] "
      "{ local e:1 = Exception(); if (e != 0) goto catchdst; build instruction; }")
    a("with : last=0 & intry=0 {")
    text = "\n".join(body_lines)
    L[:] = [ln for ln in L if not re.match(r"(rel32_|jt|wr)\d+:", ln)
            or re.search(r"\b%s\b" % ln.split(":")[0], text)]        # 쓰지 않는 하위 테이블은 뺀다
    L.extend(body_lines)
    a("}")
    return "\n".join(L) + "\n", len(insns)


PSPEC = """<?xml version="1.0" encoding="UTF-8"?>
<processor_spec>
  <programcounter register="pc"/>
  <register_data>
    <register name="ctx" hidden="true"/>
    <register name="hasframe" hidden="true"/>
    <register name="intry" hidden="true"/>
    <register name="last" hidden="true"/>
    <register name="top" hidden="true"/>
    <register name="catchto" hidden="true"/>
  </register_data>
</processor_spec>
"""

CSPEC = """<?xml version="1.0" encoding="UTF-8"?>
<compiler_spec>
  <data_organization>
    <pointer_size value="4"/>
  </data_organization>
  <global>
    <range space="ram"/>
    <range space="strs"/>
    <range space="fnid"/>
  </global>
  <stackpointer register="sp" space="ram"/>
  <default_proto>
    <prototype name="__hermes" extrapop="0" stackshift="0">
      <input>
      </input>
      <output>
        <pentry minsize="1" maxsize="8"><register name="rv"/></pentry>
      </output>
      <unaffected><register name="sp"/></unaffected>
    </prototype>
  </default_proto>
</compiler_spec>
"""


def ldefs(vers):
    items = []
    for v in vers:
        items.append("""  <language processor="Hermes" endian="little" size="32" variant="v{v}"
            version="1.1" slafile="Hermes{v}.sla" processorspec="Hermes{v}.pspec"
            id="Hermes:LE:32:v{v}">
    <description>React Native Hermes bytecode v{v}</description>
    <compiler name="default" spec="Hermes{v}.cspec" id="default"/>
  </language>""".format(v=v))
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<language_definitions>\n'
            + "\n".join(items) + "\n</language_definitions>\n")


def platform_dirs():
    """현재 OS·CPU에 맞는 Ghidra 네이티브 폴더 이름 (우선순위 순)."""
    import platform
    m = platform.machine().lower()
    arm = m in ("arm64", "aarch64") or m.startswith("armv8")
    if sys.platform.startswith("win"):
        return ["win_arm_64", "win_x86_64"] if arm else ["win_x86_64"]
    if sys.platform == "darwin":
        # Apple Silicon 에서 mac_arm_64 가 없으면 Rosetta 로 x86_64 실행 파일도 돈다
        return ["mac_arm_64", "mac_x86_64"] if arm else ["mac_x86_64"]
    return ["linux_arm_64"] if arm else ["linux_x86_64"]


def find_sleigh(ghidra_home):
    """sleigh 컴파일러 후보 명령 목록 (앞에서부터 시도). 다른 OS용 실행 파일은 고르지 않는다.

    네이티브 실행 파일 다음에 Ghidra 의 support 스크립트(Java SLEIGH 컴파일러)를 둔다.
    Apple Silicon 에서 mac_x86_64 실행 파일은 Rosetta 가 없거나 macOS 격리 속성(quarantine)이
    붙어 있으면 출력 없이 신호로 죽으므로, 그때 Java 컴파일러로 넘어간다.
    """
    base = os.path.join(ghidra_home, "Ghidra", "Features", "Decompiler", "os")
    exe = "sleigh.exe" if sys.platform.startswith("win") else "sleigh"
    cands = []
    for sub in platform_dirs():
        p = os.path.join(base, sub, exe)
        if os.path.isfile(p):
            cands.append([p])
    script = os.path.join(ghidra_home, "support", "sleigh.bat" if sys.platform.startswith("win") else "sleigh")
    if os.path.isfile(script):
        cands.append([script])
    return cands


def _killed_hint(cmd, rc):
    """네이티브 sleigh 가 신호로 죽었을 때 원인 안내."""
    msg = "[i] %s 가 신호 %d 로 종료됨" % (cmd[0], -rc)
    if sys.platform == "darwin":
        msg += (" -- macOS 격리 속성 또는 Rosetta 부재일 수 있습니다."
                " 해결: xattr -dr com.apple.quarantine <GHIDRA_HOME> / softwareupdate --install-rosetta")
    return msg


def compile_sla(cands, spec):
    """후보를 차례로 시도해 .sla 를 만든다. (성공 여부, 마지막 결과) 반환."""
    sla = spec[:-8] + ".sla"
    last = None
    for i, cmd in enumerate(cands):
        if os.path.exists(sla):
            os.remove(sla)                          # 이전 결과가 남아 성공으로 오인하지 않도록
        try:
            r = subprocess.run(cmd + [spec], capture_output=True, text=True)
        except OSError as e:                        # 실행 권한 없음, 아키텍처 불일치 등
            print("[i] %s 실행 실패: %s" % (cmd[0], e))
            continue
        last = r
        if r.returncode == 0 and os.path.isfile(sla):
            return True, r
        if r.returncode < 0:
            print(_killed_hint(cmd, r.returncode))
        if i + 1 < len(cands):
            print("[i] 다음 sleigh 컴파일러로 재시도: %s" % cands[i + 1][0])
    return False, last


def main():
    ap = argparse.ArgumentParser(description="Hermes Ghidra 프로세서 모듈 생성기")
    ap.add_argument("-v", "--versions", default="96", help="쉼표로 구분한 HBC 버전 (기본 96)")
    ap.add_argument("--all", action="store_true", help="표에 있는 전 버전")
    ap.add_argument("-o", "--out", default="Hermes", help="출력 폴더 (기본 ./Hermes)")
    ap.add_argument("--ghidra", help="GHIDRA_HOME. 주면 .sla 까지 컴파일")
    args = ap.parse_args()

    vers = known_versions() if args.all else [int(x) for x in args.versions.split(",") if x.strip()]
    lang = os.path.join(args.out, "data", "languages")
    os.makedirs(lang, exist_ok=True)
    with open(os.path.join(args.out, "Module.manifest"), "w", encoding="utf-8") as fp:
        fp.write("")

    for v in vers:
        text, n = gen_slaspec(v)
        with open(os.path.join(lang, "Hermes%d.slaspec" % v), "w", encoding="utf-8") as fp:
            fp.write(text)
        for ext, body in ((".pspec", PSPEC), (".cspec", CSPEC)):
            with open(os.path.join(lang, "Hermes%d%s" % (v, ext)), "w", encoding="utf-8") as fp:
                fp.write(body)
        print("[+] v%d: %d opcodes" % (v, n))
    # 같은 출력 폴더에 이전에 만든 버전도 언어 목록에 남긴다 (-v 96 뒤에 -v 89 를 돌려도 둘 다 보이도록)
    known = set(known_versions())
    present = set(vers)
    for f in os.listdir(lang):
        m = re.fullmatch(r"Hermes(\d+)\.slaspec", f)
        if m and int(m.group(1)) in known:
            present.add(int(m.group(1)))
    with open(os.path.join(lang, "Hermes.ldefs"), "w", encoding="utf-8") as fp:
        fp.write(ldefs(sorted(present)))
    if present != set(vers):
        print("[+] 언어 목록: " + ", ".join("v%d" % v for v in sorted(present)))

    if args.ghidra:
        cands = find_sleigh(args.ghidra)
        if not cands:
            sys.exit("[!] sleigh 컴파일러를 찾지 못했습니다: %s" % args.ghidra)
        for v in vers:
            spec = os.path.join(lang, "Hermes%d.slaspec" % v)
            ok, r = compile_sla(cands, spec)
            print("[%s] sleigh v%d" % ("+" if ok else "!", v))
            if not ok:
                if r is not None:
                    print(r.stdout[-2000:], r.stderr[-2000:])
                sys.exit(1)
    else:
        print("[i] .sla 는 Ghidra 가 처음 로드할 때 자동 컴파일되거나, --ghidra 로 미리 만들 수 있습니다.")
    print("[+] 완료 -> %s  (<GHIDRA_HOME>/Ghidra/Processors/ 아래로 복사)" % os.path.abspath(args.out))


if __name__ == "__main__":
    main()
