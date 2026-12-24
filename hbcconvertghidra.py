#!/usr/bin/env python3
"""
hbcconvertghidra.py - Hermes(HBC) 번들을 Ghidra 분석용 패키지로 한 번에 변환한다.

사용법:
    python hbcconvertghidra.py index.android.bundle
    python hbcconvertghidra.py main.jsbundle -o out_dir

산출물 (<번들이름>.ghidra/):
    hermes_image.bin          Ghidra 에 임포트할 이미지 (번들 원본 바이트, base 0x0)
    hermes_ghidra.json        함수 메타(id/이름/offset/크기/호출 수/클로저/문자열/리터럴),
                              문자열 테이블 위치, 상호참조(문자열·클로저·호출) 목록
    out.hasm                  디스어셈블 텍스트 (grep 용)
    findings.tsv              먼저 볼 것: 키·비밀값, URL, 경로, 루팅·후킹 탐지, 인증서 고정 후보와 쓰는 함수
    modules.tsv               React Native 모듈 목록. 앱 코드로 보이는 모듈이 먼저 나온다 (모듈이 있는 번들만)
    HermesImportDisasm.java   Ghidra 임포터 스크립트 (ghidra_scripts/ 에서 복사)
    out.js                    (선택) --hermes-dec-js 를 주고 hermes-dec 가 설치돼 있으면 그 디컴파일 결과

외부 의존성 없음 (파이썬 표준 라이브러리 + 같은 폴더의 hbc.py, xref.py, flow.py, members.py, modules.py, findings.py).
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hbc import END_OPS, HBCFile, HBCError, SWITCH_OPS  # noqa: E402
from findings import write_findings  # noqa: E402
from modules import APP, module_kinds, write_modules  # noqa: E402
from xref import CLOSURE_OPS, build_refs  # noqa: E402

MAGIC = bytes.fromhex("c61fbc03c103191f")
HERE = os.path.dirname(os.path.abspath(__file__))
IMPORTER = os.path.join(HERE, "ghidra_scripts", "HermesImportDisasm.java")


MAX_STRINGS = 20
MAX_LITERALS = 5
MAX_LITERAL_LEN = 300
MAX_LITERAL_NOTE = 1000


def log(msg):
    print("[hbc2ghidra] " + msg, flush=True)


def tool(name):
    """외부 명령 위치. 없으면 None."""
    return shutil.which(name)


OPCODE_TABLE = os.path.join(HERE, "processor", "hermes_opcodes.json")


def supported_versions():
    """프로세서 생성기가 아는 HBC 버전 (processor/hermes_opcodes.json)."""
    try:
        with open(OPCODE_TABLE, encoding="utf-8") as fp:
            return sorted(int(v) for v in json.load(fp)["versions"])
    except Exception:
        return []


def check_bundle(path):
    with open(path, "rb") as fp:
        head = fp.read(12)
    if len(head) < 12 or head[:8] != MAGIC:
        sys.exit("[!] Hermes 바이트코드가 아닙니다 (매직 불일치). 평문 JS 번들이면 변환 없이 바로 읽으면 됩니다.")
    ver = struct.unpack("<I", head[8:12])[0]
    vers = supported_versions()
    log("HBC 버전: v%d" % ver)
    if vers and ver not in vers:
        log("경고: 이 툴체인의 프로세서 표에 v%d 가 없습니다 (지원: %s). "
            "Ghidra 프로세서를 만들 수 없으니 tools/extract_opcodes.py 로 표를 추가하세요."
            % (ver, ", ".join("v%d" % x for x in vers)))
    return ver


def run(cmd, what):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        sys.stderr.write(r.stdout[-3000:] + r.stderr[-3000:])
        sys.exit("[!] %s 실패." % what)
    return r



CALL_PREFIX = ("Call", "Construct")


def esc(v, n=None):
    v = v.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "\\r")
    return v if n is None or len(v) <= n else v[:n] + "..."


def short_literal(text):
    """디컴파일러 주석용 리터럴. C 주석을 끝내는 문자열은 끊어 쓴다."""
    text = text.replace("*/", "* /")
    return text if len(text) <= MAX_LITERAL_NOTE else text[:MAX_LITERAL_NOTE] + "... (전체는 out.hasm)"


def from_hbc(hf, hasm_path):
    """HBCFile 을 읽어 함수 메타와 명령 목록을 만들고, 디스어셈블 텍스트를 hasm_path 에 쓴다.
    반환: (함수 메타 목록, {함수 id: 명령 목록}, {주소: 리터럴 내용})"""
    funcs, codes, literals = [], {}, {}
    names = {f.id: f.name for f in hf.functions}
    with open(hasm_path, "w", encoding="utf-8", errors="backslashreplace") as out:  # 짝 없는 서로게이트
        out.write("; Hermes bytecode v%d, %d functions, %d strings\n" %
                  (hf.version, len(hf.functions), len(hf.strings)))
        for fn in hf.functions:
            meta = {"id": fn.id, "name": fn.name, "size": fn.size, "offset": fn.offset,
                    "calls": 0, "closures": [], "strings": [], "literals": [], "assigned_names": [], "label": fn.name,
                    "this_reg": hf.this_reg(fn), "switches": [], "catches": [], "noreturn_end": None}
            funcs.append(meta)
            out.write('\n=> [Function #%d "%s" of %d bytes]: %d params, frame size=%d  @ offset 0x%08x\n\n'
                      % (fn.id, esc(fn.name), fn.size, fn.param_count, fn.frame_size, fn.offset))
            try:
                code = hf.disassemble(fn)
            except HBCError as e:
                out.write("    ; ! %s\n" % e)
                log("경고: %s" % e)
                continue
            codes[fn.id] = code
            try:
                meta["catches"] = [[fn.offset + a, fn.offset + t] for a, t in hf.catch_points(fn, code)]
            except HBCError as e:
                log("경고: %s" % e)
            if code and code[-1].name not in END_OPS:
                meta["noreturn_end"] = fn.offset + code[-1].offset
            for ins in code:
                ops, txt, notes = [], [], []
                for t, v, m in ins.operands:
                    ops.append((m or t, v))
                    if m == "string_id" and v < len(hf.strings):
                        sv, ident = hf.strings[v], hf.string_is_identifier[v]
                        notes.append("String: '%s' (%s)" % (esc(sv, 200), "Identifier" if ident else "String"))
                        # 함수 주석에는 속성 이름(Identifier)이 아닌 문자열 상수만 모은다
                        if sv and not ident and len(meta["strings"]) < MAX_STRINGS and sv not in meta["strings"]:
                            meta["strings"].append(sv)
                    elif m == "function_id":
                        notes.append("Function: #%d %s" % (v, names.get(v, "?")))
                    elif t.startswith("Addr"):
                        notes.append("Address: %08x" % (ins.offset + v))
                    txt.append("%s: %s" % (m or t, v))
                if ins.name.startswith(CLOSURE_OPS):
                    fid = next((v for k, v in ops if k == "function_id"), None)
                    if fid is not None:
                        meta["closures"].append(fid)
                if ins.name.startswith(CALL_PREFIX):
                    meta["calls"] += 1
                if ins.name in SWITCH_OPS:
                    try:
                        default, cases = hf.switch_table(fn, ins)
                    except HBCError as e:
                        log("경고: %s" % e)
                    else:
                        is_str = ins.name == "StringSwitchImm"
                        lab = [("'%s'" % esc(hf.strings[c], 60) if is_str and c < len(hf.strings) else str(c), t)
                               for c, t in cases]
                        notes.append("Switch: %s, default -> %08x" % (
                            ", ".join("%s -> %08x" % x for x in lab), default))
                        meta["switches"].append({
                            "addr": fn.offset + ins.offset, "default": fn.offset + default, "string": is_str,
                            "cases": [[x, fn.offset + t] for x, t in lab]})
                lit = hf.literal_text(ins)
                if lit:
                    notes.append("%s: %s" % lit)
                    literals[fn.offset + ins.offset] = short_literal(lit[1])
                    if len(meta["literals"]) < MAX_LITERALS:
                        meta["literals"].append(lit[1] if len(lit[1]) <= MAX_LITERAL_LEN
                                                else lit[1][:MAX_LITERAL_LEN] + "...")
                out.write("==> %08x: <%s>: <%s>%s\n" % (ins.offset, ins.name, ", ".join(txt),
                                                         "".join("  # " + n for n in notes)))
    return funcs, codes, literals


def short_str(v, n=40):
    """디컴파일러 표시용 문자열 (제어문자 이스케이프, 길이 제한)."""
    v = v.encode("unicode_escape").decode("ascii", "replace").replace('"', "'")
    return v if len(v) <= n else v[:n] + "..."


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Hermes 번들 -> Ghidra 패키지 변환기")
    ap.add_argument("bundle", help="index.android.bundle / main.jsbundle 등 HBC 파일")
    ap.add_argument("-o", "--out", help="출력 폴더 (기본: <번들>.ghidra)")
    ap.add_argument("--hermes-dec-js", action="store_true",
                    help="(선택) hermes-dec 가 설치돼 있으면 그 디컴파일 결과 out.js 도 만든다")
    args = ap.parse_args()

    bundle = os.path.abspath(args.bundle)
    if not os.path.isfile(bundle):
        sys.exit("[!] 파일이 없습니다: " + bundle)
    ver = check_bundle(bundle)

    out = os.path.abspath(args.out or bundle + ".ghidra")
    os.makedirs(out, exist_ok=True)

    log("디스어셈블 중...")
    try:
        hf = HBCFile(bundle)
    except HBCError as e:
        sys.exit("[!] %s" % e)
    funcs, codes, literals = from_hbc(hf, os.path.join(out, "out.hasm"))
    log("함수 %d개, 명령 %d개" % (len(funcs), sum(len(c) for c in codes.values())))
    layout, string_names = hf.string_layout, hf.strings

    xrefs = build_refs(hf, funcs, codes)
    refs, modules = xrefs.refs, xrefs.modules
    if layout is not None:
        # 빈 문자열("")은 데이터로 정의할 수 없으므로 참조도 만들지 않는다
        refs = [r for r in refs if r[1] != "s" or (r[2] < len(layout) and layout[r[2]][1] > 0)]
    else:
        refs = [r for r in refs if r[1] != "s"]
    # 참조가 없는 문자열(객체·배열 리터럴 버퍼에서만 쓰이는 것 등)도 모두 정의해 둔다
    strings_table = {str(i): v for i, v in enumerate(layout or []) if v[1] > 0}
    kinds = {}
    for r in refs:
        kinds[r[1]] = kinds.get(r[1], 0) + 1
    log("상호참조: 문자열 %d, 클로저 %d, 호출 %d" % (kinds.get("s", 0), kinds.get("f", 0), kinds.get("c", 0)))
    listing = os.path.join(out, "modules.tsv")
    kinds, groups = module_kinds(xrefs)
    if modules:
        write_modules(listing, hf, funcs, codes, xrefs, kinds)
        log("React Native 모듈: %d개 (앱 후보 %d개, 묶음 %d개, modules.tsv)" % (
            len(modules), sum(kind == APP for kind, _ in kinds.values()), groups))
    elif os.path.isfile(listing):               # 같은 폴더에 다시 변환할 때 예전 목록을 남기지 않는다
        os.remove(listing)
    total, own = write_findings(os.path.join(out, "findings.tsv"), hf, funcs, codes, xrefs, kinds)
    log("먼저 볼 것: %s (라이브러리 %d줄 제외, findings.tsv)" % (
        ", ".join("%s %d" % x for x in own.items()), total - sum(own.values())))

    shutil.copyfile(bundle, os.path.join(out, "hermes_image.bin"))
    meta = {"source": os.path.basename(bundle), "hbc_version": ver,
            "language_id": "Hermes:LE:32:v%d" % ver, "functions": funcs,
            "strings_table": strings_table, "refs": refs,
            "var_calls": sorted(xrefs.var_calls.items()), "literal_notes": sorted(literals.items()),
            "call_names": sorted(xrefs.call_names.items()),
            "modules": [[m, fid, deps, xrefs.exports[m]] for m, (fid, deps) in sorted(modules.items())],
            "string_values": {str(i): short_str(v) for i, v in enumerate(string_names or [])}}
    with open(os.path.join(out, "hermes_ghidra.json"), "w", encoding="utf-8",
              errors="backslashreplace") as fp:      # 짝 없는 서로게이트는 \ud800 으로 쓴다 (JSON 표기와 같다)
        json.dump(meta, fp, ensure_ascii=False)

    if os.path.isfile(IMPORTER):
        shutil.copyfile(IMPORTER, os.path.join(out, os.path.basename(IMPORTER)))

    if args.hermes_dec_js:
        dec = tool("hbc-decompiler")
        if dec:
            log("hermes-dec 로 out.js 생성 중... (대형 번들은 오래 걸림)")
            run([dec, bundle, os.path.join(out, "out.js")], "hbc-decompiler")
        else:
            log("hbc-decompiler 를 찾지 못해 out.js 는 건너뜁니다 (선택 기능, pipx install hermes-dec).")

    log("완료 -> " + out)
    print("""
다음 단계 (Ghidra):
  1. processor/ 로 만든 Hermes 프로세서 모듈이 설치돼 있어야 합니다.
  2. File > Import > hermes_image.bin
       Format: Raw Binary, Language: Hermes:LE:32:v{v}, Base: 0x0
       (Options 에서 Length 가 파일 크기 전체인지 확인)
  3. CodeBrowser 로 연 뒤 자동 분석은 건너뜀
  4. Script Manager > HermesImportDisasm.java 실행 > hermes_ghidra.json 선택
""".format(v=ver))


if __name__ == "__main__":
    main()
