#!/usr/bin/env python3
"""
extract_opcodes.py - Meta Hermes 소스(MIT)의 BytecodeList.def 에서 버전별 opcode 표를 뽑아
processor/hermes_opcodes.json 에 추가한다. 외부 의존성 없음 (git 과 파이썬 표준 라이브러리).

사용법:
    git clone --filter=blob:none --no-checkout https://github.com/facebook/hermes.git
    python tools/extract_opcodes.py --hermes ./hermes --list          # 저장소에 있는 버전과 출처 보기
    python tools/extract_opcodes.py --hermes ./hermes -v 100          # v100 추가
    python tools/extract_opcodes.py --hermes ./hermes -v 100 --commit 100=<sha>   # 특정 커밋 지정

출처 선택 규칙:
  1) 그 버전이 들어간 릴리스 태그가 있으면, 가장 많은 태그가 쓰는 BytecodeList.def 를 쓴다.
  2) 태그가 없으면 그 버전 번호를 가진 가장 최근 커밋을 쓴다 (개발 브랜치일 수 있으니 확인 필요).
이미 표에 있는 버전은 --force 없이는 덮어쓰지 않는다.
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, "..", "processor", "hermes_opcodes.json")
DEF_PATH = "include/hermes/BCGen/HBC/BytecodeList.def"
VERSION_FILES = ("include/hermes/BCGen/HBC/BytecodeVersion.h",
                 "include/hermes/BCGen/HBC/BytecodeFileFormat.h")
JUMP_REST = {1: [], 2: ["Reg8"], 3: ["Reg8", "Reg8"]}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True,
                          text=True, encoding="utf-8", errors="replace").stdout


def version_at(repo, ref):
    for p in VERSION_FILES:
        m = re.search(r"BYTECODE_VERSION\s*=\s*(\d+)", git(repo, "show", "%s:%s" % (ref, p)))
        if m:
            return int(m.group(1))
    return None


MEANING = {"STRING": "string_id", "FUNCTION": "function_id", "BIGINT": "bigint_id"}


# BytecodeList.def 에 OPERAND_FUNCTION_ID 표시가 없지만 설명상 함수 번호인 오퍼랜드
EXTRA_MEANING = {"CreateBaseClass": {3: "function_id"}, "CreateBaseClassLongIndex": {3: "function_id"},
                 "CreateDerivedClass": {4: "function_id"}, "CreateDerivedClassLongIndex": {4: "function_id"}}


def parse_annotations(text):
    """OPERAND_STRING_ID(name, n) 등 -> {name: {operand_index(0부터): meaning}}"""
    ann = {}
    for m in re.finditer(r"^\s*OPERAND_(STRING|FUNCTION|BIGINT)_ID\(\s*(\w+)\s*,\s*(\d+)\s*\)", text, re.M):
        ann.setdefault(m.group(2), {})[int(m.group(3)) - 1] = MEANING[m.group(1)]
    return ann


def with_meanings(ops, own, inherited):
    """[[name, types]] 에 오퍼랜드 의미를 붙인다. 그 버전에 주석이 없으면 같은 이름의 다른 버전 주석을 쓴다."""
    out = []
    for name, types in ops:
        src = own.get(name) or inherited.get(name) or EXTRA_MEANING.get(name) or {}
        mm = [src.get(i) for i in range(len(types))]
        out.append([name, types, mm] if any(mm) else [name, types])
    return out


def inherited_meanings(table):
    inh = {}
    for d in table["versions"].values():
        for e in d["opcodes"]:
            if len(e) > 2:
                inh.setdefault(e[0], {i: m for i, m in enumerate(e[2]) if m})
    return inh


def parse_def(text):
    """BytecodeList.def -> [[name, [operand types]], ...] (opcode 번호 = 순서)."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    lines, skip = [], False
    for ln in text.split("\n"):
        s = ln.split("//")[0]
        if skip or s.lstrip().startswith("#"):          # 매크로 정의(#define ... \) 는 건너뜀
            skip = s.rstrip().endswith("\\")
            continue
        lines.append(s)
    ops = []
    for m in re.finditer(r"\b(?:DEFINE_OPCODE_(\d)|DEFINE_JUMP_(\d))\s*\(([^)]*)\)", "\n".join(lines)):
        args = [a.strip() for a in m.group(3).split(",") if a.strip()]
        if m.group(1) is not None:
            ops.append([args[0], args[1:]])
        else:
            rest = JUMP_REST[int(m.group(2))]
            ops.append([args[0], ["Addr8"] + rest])
            ops.append([args[0] + "Long", ["Addr32"] + rest])
    return ops


def collect(repo):
    """{version: {def_text_sig: {"ops":..., "tags":[...], "commits":[(ts, sha)]}}}"""
    out = {}

    def add(ref, is_tag, ts):
        v = version_at(repo, ref)
        if v is None:
            return
        text = git(repo, "show", "%s:%s" % (ref, DEF_PATH))
        if not text:
            return
        ops = parse_def(text)
        sig = json.dumps(ops)
        e = out.setdefault(v, {}).setdefault(sig, {"ops": ops, "ann": parse_annotations(text),
                                                   "tags": [], "commits": []})
        sha = git(repo, "rev-list", "-n", "1", ref).strip()
        if is_tag:
            e["tags"].append((ref, sha))
        else:
            e["commits"].append((ts, sha))

    for t in git(repo, "tag").split():
        add(t, True, 0)
    log = git(repo, "log", "--all", "--format=%H %ct", "--", DEF_PATH, *VERSION_FILES)
    for line in log.splitlines():
        if line.strip():
            sha, ts = line.split()
            add(sha, False, int(ts))
    return out


def choose(cands):
    tagged = [e for e in cands.values() if e["tags"]]
    if tagged:
        e = max(tagged, key=lambda x: len(x["tags"]))
        return e["ops"], e["ann"], e["tags"][0][1], "릴리스 태그 %d개 (%s 등)" % (len(e["tags"]), e["tags"][0][0])
    e = max(cands.values(), key=lambda x: max(c[0] for c in x["commits"]))
    ts, sha = max(e["commits"])
    return e["ops"], e["ann"], sha, "태그 없음 - 최근 커밋 (확인 필요)"


def main():
    ap = argparse.ArgumentParser(description="Hermes opcode 표 추출기")
    ap.add_argument("--hermes", required=True, help="facebook/hermes git 저장소 경로")
    ap.add_argument("-v", "--versions", default="", help="추가할 버전 (쉼표 구분)")
    ap.add_argument("--commit", action="append", default=[], help="버전=커밋 로 출처 직접 지정")
    ap.add_argument("--list", action="store_true", help="저장소의 버전과 후보 출처만 출력")
    ap.add_argument("--force", action="store_true", help="표에 있는 버전도 덮어쓰기")
    args = ap.parse_args()

    with open(TABLE, encoding="utf-8") as fp:
        table = json.load(fp)
    overrides = dict(x.split("=", 1) for x in args.commit)

    if args.list:
        for v, cands in sorted(collect(args.hermes).items()):
            _, _, sha, why = choose(cands)
            mark = "표에 있음" if str(v) in table["versions"] else ""
            print("v%-4d 후보 %2d개  %s  %s  %s" % (v, len(cands), sha[:12], why, mark))
        return

    wanted = [int(x) for x in args.versions.split(",") if x.strip()]
    if not wanted:
        sys.exit("[!] -v 로 추가할 버전을 지정하세요 (--list 로 확인)")
    allc = None
    for v in wanted:
        if str(v) in table["versions"] and not args.force:
            print("[=] v%d 은 이미 표에 있음 (덮어쓰려면 --force)" % v)
            continue
        if str(v) in overrides:
            sha = overrides[str(v)]
            if version_at(args.hermes, sha) != v:
                sys.exit("[!] %s 의 BYTECODE_VERSION 이 %d 이 아님" % (sha, v))
            text = git(args.hermes, "show", "%s:%s" % (sha, DEF_PATH))
            ops, ann, why = parse_def(text), parse_annotations(text), "직접 지정"
        else:
            allc = allc or collect(args.hermes)
            if v not in allc:
                sys.exit("[!] 저장소에서 v%d 를 찾지 못함" % v)
            ops, ann, sha, why = choose(allc[v])
        ops = with_meanings(ops, ann, inherited_meanings(table))  # 두 경로 모두 의미 부여
        table["versions"][str(v)] = {"source_commit": sha, "opcodes": ops}
        print("[+] v%d: opcode %d개, %s, %s" % (v, len(ops), sha[:12], why))

    vs = sorted(table["versions"].items(), key=lambda kv: int(kv[0]))
    lines = ["{", '  "_comment": ' + json.dumps(table["_comment"]) + ",", '  "versions": {']
    for i, (v, d) in enumerate(vs):
        lines.append('    %s: {"source_commit": %s, "opcodes": [' % (json.dumps(v), json.dumps(d["source_commit"])))
        lines.append(",\n".join("      " + json.dumps(o) for o in d["opcodes"]))
        lines.append("    ]}" + ("," if i < len(vs) - 1 else ""))
    lines += ["  }", "}"]
    with open(TABLE, "w", encoding="utf-8") as fp:
        fp.write("\n".join(lines) + "\n")
    print("[+] 저장 -> %s" % os.path.normpath(TABLE))


if __name__ == "__main__":
    main()
