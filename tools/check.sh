#!/usr/bin/env bash
# 공개 전 전체 점검. 하나라도 실패하면 1로 끝난다.
#   tools/check.sh                      Ghidra 없이
#   tools/check.sh --ghidra <폴더>      실제 Ghidra 디컴파일까지.
#                                       그 Ghidra 의 Hermes 프로세서와 확장(gradle 이 있을 때)을 지금 소스로 다시 설치한다.
GHIDRA_DIR=
if [ "${1:-}" = --ghidra ]; then
    GHIDRA_DIR=$(cd "${2:?Ghidra 폴더를 지정하세요}" && pwd) || exit 1
elif [ $# -gt 0 ]; then
    echo "사용법: tools/check.sh [--ghidra <폴더>]"; exit 2
fi

cd "$(dirname "$0")/.." || exit 1
LOGS=$(mktemp -d) || exit 1
trap 'rm -rf "$LOGS"' EXIT
NAMES=()

# 통과 0, 건너뜀 77, 그 밖은 실패. 서로 영향을 주지 않는 단계라 동시에 돌린다.
step() {
    local n=${#NAMES[@]}
    NAMES+=("$1"); shift
    ( ( "$@" ) > "$LOGS/$n.log" 2>&1; echo $? > "$LOGS/$n.rc" ) &
}
skip() { echo "$1"; exit 77; }

# 이미 공개된 다른 브랜치는 고칠 수 없으므로 지금 브랜치의 이력만 본다.
authors() {
    [ "$(git rev-parse --is-shallow-repository)" = false ] || skip "얕은 클론이라 전체 이력을 볼 수 없음 (git fetch --unshallow)"
    local bad
    bad=$(git log --format='%h %an <%ae> / %cn <%ce>' |
        grep -vE '<[^>]*@users\.noreply\.github\.com> / .* <([^>]*@users\.noreply\.github\.com|noreply@github\.com)>$')
    [ -z "$bad" ] || { echo "noreply 가 아닌 이메일로 된 커밋:"; echo "$bad"; return 1; }
}
secrets() {
    command -v gitleaks >/dev/null || skip "gitleaks 없음 (맥: brew install gitleaks)"
    gitleaks git --no-banner --redact . && gitleaks dir --no-banner --redact .
}
private_words() { python3 tools/private_words.py scan; }
licenses() { python3 tools/license_check.py; }
docs() {
    python3 - <<'PY'
import os, re, subprocess, sys
bad = []
files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.md"],
                       capture_output=True, check=True).stdout.decode().split("\0")
for name in filter(os.path.exists, filter(None, files)):
    with open(name, encoding="utf-8") as f:
        text = re.sub(r"^```.*?^```", "", f.read(), flags=re.M | re.S)
    for line in text.splitlines():
        if re.match(r"#{1,6} .*#{2,6} ", line):
            bad.append("%s: 제목이 겹침: %s" % (name, line))
    for link in re.findall(r"\]\(([^)\s]+)\)", text):
        path = link.split("#")[0]
        if path and not re.match(r"[a-z]+:", path) and not os.path.exists(os.path.join(os.path.dirname(name), path)):
            bad.append("%s: 없는 파일로 가는 링크: %s" % (name, link))
print("\n".join(bad))
sys.exit(bool(bad))
PY
}
report() {
    local i rc fail=0 skipped=0
    for i in "${!NAMES[@]}"; do
        rc=$(cat "$LOGS/$i.rc" 2>/dev/null || echo 1)
        case $rc in
            0) echo "통과    ${NAMES[$i]}" ;;
            77) echo "건너뜀  ${NAMES[$i]}: $(tail -n 1 "$LOGS/$i.log")"; skipped=$((skipped + 1)) ;;
            *) echo "실패    ${NAMES[$i]}"; tail -n 40 "$LOGS/$i.log" | sed 's/^/        /'; fail=$((fail + 1)) ;;
        esac
    done
    echo "실패 $fail건, 건너뜀 $skipped건"
    [ $fail = 0 ]
}

unit() { python3 -m unittest tests/test_convert.py; }
ghidra() {
    [ -n "$GHIDRA_DIR" ] || skip "--ghidra <폴더> 를 주면 실행"
    python3 processor/gen_hermes_sleigh.py --all -o "$GHIDRA_DIR/Ghidra/Processors/Hermes" --ghidra "$GHIDRA_DIR" &&
        GHIDRA_HOME="$GHIDRA_DIR" python3 -m unittest tests/test_ghidra.py
}
extension() {
    [ -n "$GHIDRA_DIR" ] || skip "--ghidra <폴더> 를 주면 실행"
    command -v gradle >/dev/null || skip "gradle 없음 (맥: brew install gradle)"
    local installed="$GHIDRA_DIR/Ghidra/Extensions/HermesGhidra"
    rm -rf extension/dist
    gradle -q --no-daemon -p extension -PGHIDRA_INSTALL_DIR="$GHIDRA_DIR" &&
        rm -rf "$installed" && unzip -q extension/dist/*.zip -d "$GHIDRA_DIR/Ghidra/Extensions" &&
        GHIDRA_HOME="$GHIDRA_DIR" python3 -m unittest tests/test_extension.py
}

step "변환기 테스트" unit
step "실제 Ghidra 디컴파일 테스트" ghidra
step "문서 링크와 제목" docs
step "커밋 작성자 이메일" authors
step "비밀값(gitleaks)" secrets
step "공개 금지어" private_words
step "라이선스와 고지" licenses

wait
# 같은 Ghidra 에 설치하므로 프로세서 테스트가 끝난 뒤에 돌린다
step "확장 빌드와 테스트" extension
wait
# 다른 단계의 출력에도 금지어가 섞일 수 있어 전체를 가려서 내보낸다.
set -o pipefail
report | python3 tools/private_words.py mask
