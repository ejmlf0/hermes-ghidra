#!/usr/bin/env python3
"""
findings.py - 진단할 때 먼저 볼 문자열과 이름을 모아 findings.tsv 를 만든다 (hbcconvertghidra.py 가 쓴다).

키·비밀값, 서버 주소, API 경로, 루팅·후킹 탐지, 인증서 고정 후보를 그것을 쓰는 함수와 모듈까지 적는다.
글자 모양과 이름만 보고 고른 후보다. 실행 중에 만드는 값이나 네이티브 코드(.so, 프레임워크)에 있는 것은 나오지 않는다.
"""
import math
import re

from modules import APP, GROUP, INNER, LIBRARY, UNREACHED, cell, module_functions

SECRET, URL, PATH, ROOT, PIN = "키·비밀값", "URL", "경로", "루팅·후킹 탐지", "인증서 고정"
CATEGORIES = (SECRET, URL, PATH, ROOT, PIN)
HEADER = ("구분", "분류", "값", "단서", "함수", "모듈")
OUTSIDE = "모듈 밖"
MAX_VALUE = 300
MAX_PLACES = 8

# 모양만으로 알 수 있는 키
KEY_FORMATS = (
    ("개인 키", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY")),
    ("공개 키", re.compile(r"-----BEGIN [A-Z ]*PUBLIC KEY")),
    ("Google API 키", re.compile(r"AIza[\w-]{35}")),
    ("Firebase 서버 키", re.compile(r"AAAA[\w-]{7}:APA91[\w-]{20,}")),
    ("AWS 액세스 키", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("JWT", re.compile(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.")),
    ("Stripe 키", re.compile(r"\b[srp]k_(live|test)_\w{16,}")),
    ("GitHub 토큰", re.compile(r"\b(gh[pousr]_\w{36}|github_pat_\w{20,})")),
    ("Slack 토큰", re.compile(r"\bxox[abprs]-[\w-]{10,}")),
    ("인증 헤더", re.compile(r"^(Basic|Bearer) [\w+/=.-]{8,}$")),
)
# 이 이름의 속성에 넣은 문자열
KEY_NAME = re.compile(r"(api|app|access|private|public|secret|encrypt(ion)?|decrypt(ion)?|crypto|cipher|aes|des|rsa|"
                      r"hmac|sign(ing)?|auth|license|master|client|server|map)[-_ ]?key$|secret|passw(or)?d|passphrase|"
                      r"(^|[-_])pwd$|token$|credential|^authorization$|(^|[-_])(iv|salt)$|(?-i:[a-z0-9](Iv|IV|Salt)$)", re.I)
HASH_NAME = re.compile(r"hash|integrity|checksum|digest|sha[-_]?(1|256|384|512)|md5|^uid$", re.I)   # 파일의 해시 등
HEX_KEY = re.compile(r"([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{48}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})", re.I)
RANDOM = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
ALPHABET = re.compile(r"abcdef|ghijkl|mnopqr|012345", re.I)         # Base64 표 같은 글자 목록
# 번들에 넣은 그림, 글꼴, 압축 파일의 Base64 첫머리
FILE_DATA = re.compile(r"iVBORw0KGgo|/9j/|R0lGOD|UklGR|d09GM|AAEAAAA|T1RUTw|PHN2Zy|PD94bWw|JVBERi0|AGFzbQ|H4sI")
MAX_KEY = 4096                                                      # 이보다 긴 값은 키가 아니라 파일로 본다
ASSET = "__packager_asset"                                          # Metro 가 그림을 등록하는 객체의 속성

ADDRESS = re.compile(r"[a-z][a-z0-9+.-]*://[^\s/]\S*", re.I)
IP = re.compile(r"(\d{1,3}\.){3}\d{1,3}(:\d+)?(/\S*)?")
API_PATH = re.compile(r"/(?=.*[A-Za-z])[\w.~{}:@%$/-]{3,}(\?\S*)?")
NAMESPACE = "http://www.w3.org/"

ROOT_VALUE = re.compile(
    r"(^|/)(s?bin|xbin|local|failsafe|data)/(su|busybox|magisk|frida-server)$|^/(usr/)?s?bin/(sshd|bash)$|"
    r"/Applications/(Cydia|Sileo|Zebra|blackra1n|FakeCarrier|Icy|IntelliScreen|MxTube|RockApp|SBSettings|WinterBoard)"
    r"\.app|MobileSubstrate|^(/private)?/(var/lib/(apt|cydia|dpkg)|etc/apt)\b|/(private/)?var/(stash|jb)\b|"
    r"^(cydia|sileo|zbra|undecimus|filza|activator)://|com\.(noshufou\.android\.su|thirdparty\.superuser|topjohnwu|"
    r"koushikdutta\.superuser|kingroot|saurik|devadvance)|eu\.chainfire|supersu|superuser\.apk|\btest-keys\b|^ro\.(debuggable|secure)$|"
    r"/data/local/tmp|/proc/self/(maps|status)", re.I)
ROOT_NAME = re.compile(
    r"jail_?-?(br(o|ea)k|monkey)|(^|is|[-_])_?rooted|root_?-?(check|detect|beer|access|status)|magisk|superuser|cydia|"
    r"(?<![fl])frida(?!y)|(?<![a-z])xposed|(is|detect|check)_?(emulator|simulator|hook|debugge[rd]|tamper)|hook_?-?detect|trust_?fall|"
    r"free_?rasp|can_?mock_?location", re.I)
PIN_VALUE = re.compile(r"^sha(1|256)/[A-Za-z0-9+/]{27,43}=?$|-----BEGIN CERTIFICATE|^[\w./-]+\.(cer|crt|der|p12|pfx)$")
PIN_NAME = re.compile(r"(ssl|certs?|certificates?|pk|public_?key|key|tls)_?-?pin(s|ned|ner|ning)?(?![a-z])|"
                      r"pinn(ed|ing)_?-?(cert|domain|key|host)|public_?key_?hash|trust_?kit", re.I)


def _entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in map(text.count, set(text)))


def _is_random(text):
    """낱말로 된 이름은 같은 종류의 글자가 이어지고, 무작위 값은 대문자·소문자·숫자가 계속 바뀐다."""
    if HEX_KEY.fullmatch(text):
        return len(set(text.lower())) >= 8
    if len(text) > MAX_KEY or not RANDOM.fullmatch(text) or FILE_DATA.match(text) or ALPHABET.search(text) \
            or _entropy(text) < 4:
        return False
    kinds = ["0" if c.isdigit() else "A" if c.isupper() else "a" if c.islower() else "-" for c in text.rstrip("=")]
    if not {"0", "A", "a"} <= set(kinds):
        return False
    if sum(map(len, re.findall(r"[A-Z]?[a-z]{3,}", text))) >= 0.6 * len(text):      # 대부분이 낱말이다
        return False
    words = re.split(r"[-_/]", text)
    if len(words) > 2 and sum(bool(re.fullmatch(r"[A-Za-z]?[a-z]*|\d+", w)) for w in words) * 2 > len(words):
        return False
    return sum(a != b for a, b in zip(kinds, kinds[1:])) >= 0.4 * (len(kinds) - 1)


def _is_label(text, name):
    """키 이름이 붙었지만 화면 문구, 설정 이름, 자리 표시로 보이는 값인가. 숫자가 있으면 키일 수 있어 남긴다."""
    if any(c.isdigit() for c in text):
        return False
    if "." in name or any(ord(c) > 126 for c in text):      # 'login.password': '비밀번호' 같은 번역 표
        return True
    if text.startswith("<") or len(set(text)) == 1:         # <eos>, ******
        return True
    value, key = (re.sub(r"[^a-z0-9]", "", s.lower()) for s in (text, name))
    return value in key or key in value and ("." in text or "/" in text)     # API_KEY: 'api-key'


def match_value(text, name, app):
    """문자열 상수 하나를 (분류, 단서) 로. 해당 없으면 None.

    name 은 그 문자열을 담는 속성 이름. 모르면 None. 라이브러리에는 password: 'password' 같은 값이 많아
    app 이 아니면 키처럼 생긴 값만 고른다.
    """
    if PIN_VALUE.search(text):
        return PIN, "값의 모양"
    for label, pattern in KEY_FORMATS:
        if pattern.search(text):
            return SECRET, label
    if ROOT_VALUE.search(text):
        return ROOT, "값의 모양"
    if ADDRESS.fullmatch(text):
        return None if text.startswith(NAMESPACE) else (URL, name or "")
    if IP.fullmatch(text) and all(int(n) < 256 for n in re.split(r"[.:/]", text)[:4]):
        return URL, name or ""
    if name and KEY_NAME.search(name) and " " not in text and not _is_label(text, name):
        if len(text) >= 8 and any(c.isdigit() for c in text) or (app and len(text) >= 4):
            return SECRET, "속성 " + name
    if API_PATH.fullmatch(text) and "//" not in text:
        return PATH, name or ""
    if _is_random(text) and not (name and HASH_NAME.search(name)):
        return SECRET, "무작위처럼 보이는 값" + (" (속성 %s)" % name if name else "")
    return match_name(text) if len(text) <= 60 and " " not in text else None


def match_name(name):
    """속성, 함수 이름 하나를 (분류, 단서) 로. 해당 없으면 None."""
    if ROOT_NAME.search(name):
        return ROOT, "이름"
    if PIN_NAME.search(name):
        return PIN, "이름"
    return None


def match_key(text):
    """속성 이름으로 쓴 문자열 하나를 (분류, 단서) 로. {'https://...': 설정} 처럼 주소가 이름일 수 있다."""
    if ADDRESS.fullmatch(text) and not text.startswith(NAMESPACE):
        return URL, ""
    return match_name(text)


def _is_async_part(label, labels):
    """async 함수가 나뉜 조각(login_generator, login_body)이고, 이름이 같은 겉 함수나 본문이 따로 나오는가."""
    name, _, part = label.rpartition("_")
    return part == "body" and name in labels or part == "generator" and (name in labels or name + "_body" in labels)


def _used_strings(hf, code):
    """함수 하나가 쓰는 문자열. (문자열 번호, 그것을 담는 속성 이름 또는 None, 이름으로만 쓰는지)"""
    def text(i):
        return hf.strings[i] if i < len(hf.strings) else ""

    held = {}                       # 레지스터 -> 방금 넣은 문자열 상수
    items = None                    # 배열에 든 문자열의 속성 이름. 그림을 등록하는 함수에서는 파일 해시다
    for ins in code:
        ids = [v for _, v, meaning in ins.operands if meaning == "string_id"]
        regs = [v for t, v, _ in ins.operands if t.startswith("Reg")]
        lit = hf.literal(ins)
        if lit:
            pairs = lit[1] if lit[0] == "Object" else [(None, v) for v in lit[1]]
            for key, (kind, v) in pairs:
                if key and key[0] == "s":
                    yield key[1], None, True
                    if text(key[1]) == ASSET:
                        items = "hash"
                if kind == "s":
                    yield v, text(key[1]) if key and key[0] == "s" else items, False
        if ins.name.startswith("LoadConstString") and ids and regs:
            held[regs[0]] = ids[0]
            yield ids[0], None, False
            continue
        for i in ids:
            yield i, None, True
        if ids and len(regs) > 1 and "Put" in ins.name:
            if regs[1] in held:
                yield held[regs[1]], text(ids[0]), False
        elif ins.name.startswith("J"):
            held.clear()            # 다른 길로 온 값과 섞이지 않게 한다
        elif regs:
            held.pop(regs[0], None)


def _is_library(kind):
    return kind.startswith(LIBRARY)


def _section(kind):
    order = (APP, "", OUTSIDE, GROUP + " (", INNER, LIBRARY, UNREACHED)
    return next(i for i, k in enumerate(order) if kind == k or (k and kind.startswith(k)))


def collect(hf, funcs, codes, xrefs, kinds):
    """[(구분, 분류, 값, 단서, [함수 id], [모듈 id])]. 라이브러리로 알아본 코드는 뒤에, 같은 분류에서는 앱 코드부터.
    앱의 독립된 폴더도 "묶음"이 될 수 있어서, 묶음은 앱 코드와 함께 앞에 둔다."""
    by_id = {f["id"]: f for f in funcs}
    module_of = {f: m for m, (fid, _) in xrefs.modules.items() for f in module_functions(by_id, fid)}
    rows = {}

    def add(hit, value, fid):
        m = module_of.get(fid)
        kind = kinds[m][0] if m is not None else OUTSIDE if xrefs.modules else ""
        row = rows.setdefault((hit[0], value), {"clues": {}, "at": {}})
        if hit[1]:
            row["clues"][hit[1]] = None
        row["at"].setdefault(fid, (_section(kind), kind, m))

    labels = {f["label"] for f in funcs}
    for f in funcs:
        fid = f["id"]
        m = module_of.get(fid)
        app = m is None or kinds[m][0] == APP
        named = match_name(f["label"] or "")
        if named and not _is_async_part(f["label"], labels):
            add(named, f["label"], fid)
        seen = set()
        for use in _used_strings(hf, codes.get(fid, ())):
            if use in seen:
                continue
            seen.add(use)
            i, name, only_name = use
            text = hf.strings[i] if i < len(hf.strings) else ""
            hit = match_key(text) if only_name else match_value(text, name, app)
            if hit:
                add(hit, text, fid)

    out = []
    for (category, value), row in rows.items():
        at = sorted(row["at"].items(), key=lambda x: (x[1][0], x[0]))
        clues = [c for c in row["clues"] if not any(o != c and (c == "이름" or o.startswith(c)) for o in row["clues"])]
        first = at[0][1]
        out.append(((_is_library(first[1]), CATEGORIES.index(category), first[0], at[0][0]),
                    (first[1], category, value, ", ".join(clues), [fid for fid, _ in at],
                     list(dict.fromkeys(m for _, (_, _, m) in at if m is not None)))))
    out.sort(key=lambda x: x[0])
    return [row for _, row in out]


def _some(items):
    return ", ".join(items[:MAX_PLACES]) + (" 외 %d개" % (len(items) - MAX_PLACES) if len(items) > MAX_PLACES else "")


def write_findings(path, hf, funcs, codes, xrefs, kinds):
    """findings.tsv 를 쓴다. 반환: (전체 줄 수, {분류: 라이브러리로 알아본 코드를 뺀 수})"""
    rows = collect(hf, funcs, codes, xrefs, kinds)
    names = {f["id"]: "F%d_%s" % (f["id"], f["label"]) if f["label"] else "F%d" % f["id"] for f in funcs}
    with open(path, "w", encoding="utf-8-sig", newline="\n") as fp:     # BOM 이 있어야 엑셀이 한글을 읽는다
        fp.write("\t".join(HEADER) + "\n")
        for kind, category, value, clue, fids, mods in rows:
            value = value if len(value) <= MAX_VALUE else value[:MAX_VALUE] + "..."
            fp.write("\t".join(cell(c) for c in (kind, category, value, clue, _some([names[f] for f in fids]),
                                                 _some([str(m) for m in mods]))) + "\n")
    own = [category for kind, category, *_ in rows if not _is_library(kind)]
    return len(rows), {c: own.count(c) for c in CATEGORIES}
