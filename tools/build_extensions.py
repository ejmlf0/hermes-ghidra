#!/usr/bin/env python3
"""Release 에 올릴 확장 zip 을 extension/ghidra-versions.json 의 Ghidra 버전마다 만든다.

    python tools/build_extensions.py [-o <출력 폴더>] [--cache <Ghidra 를 받아 둘 폴더>] [버전 ...]

Ghidra 를 받아 SHA-256 을 확인하고 하나씩 빌드한 뒤 SHA256SUMS.txt 를 쓴다. 버전을 적으면 그것만 만들고 나머지 zip 은 그대로 둔다.
Gradle 과 JDK 는 가장 새 Ghidra 가 요구하는 것이어야 한다 (12.2: Gradle 9.1, JDK 25).
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXTENSION = os.path.join(ROOT, "extension")
URL = "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_%s_build/ghidra_%s_PUBLIC_%s.zip"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for block in iter(lambda: fp.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def ghidra(entry, cache):
    """받아서 해시를 확인하고 푼 Ghidra 폴더."""
    version = entry["version"]
    path = os.path.join(cache, "ghidra_%s_PUBLIC_%s.zip" % (version, entry["date"]))
    if not os.path.isfile(path):
        print("[i] Ghidra %s 받는 중" % version, flush=True)
        with urllib.request.urlopen(URL % (version, version, entry["date"])) as r, open(path + ".part", "wb") as fp:
            shutil.copyfileobj(r, fp)
        os.replace(path + ".part", path)
    if sha256(path) != entry["sha256"]:
        sys.exit("[!] SHA-256 이 다릅니다: " + path)
    home = os.path.join(cache, "ghidra_%s_PUBLIC" % version)
    shutil.rmtree(home, ignore_errors=True)
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            out = z.extract(info, cache)
            if info.external_attr >> 16 & 0o111 and not info.is_dir():      # sleigh 등 실행 파일
                os.chmod(out, 0o755)
    return home


def main():
    with open(os.path.join(EXTENSION, "ghidra-versions.json"), encoding="utf-8") as fp:
        entries = json.load(fp)
    ap = argparse.ArgumentParser(description="Ghidra 버전마다 확장 zip 만들기")
    ap.add_argument("versions", nargs="*", metavar="버전")
    ap.add_argument("-o", "--out", default=os.path.join(EXTENSION, "dist"))
    ap.add_argument("--cache", default=os.path.join(os.path.expanduser("~"), ".cache", "hermes-ghidra"))
    args = ap.parse_args()
    unknown = set(args.versions) - {e["version"] for e in entries}
    if unknown:
        sys.exit("[!] extension/ghidra-versions.json 에 없는 버전: " + ", ".join(sorted(unknown)))
    out, cache = os.path.abspath(args.out), os.path.abspath(args.cache)
    os.makedirs(out, exist_ok=True)
    os.makedirs(cache, exist_ok=True)

    gradle = shutil.which("gradle") or sys.exit("[!] gradle 이 없습니다")
    dist = os.path.join(EXTENSION, "dist")
    if not args.versions:                       # 목록에서 빠진 버전의 옛 zip 이 섞이지 않게 한다
        for old in glob.glob(os.path.join(out, "ghidra_*_HermesGhidra.zip")):
            os.remove(old)
    for e in entries:
        if args.versions and e["version"] not in args.versions:
            continue
        name = "ghidra_%s_PUBLIC_*_HermesGhidra.zip" % e["version"]
        for old in glob.glob(os.path.join(out, name)) + glob.glob(os.path.join(dist, name)):
            if os.path.exists(old):             # out 과 dist 가 같은 폴더일 수 있다
                os.remove(old)
        r = subprocess.run([gradle, "-q", "--no-daemon", "-p", EXTENSION, "clean", "buildExtension",
                            "-PGHIDRA_INSTALL_DIR=" + ghidra(e, cache), "-PPYTHON=" + sys.executable],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if r.returncode:
            sys.exit("%s\n[!] Ghidra %s 용 빌드 실패" % (r.stdout.decode("utf-8", "replace"), e["version"]))
        built, = glob.glob(os.path.join(dist, name))
        path = os.path.join(out, os.path.basename(built))
        if path != built:
            shutil.move(built, path)
        print("[+] " + path, flush=True)
    with open(os.path.join(out, "SHA256SUMS.txt"), "w", encoding="utf-8", newline="\n") as fp:
        for path in sorted(glob.glob(os.path.join(out, "ghidra_*_HermesGhidra.zip"))):
            fp.write("%s  %s\n" % (sha256(path), os.path.basename(path)))


if __name__ == "__main__":
    main()
