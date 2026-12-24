"""Ghidra 확장 테스트: 자바로 옮긴 분석과 로더의 결과가 파이썬 변환기, 임포터 스크립트의 결과와 같은지 확인한다.

    GHIDRA_HOME=<Ghidra 폴더> python -m unittest tests/test_extension.py -v

GHIDRA_HOME 이 없으면 건너뛴다. 그 Ghidra 의 Ghidra/Extensions 에 지금 소스로 만든 확장이 풀려 있어야 한다.
"""
import collections
import glob
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GHIDRA = os.environ.get("GHIDRA_HOME")
FIXTURES = sorted(glob.glob(os.path.join(HERE, "fixtures", "*.hbc")))
FILES = ("findings.tsv", "modules.tsv", "out.hasm", "hermes_ghidra.json")
JOBS = int(os.environ.get("JOBS", "3"))


def convert(path, out):
    return subprocess.run([sys.executable, os.path.join(ROOT, "hbcconvertghidra.py"), path, "-o", out],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT).returncode


def read(folder, name):
    path = os.path.join(folder, name)
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", newline="") as fp:
        return json.load(fp) if name.endswith(".json") else fp.read().replace("\r\n", "\n")


def damaged():
    """머리말, 표, 코드가 깨진 번들과 잘린 번들. 늘 같은 것을 만든다."""
    rnd = random.Random(3)
    for i in range(90):
        with open(rnd.choice(FIXTURES), "rb") as fp:
            data = bytearray(fp.read())
        if i % 3 == 0:
            data = data[:rnd.randrange(12, len(data))]
        else:
            for _ in range(rnd.choice([1, 3, 20])):
                data[rnd.randrange(12, 200 if i % 3 == 1 else len(data))] = rnd.randrange(256)
        yield "damaged_%02d.hbc" % i, bytes(data)


@unittest.skipUnless(GHIDRA, "GHIDRA_HOME 이 없음")
class Extension(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.jar = os.path.join(GHIDRA, "Ghidra", "Extensions", "HermesGhidra", "lib", "HermesGhidra.jar")
        if not os.path.isfile(cls.jar):
            raise AssertionError("Ghidra 에 확장이 설치돼 있지 않음: " + cls.jar)
        # Windows 의 .bat 은 ; 에서 인자를 나누고, 번들을 하나씩 적으면 명령 길이를 넘는다
        cls.scripts, cls.bundles = cls.folder("scripts"), cls.folder("bundles")
        for folder in (os.path.join(ROOT, "ghidra_scripts"), os.path.join(HERE, "ghidra_scripts")):
            for f in glob.glob(os.path.join(folder, "*.java")):
                shutil.copy(f, cls.scripts)
        for f in FIXTURES:
            shutil.copy(f, cls.bundles)
        cls.python = cls.folder("python")
        with ThreadPoolExecutor(JOBS) as ex:
            list(ex.map(lambda f: convert(f, os.path.join(cls.python, os.path.basename(f))), FIXTURES))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def folder(cls, *names):
        path = os.path.join(cls.tmp.name, *names)
        os.makedirs(path)
        return path

    def compare_reports(self, files, python, java):
        gson = glob.glob(os.path.join(GHIDRA, "Ghidra", "Framework", "Generic", "lib", "gson-*.jar"))[0]
        args = [x for f in files for x in (f, os.path.join(java, os.path.basename(f)))]
        r = subprocess.run(["java", "-cp", os.pathsep.join([self.jar, gson]), "hermes.Reports"] + args,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(r.returncode, 0, r.stdout.decode("utf-8", "replace")[-3000:])
        for f in files:
            name = os.path.basename(f)
            for kind in FILES:
                with self.subTest(bundle=name, file=kind):
                    a, b = (read(os.path.join(d, name), kind) for d in (python, java))
                    self.assertTrue(a == b, "파이썬과 자바의 결과가 다름")

    def test_reports_equal(self):
        self.compare_reports(FIXTURES, self.python, self.folder("java"))
        self.assertIsNotNone(read(os.path.join(self.python, os.path.basename(FIXTURES[0])), FILES[-1]))

    def test_damaged_bundles(self):
        src, py = self.folder("damaged"), self.folder("damaged_python")
        files = []
        for name, data in damaged():
            files.append(os.path.join(src, name))
            with open(files[-1], "wb") as fp:
                fp.write(data)
        with ThreadPoolExecutor(JOBS) as ex:
            codes = list(ex.map(lambda f: convert(f, os.path.join(py, os.path.basename(f))), files))
        self.assertTrue(0 in codes and 1 in codes)
        self.compare_reports(files, py, self.folder("damaged_java"))

    def headless(self, tag, files, *args):
        script = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
        r = subprocess.run([os.path.join(GHIDRA, "support", script), self.folder("project_" + tag), "t", "-import"] + files
                           + ["-scriptPath", self.scripts] + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.stdout.decode("utf-8", "replace")

    def test_no_analysis_prompt(self):
        """로더의 뒤처리가 불렸는지. 메서드 모양이 Ghidra 버전과 어긋나면 오류 없이 불리지 않는다."""
        log = self.headless("prompt", FIXTURES[:1], "-noanalysis", "-postScript", "HermesAskToAnalyze.java")
        self.assertIn("ask to analyze: false", log, log[-3000:])

    def test_loader_equals_importer(self):
        """로더로 바로 열고 자동 분석까지 한 프로그램과, 변환한 뒤 Raw Binary 와 임포터 스크립트로 만든 프로그램이 같다."""
        loaded, reports = self.folder("loaded"), self.folder("reports")
        # 처음 실행하는 Ghidra 여러 개가 설정 폴더를 동시에 만들면 실패하므로 이것부터 혼자 돌린다
        log = self.headless("loader", [self.bundles], "-postScript", "HermesDump.java", loaded,
                            "-postScript", "HermesExportReports.java", reports)
        self.assertEqual(log.count("Using Loader: React Native Hermes Bytecode"), len(FIXTURES), log[-3000:])
        self.assertEqual(sum(int(x) for x in re.findall(r"실패[= ](\d+)", log)), 0)
        self.assertNotIn("예전 버전", log)
        # 마지막에 연 번들의 것이 남는다. 폴더로 열면 순서가 정해져 있지 않다
        self.assertIn(read(reports, "out.hasm"),
                      [read(os.path.join(self.python, os.path.basename(f)), "out.hasm") for f in FIXTURES])

        versions = collections.defaultdict(list)
        for f in FIXTURES:
            versions[re.search(r"_v(\d+)", f).group(1)].append(f)
        imported = self.folder("imported")
        with ThreadPoolExecutor(JOBS) as ex:
            logs = dict(zip(versions, ex.map(lambda v: self.headless(
                "v" + v, versions[v], "-noanalysis", "-loader", "BinaryLoader", "-processor", "Hermes:LE:32:v" + v,
                "-postScript", "HermesDump.java", imported, self.python), versions)))
        for f in FIXTURES:
            name = os.path.basename(f) + ".txt"
            with self.subTest(bundle=name):
                a, b = read(imported, name), read(loaded, name)
                self.assertIsNotNone(a, logs[re.search(r"_v(\d+)", f).group(1)][-3000:])
                self.assertTrue(a.endswith("end\n") and "\nfunction " in a and " ->" in a)
                self.assertNotIn("\nfailed ", a)
                first = next((x for x in zip(a.split("\n"), b.split("\n")) if x[0] != x[1]), None)
                self.assertTrue(a == b, first)
                self.check_strings(os.path.basename(f), a)

    def check_strings(self, name, dump):
        """다른 문자열 안에 든 것까지 모든 문자열이 데이터로 정의되고, 문자열 참조는 정의된 문자열의 시작을 가리킨다."""
        meta = read(os.path.join(self.python, name), "hermes_ghidra.json")
        units = {m[1]: int(m[2]) for m in re.finditer(r"^unit (\w+:\w+) (\d+) (?:ds|unicode) ", dump, re.M)}
        sizes = collections.Counter(size for _, size, _ in {tuple(v) for v in meta["strings_table"].values()})
        self.assertEqual(collections.Counter(units.values()), sizes)
        used = set(re.findall(r" ->(\w+:\w+) READ ", dump))
        self.assertTrue(used)
        self.assertLessEqual(used, set(units))

    def test_other_files(self):
        """Hermes 번들이 아니거나 지원하지 않는 버전이면 이 로더를 쓰지 않는다."""
        src = self.folder("other")
        with open(FIXTURES[0], "rb") as fp:
            data = fp.read()
        for name, content in (("plain.js", b"var a = 1;" * 50), ("future.hbc", data[:8] + b"\xe7\x03\0\0" + data[12:])):
            with open(os.path.join(src, name), "wb") as fp:
                fp.write(content)
        log = self.headless("other", [src], "-noanalysis")
        self.assertNotIn("Using Loader: React Native Hermes", log)
        self.assertIn("HBC v999", log)


if __name__ == "__main__":
    unittest.main()
