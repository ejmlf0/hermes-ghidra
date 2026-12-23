"""Ghidra 통합 테스트: 테스트 번들을 실제로 디컴파일해 내용이 빠지거나 틀리지 않는지 확인한다.

    GHIDRA_HOME=<Ghidra 폴더> python -m unittest tests/test_ghidra.py -v

GHIDRA_HOME 이 없으면 건너뛴다. 그 Ghidra 에 지금 소스로 만든 Hermes 프로세서가 설치돼 있어야 한다.
"""
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GHIDRA = os.environ.get("GHIDRA_HOME")
MANY = ["alpha", "bravo", "charlie", "delta", "echo"]


def functions(text):
    """내보내기 결과 -> {함수 이름: 본문}"""
    out = {}
    for part in re.split(r"(?=^/\* Hermes #)", text, flags=re.M)[1:]:
        m = re.search(r"\bF\d+_(\w+)\(void\)", part)
        if m:
            out[m.group(1)] = out.get(m.group(1), "") + part[part.index("\n{"):]
    return out


def resolve(body, var):
    """마지막으로 var 에 대입된 String(s_x) 의 x."""
    m = re.findall(r"\b%s = String\(s_(\w+)\);" % var, body)
    return m[-1] if m else None


@unittest.skipUnless(GHIDRA, "GHIDRA_HOME 이 없음")
class Decompile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        files = sorted(glob.glob(os.path.join(HERE, "fixtures", "*.hbc")))
        # 처음 실행하는 Ghidra 여러 개가 설정 폴더를 동시에 만들면 실패하므로 첫 번들은 혼자 돌린다
        first = cls.run_one(files[0])
        with ThreadPoolExecutor(int(os.environ.get("JOBS", "3"))) as ex:
            results = [first] + list(ex.map(cls.run_one, files[1:]))
        cls.runs = dict(zip([os.path.basename(f)[:-4] for f in files], results))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def run_one(cls, path, lang=None, extra=(), tag=""):
        base = os.path.join(cls.tmp.name, os.path.basename(path)[:-4] + tag)
        pkg, proj, out = base + "_pkg", base + "_proj", base + ".c"
        os.makedirs(proj)
        subprocess.run([sys.executable, os.path.join(ROOT, "hbcconvertghidra.py"), path, "-o", pkg],
                       check=True, stdout=subprocess.DEVNULL)
        with open(os.path.join(pkg, "hermes_ghidra.json"), encoding="utf-8") as fp:
            lang = lang or json.load(fp)["language_id"]
        script = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
        r = subprocess.run(
            [os.path.join(GHIDRA, "support", script), proj, "t",
             "-import", os.path.join(pkg, "hermes_image.bin"), "-loader", "BinaryLoader",
             "-processor", lang, "-noanalysis", "-scriptPath", os.path.join(ROOT, "ghidra_scripts"),
             "-postScript", "HermesImportDisasm.java", os.path.join(pkg, "hermes_ghidra.json"), *extra,
             "-postScript", "HermesExportDecomp.java", out],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log = r.stdout.decode("utf-8", "replace")
        if not os.path.isfile(out):
            return log, None
        with open(out, encoding="utf-8") as fp:
            return log, functions(fp.read())

    def each(self, prefix):
        for name, (log, fns) in self.runs.items():
            if re.match(prefix + r"_v\d+$", name):
                with self.subTest(bundle=name):
                    self.assertIsNotNone(fns, log[-3000:])
                    yield log, fns

    def test_shared_code_comment(self):
        """바이트코드를 공유하는 함수 25개 가운데 20개만 주석에 적고 나머지는 수로 적는다."""
        for _ in self.each("probe_ids"):
            pass
        for path in sorted(glob.glob(os.path.join(self.tmp.name, "probe_ids_v*.c"))):
            with self.subTest(file=os.path.basename(path)), open(path, encoding="utf-8") as fp:
                text = fp.read()
                self.assertEqual(len(re.findall(r"same code: #\d+", text)), 20)
                self.assertEqual(text.count("same code: ... 외 4개"), 1)

    def test_wrong_language_stops(self):
        """다른 버전의 Language 로 임포트하면 멈추고, 뒤의 스크립트가 엉뚱한 결과를 저장하지 않는다."""
        path = os.path.join(HERE, "fixtures", "probe_env_v98.hbc")
        with ThreadPoolExecutor(2) as ex:
            stop = ex.submit(self.run_one, path, "Hermes:LE:32:v96", (), "_stop")
            force = ex.submit(self.run_one, path, "Hermes:LE:32:v96", ("force",), "_force")
        log, fns = stop.result()
        self.assertIsNone(fns, log[-3000:])
        self.assertIn("이 다릅니다. 맞는 Language 로 다시 임포트하세요", log)
        log, fns = force.result()
        self.assertIsNotNone(fns, log[-3000:])
        self.assertIn("[!] 경고: 프로그램 언어(Hermes:LE:32:v96)", log)

    def test_import_is_complete(self):
        for name in ("probe", "probe_gen", "probe_env", "probe_class", "probe_metro"):
            for log, fns in self.each(name):
                fails = [int(x) for x in re.findall(r"실패[= ](\d+)", log)]
                self.assertTrue(fails)
                self.assertEqual(sum(fails), 0, log[-3000:])
                self.assertNotIn("예전 버전", log)
                for fn, body in fns.items():       # 정의되지 않은 레지스터를 읽으면 인자 위치 계산이 틀린 것
                    self.assertIsNone(re.search(r"\bin_r\d", body), fn + body)
                    self.assertNotIn("halt_baddata", body)

    def test_int_switch(self):
        for _, fns in self.each("probe"):
            b = fns["intSwitch"]
            got = re.findall(r"case (\w+):\s+\w+ = String\(s_(\w+)\);\s+return", b)
            self.assertEqual({int(k, 0): v for k, v in got}, {i: "n%d" % i for i in range(12)}, b)
            self.assertRegex(b, r"default:\s+\w+ = String\(s_other\)")

    def test_string_switch(self):
        for _, fns in self.each("probe"):
            b = fns["strSwitch"]
            for i in range(12):
                self.assertIn("s_v%02d" % i, b)
            self.assertIn("s_none", b)
            if "StringSwitchIndex" in b:
                got = re.findall(r"/\* case 'k(\d\d)' \*/\s+\w+ = String\(s_v(\d\d)\)", b)
                self.assertEqual(sorted(got), [("%02d" % i,) * 2 for i in range(12)], b)

    def test_call_arguments(self):
        for _, fns in self.each("probe"):
            b = fns["manyArgs"]
            args = re.search(r"= Call\((.*?)\);", b, re.S).group(1).replace(" ", "").replace("\n", "").split(",")
            self.assertEqual([resolve(b, a) for a in args[2:]], MANY, b)
            b = fns["newBox"]
            args = re.search(r"= Construct\((.*?)\);", b, re.S).group(1).split(",")
            self.assertEqual(resolve(b, args[2]), "boxarg", b)
            self.assertEqual(len(args), 4, b)
            self.assertRegex(fns["newErr"], r"(\w+) = Add\(\w+,\w+\);[\s\S]*Construct\(\w+,\w+,\1\)")
            self.assertRegex(fns["tooManyArgs"], r"Call_MoreArgs\(\w+,0x29,")

    def test_delete_result(self):
        for _, fns in self.each("probe"):
            for n in ("delProp", "delVal"):
                self.assertRegex(fns[n], r"(\w+) = DelBy\w+\(.*\);\s+return \1;")

    def test_try_catch(self):
        for _, fns in self.each("probe"):
            b = fns["tryCatch"]
            for s in ("s_first", "s_second", "s_caught_handler", "s_fallback", "s_fine", "s_before", "s_middle"):
                self.assertIn(s, b)
            self.assertIn("Catch()", b)
            b = fns["nestedTry"]
            for s in ("s_inner_handler", "s_outer_handler", "s_finally_block"):
                self.assertIn(s, b)

    def test_generator_body(self):
        for _, fns in self.each("probe_gen"):
            # v97 부터는 {value, done} 객체 리터럴로 반환하고, 상태는 switch 나 비교로 나뉜다
            b = "\n".join(fns.values())
            self.assertTrue("s_gen_end" in b or ("Throw(" in b and "NewObjectWithBuffer(" in b), b)

    def test_notes(self):
        """리터럴 내용과 변수로 찾은 호출 대상이 디컴파일 결과의 주석으로 나온다."""
        for _, fns in self.each("probe_env"):
            b = re.sub(r"\s+", " ", fns["literals"])
            self.assertRegex(b, r"/\* \{'url': 'https://api\.example\.com/\* /v1', 'key': 'DEMO-KEY', 'n': 5000\} \*/"
                                r" \w+ = NewObjectWithBuffer\(")
            self.assertRegex(fns["deep"], r"/\* -> F\d+_to_near \*/\s+\w+ = Call\w*\(")
            self.assertRegex(fns["deep"], r"/\* -> F\d+_to_left \| F\d+_to_right \*/")

    def test_react_native_modules(self):
        for _, fns in self.each("probe_metro"):
            b = fns["screen"]
            for name in ("to_sign", "module_10_default", "to_getter", "to_whole", "module_12", "to_class"):
                self.assertRegex(b, r"/\* -> F\d+_%s \*/" % name)
            self.assertLessEqual({"to_expired", "to_size"}, set(fns))
            self.assertRegex(fns["exists"], r"/\* NativeModules\.FileCheck\.exists \*/\s+\w+ = Call\w*\(")
            self.assertRegex(fns["vault"], r"/\* JSON\.stringify \*/\s+\w+ = Call\w*\(")

    def test_class_home_object(self):
        for _, fns in self.each("probe_class"):
            m = re.search(r"(\w+) = CreateBaseClass\(\w+,fn_F\d+_Base\);\s+(\w+) = HomeObject\(\1\);", fns["global"])
            self.assertIsNotNone(m, fns["global"])
            self.assertRegex(fns["global"], r"DefineOwnByVal\(%s," % m.group(2))


if __name__ == "__main__":
    unittest.main()
