"""Ghidra 없이 도는 테스트: 파서, 제어 흐름 분석, 변환기, 프로세서 생성기.

    python -m unittest discover -s tests
"""
import contextlib
import glob
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import types
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import hbc  # noqa: E402
import findings  # noqa: E402
import flow  # noqa: E402
import hbcconvertghidra  # noqa: E402
import members  # noqa: E402
import modules  # noqa: E402
import xref  # noqa: E402
from hbc import HBCError, HBCFile  # noqa: E402

FIXTURES = sorted(glob.glob(os.path.join(HERE, "fixtures", "probe_v*.hbc")))
GEN_FIXTURES = sorted(glob.glob(os.path.join(HERE, "fixtures", "probe_gen_v*.hbc")))


def convert(path, out):
    return subprocess.run([sys.executable, os.path.join(ROOT, "hbcconvertghidra.py"), path, "-o", out],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)


class Probe(unittest.TestCase):
    def each(self):
        self.assertTrue(FIXTURES)
        for p in FIXTURES:
            f = HBCFile(p)
            with self.subTest(version=f.version):
                yield f, {fn.name: fn for fn in f.functions}

    def test_every_function_disassembles_to_its_end(self):
        for p in FIXTURES + GEN_FIXTURES:
            f = HBCFile(p)
            for fn in f.functions:
                with self.subTest(file=os.path.basename(p), function=fn.name):
                    last = f.disassemble(fn)[-1]
                    self.assertEqual(last.offset + last.size, fn.size)

    def test_names_and_string_kinds(self):
        for f, fns in self.each():
            self.assertLessEqual({"manyArgs", "newBox", "delProp", "intSwitch", "strSwitch", "nestedTry"}, set(fns))
            kinds = dict(zip(f.strings, f.string_is_identifier))
            self.assertEqual(len(f.strings), len(f.string_is_identifier))
            self.assertTrue(kinds["token"] or f.version >= 97)   # v97 부터 delete 는 문자열 상수로 컴파일된다
            self.assertTrue(kinds["manyArgs"])
            self.assertFalse(kinds["boxarg"])

    def test_frame_call_arguments(self):
        """프레임으로 넘기는 인자의 레지스터 위치를 상수 로드와 대조한다."""
        for f, fns in self.each():
            fn = fns["manyArgs"]
            regs, top = {}, f.this_reg(fn)
            for ins in f.disassemble(fn):
                v = [x for _, x, _ in ins.operands]
                if ins.name == "LoadConstString":
                    regs[v[0]] = f.strings[v[1]]
                elif ins.name == "Call":
                    got = [regs.get(top - k) for k in range(1, v[2])]
                    self.assertEqual(got, ["alpha", "bravo", "charlie", "delta", "echo"])
                    break
            else:
                self.fail("Call 이 없음")

    def test_int_switch_table(self):
        for f, fns in self.each():
            code = f.disassemble(fns["intSwitch"])
            at = {i.offset: i for i in code}
            sw = [i for i in code if i.name in hbc.SWITCH_OPS]
            self.assertEqual(len(sw), 1)
            default, cases = f.switch_table(fns["intSwitch"], sw[0])
            text = {k: f.strings[at[t].operands[1][1]] for k, t in cases}
            self.assertEqual(text, {i: "n%d" % i for i in range(12)})
            self.assertEqual(f.strings[at[default].operands[1][1]], "other")

    def test_string_switch_table(self):
        seen = 0
        for f, fns in self.each():
            code = f.disassemble(fns["strSwitch"])
            at = {i.offset: i for i in code}
            for sw in (i for i in code if i.name == "StringSwitchImm"):
                seen += 1
                _, cases = f.switch_table(fns["strSwitch"], sw)
                text = {f.strings[k]: f.strings[at[t].operands[1][1]] for k, t in cases}
                self.assertEqual(text, {"k%02d" % i: "v%02d" % i for i in range(12)})
        self.assertTrue(seen)

    def test_catch_points(self):
        for f, fns in self.each():
            for name in ("tryCatch", "nestedTry"):
                fn = fns[name]
                code = f.disassemble(fn)
                at = {i.offset: i.name for i in code}
                table = f.exception_handlers(fn)
                self.assertTrue(table)
                points = f.catch_points(fn, code)
                self.assertTrue(points)
                for _, _, target in table:
                    self.assertEqual(at[target], "Catch")
                for a, t in points:
                    self.assertIn(a, at)
                    self.assertEqual(next(h for s, e, h in table if s <= a < e), t)

    def test_register_effects(self):
        for f, fns in self.each():
            name = "delVal"
            ins = next(i for i in f.disassemble(fns[name]) if i.name.startswith("DelBy"))
            reads, writes = f.reg_effects(fns[name], ins)
            self.assertEqual(writes, {ins.operands[0][1]})
            self.assertEqual(reads, {ins.operands[1][1], ins.operands[2][1]})


class Damaged(unittest.TestCase):
    """손상된 파일은 파이썬 예외가 아니라 HBCError(안내 문구)로 끝나야 한다."""

    def check(self, data, msg):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.hbc")
            with open(p, "wb") as fp:
                fp.write(data)
            try:
                f = HBCFile(p)
                for fn in f.functions:
                    code = f.disassemble(fn)
                    f.catch_points(fn, code)
            except HBCError:
                pass
            r = convert(p, os.path.join(d, "out"))
            self.assertNotIn(b"Traceback", r.stdout, msg)

    def test_truncated(self):
        with open(FIXTURES[-1], "rb") as fp:
            data = fp.read()
        for n in (0, 8, 12, 60, 127, 128, 200, len(data) // 2, len(data) - 40):
            self.check(data[:n], "길이 %d" % n)

    def test_corrupted_words(self):
        for p in (FIXTURES[0], FIXTURES[-1]):
            with open(p, "rb") as fp:
                data = fp.read()
            for off in list(range(32, 104, 4)) + list(range(128, 176, 4)):
                bad = bytearray(data)
                struct.pack_into("<I", bad, off, 0xFFFFFFF0)
                self.check(bytes(bad), "%s +%d" % (os.path.basename(p), off))


class Demo(unittest.TestCase):
    def test_converter_output(self):
        for p in FIXTURES:
            with self.subTest(file=os.path.basename(p)), tempfile.TemporaryDirectory() as d:
                r = convert(p, d)
                self.assertEqual(r.returncode, 0, r.stdout)
                with open(os.path.join(d, "hermes_ghidra.json"), encoding="utf-8") as fp:
                    meta = json.load(fp)
                fns = {f["name"]: f for f in meta["functions"]}
                self.assertEqual(len(fns["intSwitch"]["switches"][0]["cases"]), 12)
                self.assertTrue(fns["tryCatch"]["catches"])


class Xref(unittest.TestCase):
    """바깥 함수의 변수에 담긴 함수를 부르는 호출이 맞는 함수로 이어지는지 확인한다."""

    def each(self, pattern):
        files = sorted(glob.glob(os.path.join(HERE, "fixtures", pattern)))
        self.assertTrue(files)
        for p in files:
            with self.subTest(file=os.path.basename(p)), tempfile.TemporaryDirectory() as d:
                r = convert(p, d)
                self.assertEqual(r.returncode, 0, r.stdout)
                with open(os.path.join(d, "hermes_ghidra.json"), encoding="utf-8") as fp:
                    meta = json.load(fp)
                yield meta, {f["id"]: f["name"] for f in meta["functions"]}

    def test_calls_through_outer_variables(self):
        for meta, names in self.each("probe_env_v*.hbc"):
            deep = next(f for f in meta["functions"] if f["name"] == "deep")
            got = [sorted(names[t] for t in ts) for a, ts in meta["var_calls"]
                   if deep["offset"] <= a < deep["offset"] + deep["size"]]
            self.assertEqual(got, [["to_near"], ["to_direct"], ["to_left", "to_right"], ["to_right"],
                                   ["to_direct"], ["to_near"], ["to_left"], ["to_right"]])
            linked = {(a, t) for a, kind, t, _ in meta["refs"] if kind == "c"}
            for a, ts in meta["var_calls"]:
                self.assertLessEqual({(a, t) for t in ts}, linked)

    def test_builtin_is_not_linked_to_same_name(self):
        """Math.max 를 번들 안의 다른 max 함수로 잇지 않는다."""
        for meta, names in self.each("probe_env_v*.hbc"):
            self.assertNotIn("max", [names[r[2]] for r in meta["refs"] if r[1] == "c"])

    def test_literal_notes(self):
        for meta, _ in self.each("probe_env_v*.hbc"):
            self.assertEqual([t for _, t in meta["literal_notes"]], [
                "{'url': 'https://api.example.com/* /v1', 'key': 'DEMO-KEY', 'n': 5000}",
                "['line1\\nline2', 'it\\'s', null, true]"])

    def test_class_methods(self):
        for meta, names in self.each("probe_class_v*.hbc"):
            fns = {f["name"]: f for f in meta["functions"]}
            self.assertEqual(len(fns["global"]["closures"]), len(names) - 1)
            f = fns["to_method"]
            got = {names[t] for a, kind, t, _ in meta["refs"]
                   if kind == "c" and f["offset"] <= a < f["offset"] + f["size"]}
            self.assertEqual(got, {"to_other"})

    def linked(self, meta):
        """{부르는 함수의 이름: 변수나 속성을 따라가 이은 대상들의 이름}"""
        fns, got = {f["id"]: f for f in meta["functions"]}, {}
        for a, ts in meta["var_calls"]:
            for f in fns.values():
                if f["offset"] <= a < f["offset"] + f["size"]:
                    got.setdefault(f["label"], set()).update(fns[t]["label"] for t in ts)
        return got

    def test_this_methods(self):
        """this.메서드() 가 같은 이름의 다른 함수가 아니라 그 클래스와 객체의 메서드로 이어진다."""
        for meta, _ in self.each("probe_this_v*.hbc"):
            got = self.linked(meta)
            self.assertNotIn("unknown", got)
            for caller, targets in {
                    "Base": {"base_init"}, "base_run": {"base_name", "derived_name"}, "static_run": {"static_make"},
                    "use_field": {"field_fn"}, "field_fn": {"base_run"}, "derived_tap": {"base_run"},
                    "in_arrow": {"base_init"}, "in_bind": {"derived_name"}, "Old": {"old_run"}, "old_run": {"old_name"},
                    "whole_start": {"whole_run"}, "table_start": {"table_run"}, "get size": {"table_run"}}.items():
                self.assertEqual(got.get(caller), targets, caller)

    def test_new_methods(self):
        """new C() 로 만든 객체의 메서드 호출이 이름이 같은 다른 클래스가 아니라 C 와 그 부모의 메서드로 이어진다."""
        made = {"Client", "Socket", "Secure", "Loud", "Wrap", "make", "Kitten", "Puppy", "Lion", "Wolf", "Tiger", "Fox"}
        for meta, _ in self.each("probe_new_v*.hbc"):
            got = self.linked(meta)
            self.assertNotIn("use_unknown", got)
            for caller, target in {
                    "use_loud": "printer_write", "use_created": "client_close",
                    "use_kitten": "cat_go", "use_puppy": "puppy_go", "use_lion": "cat_go", "use_wolf": "wolf_go",
                    "use_tiger": "cat_go", "use_fox": "fox_go", "use_direct": "client_send", "use_shared": "client_close",
                    "use_field": "logger_write", "use_made": "socket_send", "use_parent": "socket_send",
                    "use_child": "secure_close", "use_base": "socket_close", "use_own": "own_send"}.items():
                self.assertEqual(got.get(caller, set()) - made, {target}, caller)
            self.assertEqual(got["client_send"], {"logger_write", "printer_write"})     # 자식 클래스는 log 가 다르다
            self.assertLessEqual({"impl_run"}, got["use_wrap"])                         # 생성자가 다른 객체를 돌려준다
        for meta, _ in self.each("probe_newclass_v*.hbc"):
            for name, classes in {"hook": "AZBCQ", "only": "AZ", "write": ["LogA", "LogB"]}.items():
                same = [f for f in meta["functions"] if f["name"] == name]          # 소스에 나온 순서
                self.assertEqual(len(same), len(classes))
                for f, c in zip(same, classes):
                    f["label"] = c + "." + name
            got = self.linked(meta)
            for caller, target in {"q_make": "B.hook", "q_log": "LogA.write", "use_a": "A.hook", "use_b": "B.hook",
                                   "use_c": "C.hook", "use_only": "A.only"}.items():
                self.assertEqual(got.get(caller, set()) - {"A", "C"}, {target}, caller)

    def test_limits(self):
        """클래스 수천 개가 엮인 번들에서 느려지지 않게 둔 한도. 안쪽은 이어지고, 넘으면 모르는 것으로 둔다."""
        for meta, _ in self.each("probe_many_v*.hbc"):
            got = self.linked(meta)
            # 내용이 같은 함수는 컴파일러가 코드를 합치므로 이어진 것을 한데 모아 본다
            ends = {t for caller, ts in got.items() if caller.endswith("_run") for t in ts if t.endswith("_end")}
            self.assertEqual(ends, {"few_%s_end" % k for k in ("table", "shared", "chain", "parents", "children")}
                             | {"many_children_end", "deep_end"})

    def test_parent_from_argument(self):
        """Object.create(부모) 의 부모를 인자로 받았을 때. 하나로 정해지지 않으면 잇지 않고, 정해지면 그 부모로만 잇는다."""
        for meta, _ in self.each("probe_many_v*.hbc"):
            got = self.linked(meta)
            self.assertEqual({k: got.get(k, set()) - {"Either", "Lion", "Wolf", "Slot"}
                              for k in ("either_run", "inner_lion_run", "inner_wolf_run", "slot_run")},
                             {"either_run": set(), "inner_lion_run": {"inner_cat"}, "inner_wolf_run": {"inner_dog"},
                              "slot_run": set()})

    def test_long_chain_without_deep_recursion(self):
        """결과를 돌려주는 함수가 길게 이어져도 스택이 그만큼 깊어지지 않는다. 한도를 낮춰 미루게 해도 이 번들의 결과는 같다.
        (대상이 MAX_TARGETS 에 걸리는 값이 있으면 미룬 쪽은 남는 대상이 달라질 수 있다. 이 번들에는 그런 값이 없다)"""
        path, = glob.glob(os.path.join(HERE, "fixtures", "probe_many_v*.hbc"))
        hf = HBCFile(path)
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            funcs, codes, _ = hbcconvertghidra.from_hbc(hf, os.path.join(d, "out.hasm"))

        def refs(**limits):
            with contextlib.ExitStack() as stack:
                for name, value in limits.items():
                    module, _, name = name.partition("_")
                    stack.enter_context(mock.patch.object(sys.modules[module], name, value))
                copy = json.loads(json.dumps(funcs))
                return json.dumps([xref.build_refs(hf, copy, codes), copy], sort_keys=True, default=sorted)

        whole = refs()                                          # 사슬(400개)이 MAX_NESTED 보다 짧아 미루지 않는다
        self.assertEqual(refs(flow_MAX_NESTED=20, xref_MAX_DEPTH=1000), whole)
        with self.assertRaises(RecursionError):                 # 미루지 않으면 이 깊이로는 모자란다
            refs(flow_MAX_NESTED=10 ** 9, xref_MAX_DEPTH=1000)

    def members(self, **links):
        """번들 없이 관계만 채운 Members."""
        m = members.Members.__new__(members.Members)
        m.members, m.held, m.parents, m.owners, m.links, m._cache, m._below = ({} for _ in range(7))
        m._room, m._definers = members.MAX_BELOW, ({}, {})
        for name, value in links.items():
            setattr(m, name, value)
        return m

    def test_lookup_is_bounded(self):
        """this.메서드() 하나를 찾는 데 보는 클래스 수가 번들의 클래스 수를 따라 늘지 않는다."""
        class Counted(dict):
            seen = 0

            def get(self, *args):
                self.seen += 1
                return dict.get(self, *args)

        size = 20 * members.MAX_THIS
        for shape, parents in {"chain": {i: [i + 1] for i in range(size)}, "wide": {0: list(range(1, size))},
                               "tree": {i: [2 * i + 1, 2 * i + 2] for i in range(size)}}.items():
            with self.subTest(shape=shape):
                m = self.members(members=Counted(), parents=Counted(parents))
                self.assertEqual(m._lookup(0, "run")[0], set())
                self.assertLessEqual(m.members.seen + m.parents.seen, 3 * members.MAX_WALK + 3)
        # 소유자가 여럿이고 저마다 부모가 많은 this
        owners = [("p", i) for i in range(members.MAX_SHARED)]
        m = self.members(members=Counted(), owners={0: set(owners)}, facts={0: mock.Mock(loads={8: {("P", 0)}})},
                         parents={("p", i): [("p", i + 1000)] for i in range(200000)})
        self.assertEqual(m.targets(0, {("g", 8, "run")}), set())
        self.assertLessEqual(m.members.seen, 2 * members.MAX_WALK)
        # this 를 길게 넘겨받는 함수
        links = Counted({i: [(i + 1, [("P", 0)])] for i in range(size)})
        self.assertIsNone(self.members(links=links)._trace(0, ("P", 0)))
        self.assertLessEqual(links.seen, members.MAX_THIS + 1)

    def test_overrides(self):
        """자식이 아무리 많아도 다시 정의한 메서드를 찾는다."""
        size = 5000
        m = self.members(members={size - 1: {"run": {7}}, 0: {"run": {1}}}, parents={i: [0] for i in range(1, size)},
                         _definers=({"run": [size - 1, 0]}, {}))
        self.assertEqual(m._overrides(m.members, 0, "run"), {7})
        self.assertEqual(m._overrides(m.members, size - 1, "run"), set())
        m = self.members(members={i: {"run": {i}} for i in range(size)}, parents={i: [0] for i in range(1, size)},
                         _definers=({"run": list(range(size))}, {}))
        self.assertEqual(len(m._overrides(m.members, 0, "run")), members.MAX_METHODS + 1)

    def test_memory_is_bounded(self):
        """일부러 만든 번들에서 저장하는 것이 메서드 수와 클래스 수의 곱으로 늘지 않는다."""
        names = ["m%d" % i for i in range(3 * members.MAX_BELOW // members.MAX_WALK)]
        depth = members.MAX_WALK - 2            # 긴 상속 사슬 맨 아래에 메서드가 아주 많다
        m = self.members(members={0: {n: {1} for n in names}}, parents={i: [i + 1] for i in range(depth)},
                         _definers=({n: [0] for n in names}, {}))
        found = [m._overrides(m.members, depth, n) for n in names]
        self.assertEqual((found[0], found[-1]), ({1}, None))
        self.assertLessEqual(sum(len(b or ()) for b in m._below.values()), members.MAX_BELOW)
        many = set(range(members.MAX_SHARED + 1))   # 함수 하나를 아주 많은 객체가 함께 쓴다
        m = self.members(owners={0: many})
        self.assertEqual(m._this(0, [("P", 0)]), set())
        self.assertEqual(m._cache, {(0, ("P", 0)): None})
        table = {}                                  # this.이름 에 함수를 아주 많이 저장한다
        members._put(table, 0, "run", range(5000))
        self.assertEqual(len(table[0]["run"]), members.MAX_METHODS + 1)
        m = self.members(members=table, owners={0: {0}}, _definers=({"run": [0]}, {}),
                         facts={0: types.SimpleNamespace(loads={4: {("P", 0)}})})
        self.assertEqual(m.targets(0, [("g", 4, "run")]), set())

    def test_arguments_that_vary(self):
        """부를 때마다 다른 인자로 만든 객체는 하나로 보지 않는다. 한 번만 부르는 함수의 인자는 하나로 정해져 있다."""
        def facts(**known):
            f = xref._Facts()
            for name, value in known.items():
                setattr(f, name, value)
            return f

        def varies(value=("P", 1), slots=(), args=((), (("f", 9),)), **caller):
            f = flow.Flow.__new__(flow.Flow)
            f.facts = {1: facts(results={0: ({("f", 2)}, args)}, **caller), 2: facts()}
            f.module_ids, f.calls_of = {}, {2: [(1, 0)]}
            f.res = types.SimpleNamespace(env=lambda fid, env: ["here"], slots={("here", 0): set(slots)})
            f.once = f._called_once()
            return f._varies(2, value)

        self.assertFalse(varies())
        self.assertTrue(varies(slot_stores=[(None, 0, {("f", 2)})]))    # 변수에 담아 두면 다른 데서도 부를 수 있다
        self.assertTrue(varies(built={8: {("f", 2)}}))                  # new 로도 부른다
        self.assertTrue(varies(args=((), (("f", 8), ("f", 9)))))        # 반복문에서 다른 값으로 부른다
        slot = ("l", None, 0)
        self.assertFalse(varies(slot, slots=[(2, ("P", 1))]))
        self.assertTrue(varies(slot, slots=[(2, ("P", 1))], returns={("f", 2)}))    # 바깥 함수의 인자
        self.assertTrue(varies(slot, slots=[(1, ("f", i)) for i in range(flow.MAX_TARGETS + 1)]))

    def test_too_many_returns_are_unknown(self):
        """돌려주는 값이 너무 많으면 일부만 보여 주지 않고 모르는 것으로 둔다."""
        f = flow.Flow.__new__(flow.Flow)
        f._results = {}
        f.facts = {n: types.SimpleNamespace(returns={("o", i) for i in range(n)})
                   for n in (flow.MAX_TARGETS, flow.MAX_TARGETS + 1)}
        self.assertEqual([len(f._returns(n)) for n in f.facts], [flow.MAX_TARGETS, 0])

    def test_shared_table_is_not_expanded(self):
        """메서드 표 하나를 넘겨받는 클래스가 한도를 넘으면 클래스마다 펼치지 않는다."""
        path, = glob.glob(os.path.join(HERE, "fixtures", "probe_many_v*.hbc"))
        hf, tables = HBCFile(path), []
        with mock.patch.object(members.Members, "_add_table", lambda self, owner, rows: tables.append(owner)):
            with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
                funcs, codes, _ = hbcconvertghidra.from_hbc(hf, os.path.join(d, "out.hasm"))
                xref.build_refs(hf, funcs, codes)
        self.assertEqual(len(tables), 3)

    def test_this_in_native_classes(self):
        for meta, _ in self.each("probe_native_v*.hbc"):
            fns, first = {f["id"]: f for f in meta["functions"]}, {}
            for f in meta["functions"]:         # 같은 이름의 함수는 id 가 작은 쪽이 Base 의 것이다
                first.setdefault(f["label"], f["id"])
            callers = {}
            for a, ts in meta["var_calls"]:
                f = next(f for f in fns.values() if f["offset"] <= a < f["offset"] + f["size"])
                if [fns[t]["label"] for t in ts] == ["to_run"]:
                    self.assertEqual(ts, [first["to_run"]])
                    callers[f["id"]] = f["label"]
            self.assertLessEqual({"on_tap", "send_body"}, set(callers.values()))
            self.assertEqual(len(callers), 4)   # 위의 둘과 size 의 getter, setter
            labels = {f["label"] for f in fns.values()}
            self.assertLessEqual({"login", "login_generator", "login_body", "send", "send_generator", "send_body"}, labels)

    def test_async_names(self):
        """Babel 이 바꾼 async 함수의 본문에 원래 이름이 붙고, 그 안의 this 도 이어진다."""
        for meta, _ in self.each("probe_async_v*.hbc"):
            labels = {f["label"] for f in meta["functions"]}
            self.assertLessEqual({n + part for n in ("login", "save", "isRooted", "send", "mixed", "on_tap")
                                  for part in ("_generator", "_body")} | {"count_body", "old_body"}, labels)
            self.assertFalse([n for n in labels if n.startswith(("?anon", "_callee"))])
            got = self.linked(meta)
            for caller in ("send_body", "old_body", "mixed_body"):
                self.assertEqual(got.get(caller), {"api_sign"}, caller)

    def test_react_native_modules(self):
        """require 로 가져온 모듈의 함수, 클래스 메서드, getter 로 이어지는지 확인한다."""
        for meta, _ in self.each("probe_metro_v*.hbc"):
            fns = {f["id"]: f for f in meta["functions"]}
            self.assertEqual([(m, deps) for m, _, deps, _ in meta["modules"]], [
                (10, []), (11, []), (12, []), (13, []), (14, [13, 10]), (20, [11, 10, 12, 14]), (21, [20, 30]),
                (30, [31]), (31, [32]), (32, []), (40, [None, 41, 42]), (41, []), (42, []), (43, [])])
            for m, fid, _, _ in meta["modules"]:
                self.assertEqual(fns[fid]["label"], "module_%d" % m)
            screen = next(f for f in fns.values() if f["label"] == "screen")
            got = {}
            for a, kind, t, _ in sorted(meta["refs"]):
                if kind == "c" and screen["offset"] <= a < screen["offset"] + screen["size"]:
                    got.setdefault(a, []).append(fns[t]["label"])
            want = [["to_sign"], ["module_10_default"], ["to_getter"], ["to_whole"], ["module_12"], ["to_whole"],
                    ["to_class"], ["to_expired"], ["to_sign"], ["module_10"], ["to_sign"]]
            if meta["hbc_version"] >= 98:       # f.call 을 내장 함수인지에 따라 두 갈래로 컴파일한다
                want.append(["to_sign"])
            self.assertEqual(list(got.values()), want)

    def test_modules_of_recent_metro(self):
        """deps 를 넘기지 않은 모듈과 id 가 32비트보다 큰 모듈도 찾고, 그 모듈의 함수로 잇는다."""
        for meta, _ in self.each("probe_ids_v*.hbc"):
            fns = {f["id"]: f for f in meta["functions"]}
            self.assertEqual([(m, deps) for m, _, deps, _ in meta["modules"]],
                             [(0, [1, 28639621172, 3]), (1, []), (3, []), (28639621172, [1])])
            for caller in (next(fns[fid] for m, fid, _, _ in meta["modules"] if m == 0),
                           next(f for f in fns.values() if f["label"] == "big")):
                called = [fns[t]["label"] for a, kind, t, _ in sorted(meta["refs"])
                          if kind == "c" and caller["offset"] <= a < caller["offset"] + caller["size"]]
                self.assertIn("module_1", called)
                self.assertIn("to_start", called)

    def test_modules_of_development_bundle(self):
        """deps 가 객체이거나 null 인 개발용 번들의 모듈도 찾고, 그 모듈의 함수로 잇는다."""
        for meta, _ in self.each("probe_metro_v*.hbc"):
            fns = {f["id"]: f for f in meta["functions"]}
            f = next(f for f in fns.values() if f["label"] == "lazy_caller")
            got = [[fns[t]["label"] for t in ts] for a, ts in meta["var_calls"] if f["offset"] <= a < f["offset"] + f["size"]]
            self.assertEqual(sorted(got), [["module_41"], ["module_42"], ["to_bare"]])

    def test_labels_replace_minified_names(self):
        for meta, _ in self.each("probe_metro_v*.hbc"):
            labels = {(f["name"], f["label"]) for f in meta["functions"]}
            self.assertLessEqual({("s", "to_sign"), ("t", "to_getter"), ("k", "to_class"), ("value", "to_expired"),
                                  ("get", "to_size"), ("load", "load"), ("", "module_11_exports"), ("", "to_proto")}, labels)

    def test_call_names(self):
        """이을 함수가 없는 호출에는 부르는 대상의 이름이 붙고, 이름이 같은 자기 자신으로 잇지 않는다."""
        for meta, _ in self.each("probe_metro_v*.hbc"):
            fns = {f["label"]: f for f in meta["functions"]}

            def inside(name, rows):
                f = fns[name]
                return [r[1] for r in rows if f["offset"] <= r[0] < f["offset"] + f["size"]]

            self.assertEqual(inside("exists", meta["call_names"]), ["NativeModules.FileCheck.exists"])
            self.assertNotIn("c", inside("exists", meta["refs"]))
            self.assertIn("NativeModules.Vault.open", inside("vault", meta["call_names"]))
            self.assertIn("JSON.stringify", inside("vault", meta["call_names"]))
            self.assertEqual(inside("inner_cb", meta["call_names"]), ["?.run"])
            self.assertEqual(inside("picked", meta["call_names"]), ["?.scan"])
            self.assertIn("\\ud800 lone", meta["string_values"].values())

    def test_module_list(self):
        for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "probe_metro_v*.hbc"))):
            with self.subTest(file=os.path.basename(p)), tempfile.TemporaryDirectory() as d:
                self.assertEqual(convert(p, d).returncode, 0)
                with open(os.path.join(d, "modules.tsv"), encoding="utf-8-sig") as fp:
                    rows = [line.rstrip("\n").split("\t") for line in fp][1:]
                kinds = {int(r[1]): r[0] for r in rows}
                self.assertEqual([kinds[m] for m in (21, 20, 30)], ["앱 후보"] * 3)
                self.assertEqual([kinds[m] for m in (31, 32)], ["라이브러리 (react-native)"] * 2)
                self.assertEqual(rows[0][1], "21")
                row = next(r for r in rows if r[1] == "30")
                self.assertEqual((row[4], row[5]), ("exists, vault, outer, either, lone", "FileCheck, Vault"))
                self.assertIn("https://library.example/", next(r for r in rows if r[1] == "32")[6])

    def test_module_kinds(self):
        """라이브러리에서 닿는 모듈은 앱에서 바로 가져와도 라이브러리다. export * 로 모은 이름도 알아본다."""
        mods = {0: (0, [1, 2, 3, 6]), 1: (1, [4]), 2: (2, [3]), 3: (3, []), 4: (4, []),
                5: (5, []), 6: (6, [7, 8]), 7: (7, []), 8: (8, [])}
        exports = {1: ["screen", "createStackNavigator"], 2: ["NativeModules", "StyleSheet", "Platform"],
                   7: ["format", "parseISO"], 8: ["addDays"]}
        got = modules.classify(mods, exports, set(), {6}, 0)
        self.assertEqual({m: k for m, (k, _) in got.items()}, {
            0: "앱 후보", 1: "앱 후보", 4: "앱 후보", 5: "기타", 2: "라이브러리 (react-native)", 3: "라이브러리 (react-native)",
            6: "라이브러리 (date-fns)", 7: "라이브러리 (date-fns)", 8: "라이브러리 (date-fns)"})
        # 앱의 모음 모듈이 react-native 를 함께 가져와도 라이브러리가 되지 않는다
        got = modules.classify({0: (0, [1]), 1: (1, [2, 3]), 2: (2, []), 3: (3, [])},
                               {2: ["NativeModules", "StyleSheet", "Platform"], 3: ["Card"]}, set(), {1}, 0)
        self.assertEqual(got[1][0], "앱 후보")

    def test_module_groups(self):
        """목록에 없는 라이브러리는 대표 모듈 하나로 묶고, 공용 모듈을 많이 쓰는 앱 폴더는 묶지 않는다."""
        lib, shared, screens = list(range(100, 110)), list(range(20, 26)), list(range(30, 38))
        deps = {0: [1], 1: [100, 10] + shared, 10: screens}
        deps.update({m: [m + 1] if m < 109 else [100] for m in lib})        # 안쪽끼리 서로 가져온다
        deps[100] = lib[1:] + [20]
        deps.update({m: [] for m in shared})
        deps.update({m: [20 + m % 6, 21] for m in screens})
        mods = {m: (m, d) for m, d in deps.items()}
        kinds = modules.classify(mods, {}, set(), set(), 0)
        self.assertEqual(modules.find_groups(mods, 0, kinds), {100: set(lib)})
        self.assertEqual(modules.find_groups(mods, None, kinds), {})

    def test_module_list_cells(self):
        """번들에서 온 글자가 표를 깨거나 엑셀 수식이 되지 않는다."""
        self.assertEqual(modules.cell("=HYPERLINK(1)"), "'=HYPERLINK(1)")
        self.assertEqual(modules.cell("a\tb\nc"), "a\\tb\\nc")

    def test_names_lost_by_compilers(self):
        for name, own in (("?anon_0_login", "login"), ("?anon_0_?anon_1_", ""), ("_callee2$", ""), ("?anon_0__callee", ""),
                          ("on_callee", "on_callee"), ("login", "login")):
            self.assertEqual(members.own_name(name), own)

    def test_findings_file(self):
        """찾은 값에 그것을 쓰는 함수와 모듈이 붙고, 라이브러리의 것은 뒤로 간다."""
        for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "probe_metro_v*.hbc"))):
            with self.subTest(file=os.path.basename(p)), tempfile.TemporaryDirectory() as d:
                self.assertEqual(convert(p, d).returncode, 0)
                with open(os.path.join(d, "findings.tsv"), encoding="utf-8-sig") as fp:
                    rows = [line.rstrip("\n").split("\t") for line in fp][1:]
                self.assertEqual([(r[0], r[1], r[2], r[5]) for r in rows], [
                    ("앱 후보", "루팅·후킹 탐지", "/sbin/su", "21"),
                    ("라이브러리 (react-native)", "URL", "https://library.example/", "32")])
                self.assertRegex(rows[0][4], r"^F\d+_module_21$")

    def test_findings_name_async_function_once(self):
        """async 함수가 여러 조각으로 나뉘어도 먼저 볼 것에는 겉 함수 하나만 나온다."""
        for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "probe_async_v*.hbc"))):
            with self.subTest(file=os.path.basename(p)), tempfile.TemporaryDirectory() as d:
                self.assertEqual(convert(p, d).returncode, 0)
                with open(os.path.join(d, "findings.tsv"), encoding="utf-8-sig") as fp:
                    rows = [line.rstrip("\n").split("\t") for line in fp][1:]
                self.assertEqual([r[2] for r in rows], ["isRooted"])

    def test_findings_skip_labels_and_assets(self):
        """번역문, 언어 코드, 자리 표시, 그림 파일의 해시는 키 목록에 넣지 않고, 이름으로 쓴 주소는 넣는다."""
        for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "probe_ids_v*.hbc"))):
            with self.subTest(file=os.path.basename(p)), tempfile.TemporaryDirectory() as d:
                self.assertEqual(convert(p, d).returncode, 0)
                with open(os.path.join(d, "findings.tsv"), encoding="utf-8-sig") as fp:
                    rows = [line.rstrip("\n").split("\t") for line in fp][1:]
                self.assertEqual([(r[1], r[2], r[5]) for r in rows], [
                    ("키·비밀값", "demo-key-1", "3"), ("URL", "https://pinned.example/api", "3")])

    def test_finding_values(self):
        fake = "Zk93LmQ2cTdYcFJ0" + "VjFuOEtzQWg0QndF"        # 비밀값 검사 도구가 진짜로 오해하지 않게 나눠 적는다
        want = {
            findings.SECRET: [("AIza" + "B" * 35, None), ("-----BEGIN RSA " + "PRIVATE KEY-----", None), (fake, None),
                              ("00112233445566778899" + "aabbccddeeff", None), ("abcdef98" + "76543210", "iv"),
                              ("demo-secret", "clientSecret"), ("demo-key", "X-Api-Key"), ("demo", "password"),
                              ("abcdef98" + "76543210", "aesIv"), ("pepper", "userSalt")],
            findings.URL: [("https://api.example.com/v2", "baseUrl"), ("wss://push.example/s", None),
                           ("myapp://pay", None), ("10.20.30.40:8080", None)],
            findings.PATH: [("/auth/login", None), ("/accounts/{id}/balance?detail=1", None)],
            findings.ROOT: [("/sbin/su", None), ("/Applications/Cydia.app", None), ("isJailBroken", None),
                            ("com.topjohnwu.magisk", None), ("frida-server", None), ("isRooted", None)],
            findings.PIN: [("sha256/" + "A" * 43 + "=", None), ("sslPinning", None), ("certificatePinner", None)],
        }
        for category, values in want.items():
            for text, name in values:
                with self.subTest(text=text):
                    self.assertEqual((findings.match_value(text, name, True) or (None,))[0], category)
        for text, name in [
                ("http://www.w3.org/2000/svg", None), ("https://", None), ("1.2.3", None), ("999.1.1.1", None),
                ("Friday", None), ("exposedVariable", None), ("spinning", None), ("keyspinner", None), ("password", "password"),
                ("some words here", "secret"), ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", None),
                ("An_index_signature_parameter_cannot_have_an_initializer_1020", "key"),
                ("createNativeStackNavigatorWithOptions2", None), ("0" * 32, None),
                ("00112233445566778899" + "aabbccddeeff", "hash"), ("text/html", None), ("/ > /", None),
                ("ArrowOutOfBoxModified_Stroke2_Corner2_Rounded", "glyph"), ("Livonian", "liv"), ("asphalt", "basalt"),
                ("비밀번호", "apiKey"), ("Mot-de-passe", "login.password"), ("******", "password"), ("<eos>", "eosToken"),
                ("com.example.server.createAppPassword", "ComExampleServerCreateAppPassword"),
                ("device-token", "DEVICE_TOKEN"), ("giuffrida", None), ("d09GMgABAAAAACxUAA4A" + fake, None),
                ("iVBORw0KGgo" + fake, None), ("00112233445566778899" + "aabbccddeeff", "sha256")]:
            with self.subTest(text=text):
                self.assertIsNone(findings.match_value(text, name, True))
        # 라이브러리에 흔한 password: 'username' 같은 값은 뺀다
        self.assertIsNone(findings.match_value("username", "password", False))
        self.assertIsNotNone(findings.match_value("s3cret-demo", "password", False))

    def test_literal_with_parent(self):
        """{__proto__: null, ...} 의 리터럴은 부모 레지스터가 앞에 있어 오퍼랜드 위치가 다르다 (v98 부터)."""
        for meta, _ in self.each("probe_metro_v9[89].hbc"):
            self.assertIn("{'first': 1, 'second': 'two', 'third': null}", [t for _, t in meta["literal_notes"]])


class BuildExtensions(unittest.TestCase):
    """tools/build_extensions.py 를 가짜 Ghidra 와 Gradle 로 돌린다."""

    def setUp(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import build_extensions
        self.tool = build_extensions
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.extension, self.cache, self.out = (os.path.join(tmp.name, d) for d in ("extension", "cache", "out"))
        self.dist = os.path.join(self.extension, "dist")
        for d in (self.dist, self.cache, self.out):
            os.makedirs(d)
        entries = []
        for version in "1.1", "1.2":
            path = os.path.join(self.cache, "ghidra_%s_PUBLIC_20260101.zip" % version)
            with zipfile.ZipFile(path, "w") as z:
                tool = zipfile.ZipInfo("ghidra_%s_PUBLIC/support/sleigh" % version)
                tool.external_attr = 0o100755 << 16
                z.writestr(tool, "")
                z.writestr("ghidra_%s_PUBLIC/LICENSE" % version, "")
            entries.append({"version": version, "date": "20260101", "java": "21", "sha256": self.tool.sha256(path)})
        self.entries(entries)
        self.built, self.fail = [], None

    def entries(self, value=None):
        path = os.path.join(self.extension, "ghidra-versions.json")
        if value is None:
            with open(path, encoding="utf-8") as fp:
                return json.load(fp)
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(value, fp)

    def gradle(self, command, **_):
        home = next(a.split("=", 1)[1] for a in command if a.startswith("-PGHIDRA_INSTALL_DIR="))
        if os.name != "nt":
            self.assertTrue(os.access(os.path.join(home, "support", "sleigh"), os.X_OK))
            self.assertFalse(os.access(os.path.join(home, "LICENSE"), os.X_OK))
        version = os.path.basename(home).split("_")[1]
        self.built.append(version)
        if version == self.fail:
            return subprocess.CompletedProcess(command, 1, b"compile error")
        with open(os.path.join(self.dist, "ghidra_%s_PUBLIC_20260102_HermesGhidra.zip" % version), "w") as fp:
            fp.write("new " + version)
        return subprocess.CompletedProcess(command, 0, b"")

    def build(self, *versions, out=None):
        argv = ["build_extensions.py", "-o", out or self.out, "--cache", self.cache] + list(versions)
        with mock.patch.object(self.tool, "EXTENSION", self.extension), mock.patch.object(sys, "argv", argv), \
                mock.patch.object(self.tool.shutil, "which", return_value="gradle"), \
                mock.patch.object(self.tool.subprocess, "run", self.gradle), \
                mock.patch.object(self.tool.urllib.request, "urlopen", side_effect=AssertionError("받으면 안 됨")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.tool.main()

    def old(self, folder, version):
        path = os.path.join(folder, "ghidra_%s_PUBLIC_20250101_HermesGhidra.zip" % version)
        with open(path, "w") as fp:
            fp.write("old " + version)

    def zips(self, folder):
        """{버전: 내용}. SHA256SUMS.txt 가 폴더의 zip 과 맞는지도 본다."""
        found, sums = {}, []
        for path in sorted(glob.glob(os.path.join(folder, "*.zip"))):
            with open(path, "rb") as fp:
                data = fp.read()
            sums.append("%s  %s\n" % (hashlib.sha256(data).hexdigest(), os.path.basename(path)))
            version = os.path.basename(path).split("_")[1]
            self.assertNotIn(version, found, "같은 버전의 옛 zip 이 남음")
            found[version] = data.decode()
        with open(os.path.join(folder, "SHA256SUMS.txt"), encoding="utf-8") as fp:
            self.assertEqual(fp.read(), "".join(sums))
        return found

    def test_all_versions(self):
        for version in "1.0", "1.1":            # 목록에서 빠진 버전과, 날짜만 다른 같은 버전
            self.old(self.out, version)
        self.build()
        self.assertEqual(self.zips(self.out), {"1.1": "new 1.1", "1.2": "new 1.2"})

    def test_one_version_keeps_the_others(self):
        for version in "1.1", "1.2":
            self.old(self.out, version)
        self.build("1.2")
        self.assertEqual(self.built, ["1.2"])
        self.assertEqual(self.zips(self.out), {"1.1": "old 1.1", "1.2": "new 1.2"})

    def test_output_in_dist(self):
        self.old(self.dist, "1.1")
        self.build(out=self.dist)
        self.assertEqual(self.zips(self.dist), {"1.1": "new 1.1", "1.2": "new 1.2"})

    def test_stops_on_errors(self):
        self.fail = "1.1"
        with self.assertRaisesRegex(SystemExit, "compile error"):
            self.build()
        self.assertEqual(self.built, ["1.1"])
        with self.assertRaisesRegex(SystemExit, "9.9"):
            self.build("9.9")
        entries = self.entries()
        entries[0]["sha256"] = "0" * 64
        self.entries(entries)
        self.built = []
        with self.assertRaisesRegex(SystemExit, "SHA-256"):
            self.build()
        self.assertEqual(self.built, [])


class Processor(unittest.TestCase):
    def test_table_covers_released_versions(self):
        """Hermes 릴리스 태그에 있는 HBC 버전."""
        released = {51, 58, 59, 60, 62, 71, 74, 76, 83, 84, 85, 89, 90, 94, 96, 98, 99}
        self.assertLessEqual(released, {int(v) for v in hbc.opcode_table()})

    def test_table_is_well_formed(self):
        """표를 고치거나 새 버전을 추가하다 잘리거나 겹친 항목이 생기면 여기서 걸린다."""
        known = {"Reg8", "Reg32", "UInt8", "UInt16", "UInt32", "Addr8", "Addr32", "Imm32", "Double"}
        for v, t in hbc.opcode_table().items():
            with self.subTest(version=v):
                self.assertRegex(t["source_commit"], r"^[0-9a-f]{40}$")
                names = [e[0] for e in t["opcodes"]]
                self.assertEqual(len(names), len(set(names)))
                self.assertTrue(100 < len(names) <= 256, len(names))
                for e in t["opcodes"]:
                    self.assertLessEqual(set(e[1]), known, e)
                    self.assertTrue(len(e) == 2 or len(e[2]) == len(e[1]), e)

    def test_generates_all_versions(self):
        sys.path.insert(0, os.path.join(ROOT, "processor"))
        import gen_hermes_sleigh as gen
        for v in gen.known_versions():
            with self.subTest(version=v), contextlib.redirect_stdout(io.StringIO()):
                text, n = gen.gen_slaspec(v)
                self.assertTrue(text.isascii() if hasattr(text, "isascii") else True,
                                "Java sleigh 컴파일러는 ASCII 가 아닌 주석에서 실패한다")
                ops = {m for m in re.findall(r"^:(\w+)", text, re.M)}
                # 네이티브 디컴파일러의 연산당 입력 한계 16 (연산 번호 포함)
                for args in re.findall(r"\b[A-Z]\w*\(([^()]*)\);", text):
                    self.assertLessEqual(len(args.split(",")) + 1, 16, args)
                self.assertEqual(ops, {e[0] for e in hbc.opcode_table()[str(v)]["opcodes"]})


if __name__ == "__main__":
    unittest.main()
