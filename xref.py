#!/usr/bin/env python3
"""
xref.py - 디스어셈블 결과에서 문자열·클로저·호출 상호참조를 만든다 (hbcconvertghidra.py 가 쓴다).

호출 대상은 레지스터에 담긴 값을 추적해 찾는다.
  1) 함수마다 제어 흐름을 따라 레지스터 값(클로저, 속성 이름, 환경, 환경에서 읽은 값)을 구한다.
  2) 어느 함수가 어느 환경에서 만들어졌는지 이어서, 바깥 함수의 변수(환경 슬롯)에 저장된 함수를 찾는다.
     슬롯은 Hermes 가 컴파일할 때 정한 위치라 이름으로 추측하지 않는다.
  3) 객체 속성, require 로 가져온 모듈, 호출 결과에 담긴 함수는 flow.py 로 따라간다.
  4) this.메서드() 는 this 가 어느 클래스나 객체인지 찾아 members.py 로 잇는다.
  5) 그래도 못 찾은 속성 호출은 그 이름으로 저장된 함수가 적을 때만 연결한다 (추정).

레지스터 값은 튜플로 나타낸다.
    ("f", 함수 id)              클로저
    ("g", 오프셋, 이름)         그 명령이 속성에서 꺼낸 값
    ("i", 오프셋, 번호)         그 명령이 배열에서 꺼낸 값
    ("r", 오프셋)               그 명령이 부른 함수의 결과
    ("c", 오프셋)               new 로 부른 생성자가 this 대신 돌려준 객체
    ("o", 오프셋) ("a", 오프셋) 그 명령이 만든 객체 (new 로 만든 것도), 배열
    ("P", 번호)                 이 함수가 받은 인자 (0 = this. 생성자 안에서 만들어진 this 도)
    ("p", 함수 id)              그 클래스의 prototype
    ("N",) ("Np",)              new.target 과 그 prototype
    ("s", 문자열 id) ("n", 수)  상수
    ("b", 이름)                 엔진 내장 함수 ("Object.defineProperty")
    ("G",)                      전역 객체
    ("e", 기준, 단계)           환경. 기준에서 부모로 단계만큼 올라간 것.
                                기준: None = 이 함수를 만든 환경, 정수 = 그 오프셋의 명령이 만든 환경,
                                      ("f"·"l" 값) = 그 함수를 만든 환경, ("v", "l" 값) = 그 슬롯에 담긴 환경
    ("l", 환경 값, 슬롯)        환경 슬롯에서 읽은 값
"""
import functools
import os
import sys
import threading
from collections import namedtuple

from flow import Flow, find_entry, find_modules
from hbc import END_OPS, EXTRA_WRITES, HBCError, SWITCH_OPS, has_dst
from members import Members, async_names, is_callee

CLOSURE_OPS = ("CreateClosure", "CreateGeneratorClosure", "CreateAsyncClosure", "CreateGenerator",
               "CreateBaseClass", "CreateDerivedClass")
GENERATOR_OPS = ("CreateGenerator", "CreateGeneratorLongIndex")
CLASS_OPS = ("CreateBaseClass", "CreateDerivedClass")
PROP_LOAD_OPS = ("GetById", "TryGetById")
PROP_STORE_OPS = ("PutById", "TryPutById", "PutNewOwnById", "PutNewOwnNEById", "PutOwnById", "DefineOwnById")
VAL_STORE_OPS = ("PutByVal", "PutOwnByVal", "DefineOwnByVal")
ELEMENT_STORE_OPS = ("PutOwnByIndex", "DefineOwnByIndex", "DefineOwnInDenseArray")
GETTER_OPS = ("PutOwnGetterSetterByVal", "DefineOwnGetterSetterByVal")
NEW_ENV_OPS = ("CreateEnvironment", "CreateInnerEnvironment", "CreateFunctionEnvironment",
               "CreateTopLevelEnvironment")
# 여기서 꺼낸 함수는 엔진 내장이다. 번들에 같은 이름의 함수(lodash 의 max 등)가 있어도 연결하지 않는다
BUILTIN_OBJECTS = frozenset((
    "Array", "ArrayBuffer", "BigInt", "Date", "JSON", "Math", "Number", "Object", "Promise", "Proxy",
    "Reflect", "String", "Symbol"))
# 뜻이 없는 이름. 추정에 쓰지 않고, 함수 이름으로는 다른 이름이 없을 때만 쓴다
GENERIC_NAMES = frozenset(("default", "exports", "value", "get", "set", "constructor", "prototype", "key"))
NOT_GUESSED = frozenset(("default", "exports", "call", "apply", "bind"))
SHORT_NAME = 2                  # 압축 도구가 붙인 것으로 보는 이름의 길이
MAX_CALL_CANDIDATES = 3         # 속성 이름으로 추정할 때 허용하는 후보 수
MAX_VAR_TARGETS = 8             # 변수로 찾은 대상이 이보다 많으면 연결하지 않는다 (공용 래퍼 등)
STACK, MAX_DEPTH = 1 << 29, 300000      # 값을 따라가는 재귀에 쓰는 스택 (자바 쪽과 같은 크기)
if os.name == "nt":                     # Windows 의 파이썬은 256MB 부터 거절한다
    STACK, MAX_DEPTH = (1 << 28) - (1 << 16), 150000
MAX_VALUES = 16                 # 레지스터 하나에 대해 기억하는 값의 수
EMPTY = frozenset()
THIS = frozenset([("P", 0)])
NEW_TARGET = frozenset([("N",)])
MAKE_THIS_OPS = ("CreateThis", "CreateThisForNew", "CreateThisForSuper")


def _envs(vals):
    """값들이 환경으로 쓰일 때의 환경 값들. 최신 Hermes 의 async 본문은 바깥 환경을 슬롯에 담아 두었다가 다시 읽는다."""
    return frozenset(x if x[0] == "e" else ("e", ("v", x), 0) for x in vals
                     if x[0] == "e" or x[0] == "l" and not (isinstance(x[1][1], tuple) and x[1][1][0] == "v"))


def is_call(name):
    """대상이 두 번째 레지스터에 있는 호출인가."""
    return (name.startswith(("Call", "Construct"))
            and not name.startswith(("CallDirect", "CallBuiltin", "CallRequire")))


class _Facts:
    """한 함수에서 모은 사실."""
    __slots__ = ("created", "envs", "slot_stores", "stores", "getters", "setters", "calls", "loads", "results", "objects", "arrays",
                 "returns", "es_module", "elements", "parents", "generators", "made", "built")

    def __init__(self):
        self.created = []           # (함수 id, 환경 값들)
        self.envs = {}              # 오프셋 -> 부모 환경 값들 (빈 집합이면 부모 없음)
        self.slot_stores = []       # (환경 값, 슬롯, 값들)
        self.stores = []            # (객체 값들, 속성 이름, 값들)
        self.getters = []           # (객체 값들, 속성 이름, getter 값들)
        self.setters = []           # (객체 값들, setter 값들)
        self.calls = []             # (명령, 값들)
        self.loads = {}             # 오프셋 -> 속성을 꺼낸 객체의 값들
        self.results = {}           # 오프셋 -> (부른 값들, [인자 값들])  0번 인자 = this
        self.objects = {}           # 오프셋 -> {속성 이름: 리터럴 항목}
        self.arrays = {}            # 오프셋 -> [리터럴 항목]
        self.returns = EMPTY        # 돌려주는 값들
        self.es_module = False      # __esModule 을 정의하는가
        self.elements = []          # (배열 값들, 원소 값들)
        self.parents = []           # (클래스 함수 id, 부모 클래스 값들)  class A extends B
        self.made = {}              # 오프셋 -> 거기서 new 로 만든 객체의 클래스 값들
        self.built = {}             # Construct 의 오프셋 -> 부른 값들
        self.generators = []        # 이 함수가 CreateGenerator 로 만드는 본문 함수 id 들


def _call_args(ins, regs, this_reg):
    """호출 명령의 인자 레지스터 [this, 인자 1, ...]. 모르면 None."""
    if ins.name in ("Call1", "Call2", "Call3", "Call4"):
        return regs[2:]
    if ins.name in ("Call", "CallLong") and this_reg is not None:
        return [this_reg - i for i in range(min(ins.operands[2][1], this_reg + 1))]
    return None


def _step(ins, state, hf, this_reg, facts):
    """명령 하나를 실행해 state(레지스터 -> 값 집합)를 고친다. facts 가 있으면 사실을 기록한다."""
    name, ops = ins.name, ins.operands
    regs = [v for t, v, _ in ops if t.startswith("Reg")]
    get, strings = state.get, hf.strings
    new = EMPTY                                 # 첫 레지스터에 들어갈 값
    if name in ("Mov", "MovLong"):
        new = get(regs[1], EMPTY)
    elif name.startswith(CLOSURE_OPS):
        fid = next((v for _, v, m in ops if m == "function_id"), None)
        if fid is not None:
            new = frozenset([("f", fid)])
            if facts:
                env = regs[2 if name.startswith(CLASS_OPS) else 1]
                facts.created.append((fid, _envs(get(env, EMPTY))))
                if name.startswith("CreateDerivedClass"):
                    facts.parents.append((fid, get(regs[3], EMPTY)))
                elif name in GENERATOR_OPS:
                    facts.generators.append(fid)
    elif name.startswith("LoadConstString"):
        new = frozenset([("s", ops[1][1])])
        if facts and ops[1][1] < len(strings) and strings[ops[1][1]] == "__esModule":
            facts.es_module = True
    elif name in ("LoadConstUInt8", "LoadConstInt", "LoadConstZero"):
        new = frozenset([("n", ops[1][1] if len(ops) > 1 else 0)])
    elif name == "LoadConstDouble":             # 모듈 id 를 32비트보다 큰 수로 붙이는 번들이 있다
        if ops[1][1].is_integer() and abs(ops[1][1]) < 1 << 53:
            new = frozenset([("n", int(ops[1][1]))])
    elif name == "GetGlobalObject":
        new = frozenset([("G",)])
    elif name in ("LoadParam", "LoadParamLong"):
        new = frozenset([("P", ops[1][1])])
    elif name == "LoadThisNS" or name == "CreateThisForSuper" and get(regs[2], NEW_TARGET) & NEW_TARGET:
        new = THIS
    elif name == "CoerceThisNS":
        new = get(regs[1], EMPTY)
    elif name in MAKE_THIS_OPS:                 # CreateThisForSuper 는 new 자식() 의 생성자를 부르는 쪽에 펼친 것
        new = frozenset([("o", ins.offset)])
        if facts:
            facts.objects[ins.offset] = {}
            facts.made[ins.offset] = get(regs[1 if name == "CreateThisForNew" else 2], EMPTY)
    elif name == "SelectObject":                # super() 나 생성자가 돌려준 값과 this 가운데 하나
        new = frozenset([v for v in get(regs[1], EMPTY) if v == ("P", 0) or v[0] == "o"]
                        + [v for v in get(regs[2], EMPTY) if v[0] == "c"])
    elif name == "GetNewTarget":
        new = NEW_TARGET
    elif name == "NewObjectWithParent" and ("Np",) in get(regs[1], EMPTY):
        new = THIS                              # class 의 생성자는 this 를 직접 만든다
    elif name.startswith(PROP_LOAD_OPS):
        sid = next((v for _, v, m in ops if m == "string_id"), None)
        base = get(regs[1], EMPTY)
        if sid is not None and sid < len(strings):
            new = _load(base, strings[sid], ins.offset)
        if facts:
            facts.loads[ins.offset] = base
    elif name in ("GetByVal", "GetByIndex"):
        base = get(regs[1], EMPTY)
        keys = get(regs[2], EMPTY) if name == "GetByVal" else (("n", ops[2][1]),)
        for k in keys:
            if k[0] == "s" and k[1] < len(strings):
                new |= _load(base, strings[k[1]], ins.offset)
            elif k[0] == "n":
                new |= {("i", ins.offset, k[1])}
        if facts:
            facts.loads[ins.offset] = base
    elif name.startswith("NewObject"):
        new = frozenset([("o", ins.offset)])
        if facts:
            lit = hf.literal(ins)
            facts.objects[ins.offset] = {strings[k[1]] if k[0] == "s" and k[1] < len(strings) else k: v
                                         for k, v in lit[1]} if lit else {}
            if name == "NewObjectWithParent":   # 최신 Hermes 는 생성자를 펼치면 new C() 를 이렇게 만든다
                facts.made[ins.offset] = _classes(get(regs[1], EMPTY), facts.loads)
    elif name.startswith("NewArray"):
        new = frozenset([("a", ins.offset)])
        if facts:
            lit = hf.literal(ins)
            facts.arrays[ins.offset] = lit[1] if lit else []
    elif is_call(name) and _call_args(ins, regs, this_reg) is not None:
        new = frozenset([("r", ins.offset)])
        if facts:
            facts.results[ins.offset] = (get(regs[1], EMPTY),
                                         [get(r, EMPTY) for r in _call_args(ins, regs, this_reg)])
    elif name in ("Construct", "ConstructLong"):    # 최신 Hermes 는 class 의 결과를 SelectObject 없이 쓴다
        new = frozenset([("c", ins.offset), ("o", ins.offset)])
        if facts:
            facts.objects[ins.offset] = {}
            facts.made[ins.offset] = facts.built[ins.offset] = get(regs[1], EMPTY)
    elif name.startswith("LoadFromEnvironment"):
        new = frozenset(("l", e, ops[2][1]) for e in _envs(get(regs[1], EMPTY)))
    elif name in NEW_ENV_OPS:
        new = frozenset([("e", ins.offset, 0)])
        if facts:
            if name == "CreateTopLevelEnvironment":
                parent = EMPTY
            elif len(regs) > 1:
                parent = _envs(get(regs[1], EMPTY))
            else:
                parent = frozenset([("e", None, 0)])
            facts.envs[ins.offset] = parent
    elif name == "GetParentEnvironment" or (name == "GetEnvironment" and len(regs) == 1):
        new = frozenset([("e", None, ops[1][1])])
    elif name == "GetEnvironment":
        new = frozenset(("e", e[1], e[2] + ops[2][1]) for e in _envs(get(regs[1], EMPTY)))
    elif name == "GetClosureEnvironment":
        new = frozenset(("e", x, 0) for x in get(regs[1], EMPTY) if x[0] in ("f", "l"))
    if facts:
        if name.startswith("StoreToEnvironment"):
            for e in _envs(get(regs[0], EMPTY)):
                facts.slot_stores.append((e, ops[1][1], get(regs[1], EMPTY)))
        elif name.startswith(PROP_STORE_OPS):
            sid = next((v for _, v, m in ops if m == "string_id"), None)
            if sid is not None and sid < len(strings):
                facts.stores.append((get(regs[0], EMPTY), strings[sid], get(regs[1], EMPTY)))
                if strings[sid] == "__esModule":
                    facts.es_module = True
        elif name.startswith("PutOwnBySlotIdx"):
            for b in get(regs[0], EMPTY):       # 몇 번째 속성인지로 저장한다. 이름은 객체를 만든 명령에 있다
                fields = list(facts.objects.get(b[1], ())) if b[0] == "o" else ()
                if ops[2][1] < len(fields) and isinstance(fields[ops[2][1]], str):
                    facts.stores.append((frozenset([b]), fields[ops[2][1]], get(regs[1], EMPTY)))
        elif name.startswith(VAL_STORE_OPS) and len(regs) >= 3 and get(regs[1]):
            for s in get(regs[2], EMPTY):
                if s[0] == "s" and s[1] < len(strings):
                    facts.stores.append((get(regs[0], EMPTY), strings[s[1]], state[regs[1]]))
        elif name.startswith(ELEMENT_STORE_OPS):
            facts.elements.append((get(regs[0], EMPTY), get(regs[1], EMPTY)))
        elif name in GETTER_OPS:
            for s in get(regs[1], EMPTY):
                if s[0] == "s" and s[1] < len(strings):
                    if get(regs[2]):
                        facts.getters.append((get(regs[0], EMPTY), strings[s[1]], state[regs[2]]))
                    if get(regs[3]):
                        facts.setters.append((get(regs[0], EMPTY), state[regs[3]]))
        elif name == "Ret":
            facts.returns |= get(regs[0], EMPTY)
        elif is_call(name) and len(regs) >= 2 and get(regs[1]):
            facts.calls.append((ins, state[regs[1]]))
    if regs and has_dst(name, [ops[0][0]]):
        if new:
            state[regs[0]] = new if len(new) <= MAX_VALUES else frozenset(sorted(new, key=repr)[:MAX_VALUES])
        else:
            state.pop(regs[0], None)
    for i, _ in EXTRA_WRITES.get(name, ()):
        state.pop(ops[i][1], None)
    if name.startswith(CLASS_OPS) and new:
        state[regs[1]] = frozenset(("p", v[1]) for v in new)


def _load(base, prop, offset):
    """base 의 속성 prop 을 읽은 값. 엔진 내장 객체에서 꺼낸 것은 따라가지 않는다."""
    if prop == "prototype":
        if ("N",) in base:
            return frozenset([("Np",)])
    else:
        builtin = [v[2] for v in base if v[0] == "g" and v[2] in BUILTIN_OBJECTS]
        if builtin:
            return frozenset([("b", "%s.%s" % (min(builtin), prop))])
    return frozenset([("g", offset, prop)])


def _classes(vals, loads):
    """prototype 값들의 클래스 값들. C.prototype -> C"""
    out = {("f", v[1]) for v in vals if v[0] == "p"}
    return frozenset(out.union(*(loads.get(v[1], EMPTY) for v in vals if v[0] == "g" and v[2] == "prototype")))


def _merge(dst, src):
    """dst 에 src 의 값을 더한다. 바뀌었으면 True."""
    changed = False
    for r, vals in src.items():
        old = dst.get(r, EMPTY)
        if not vals <= old and len(old) < MAX_VALUES:
            dst[r], changed = old | vals, True
    return changed


def analyze(hf, func, code):
    """함수 하나의 레지스터 값을 제어 흐름을 따라 추적해 _Facts 를 만든다."""
    facts, this_reg = _Facts(), hf.this_reg(func)
    try:
        handlers = hf.exception_handlers(func)
    except HBCError:
        handlers = []
    index = {ins.offset: i for i, ins in enumerate(code)}
    targets = {}                                # 명령 번호 -> 분기 대상 명령 번호들
    for i, ins in enumerate(code):
        out = [ins.offset + v for t, v, _ in ins.operands if t.startswith("Addr")]
        if ins.name in SWITCH_OPS:
            try:
                default, cases = hf.switch_table(func, ins)
                out = [default] + [t for _, t in cases]
            except HBCError:
                pass
        if out:
            targets[i] = [index[o] for o in out if o in index]
    if not targets and not handlers:            # 분기가 없으면 한 번만 훑으면 된다
        state = {}
        for ins in code:
            _step(ins, state, hf, this_reg, facts)
        return facts

    starts = {0} | {t for ts in targets.values() for t in ts} | {index[t] for _, _, t in handlers if t in index}
    starts |= {i + 1 for i, ins in enumerate(code) if (i in targets or ins.name in END_OPS) and i + 1 < len(code)}
    order = sorted(starts)
    end_of = dict(zip(order, order[1:] + [len(code)]))
    handler_of = [next((index[t] for s, e, t in handlers if s <= ins.offset < e and t in index), None)
                  for ins in code] if handlers else None
    entry, todo = {0: {}}, [0]
    while todo:
        b = todo.pop()
        state = dict(entry[b])
        out = []
        for i in range(b, end_of[b]):
            if handler_of and handler_of[i] is not None:
                h = handler_of[i]               # 예외는 이 명령을 실행하기 전 상태로 나갈 수 있다
                if h not in entry:
                    entry[h] = {}
                    todo.append(h)
                if _merge(entry[h], state) and h not in todo:
                    todo.append(h)
            _step(code[i], state, hf, this_reg, None)
        last = end_of[b] - 1
        out = list(targets.get(last, ()))
        if code[last].name not in END_OPS and end_of[b] < len(code):
            out.append(end_of[b])
        for t in out:
            first = t not in entry
            if (_merge(entry.setdefault(t, {}), state) or first) and t not in todo:
                todo.append(t)
    for b in order:
        if b in entry:
            state = dict(entry[b])
            for i in range(b, end_of[b]):
                _step(code[i], state, hf, this_reg, facts)
    return facts


class Resolver:
    """함수들의 사실을 이어 환경 슬롯에 담긴 값을 찾는다. 환경은 (만든 함수 id, 명령 오프셋)으로 구분한다."""

    def __init__(self, facts):
        self.facts = facts                      # 함수 id -> _Facts
        self.creators, self.slots, self._up, self._active = {}, {}, {}, set()
        for fid, f in facts.items():
            for child, envs in f.created:
                self.creators.setdefault(child, []).append((fid, envs))
        size = -1
        while size != len(self.slots):          # 슬롯에서 꺼낸 함수의 환경(GetClosureEnvironment)은 슬롯을 채워야 풀린다
            size = len(self.slots)
            self._up.clear()
            found = {}
            for fid, f in facts.items():
                for env, slot, vals in f.slot_stores:
                    for site in self.env(fid, env):
                        found.setdefault((site, slot), set()).update((fid, v) for v in vals)
            self.slots = found
        self._up.clear()

    def env(self, fid, value):
        """환경 값 -> 환경들의 집합."""
        _, base, level = value
        if base is None:
            now = self._closure_env(fid)
        elif isinstance(base, tuple):
            key = (fid, base)
            if key in self._active:             # 순환
                return EMPTY
            self._active.add(key)
            if base[0] == "v":
                stored = {x for site in self.env(fid, base[1][1]) for x in self.slots.get((site, base[1][2]), ())
                          if x[1][0] == "e"}
                now = frozenset(s for owner, v in sorted(stored, key=repr) for s in self.env(owner, v))
            else:
                now = frozenset(s for v in self.values(fid, (base,)) if v[0] == "f" for s in self._closure_env(v[1]))
            self._active.discard(key)
        else:
            now = frozenset([(fid, base)])
        for _ in range(level):
            now = frozenset(p for s in now for p in self._parent(s))
        return now

    def _memo(self, key, sources):
        """key 의 환경 집합. sources = [(함수 id, 환경 값들)]. 순환이 있으면 빈 집합으로 끊는다."""
        if key not in self._up:
            self._up[key] = EMPTY
            self._up[key] = frozenset(s for fid, envs in sources for e in envs for s in self.env(fid, e))
        return self._up[key]

    def _closure_env(self, fid):
        return self._memo(fid, self.creators.get(fid, ()))

    def _parent(self, site):
        return self._memo(site, [(site[0], self.facts[site[0]].envs.get(site[1], ()))])

    def values(self, fid, vals):
        """값 집합에서 환경 읽기를 풀어 ("f", …)·("g", …) 만 남긴다."""
        out, todo, seen = set(), [(fid, v) for v in vals], set()
        while todo:
            f, v = todo.pop()
            if v[0] in ("f", "g"):
                out.add(v)
            elif v[0] == "l":
                for site in self.env(f, v[1]):
                    key = (site, v[2])
                    if key not in seen:
                        seen.add(key)
                        todo.extend(self.slots.get(key, ()))
        return out


def pick_label(func, method_name, module_ids, export_name):
    """Ghidra 에 보일 함수 이름. 원래 이름이 없거나 압축된 이름이면 저장된 속성 이름 등으로 바꾼다."""
    name, assigned = func["name"], func["assigned_names"]
    if name and is_callee(name):                # Babel 이 이름 없는 async 함수에 붙인 이름
        return pick_label(dict(func, name=""), method_name, module_ids, export_name) or name
    minified = len(name) <= SHORT_NAME
    if method_name and (minified or name in ("value", "get", "set")):
        return method_name
    if minified:
        better = [a for a in assigned if len(a) > SHORT_NAME]
        better.sort(key=lambda a: a in GENERIC_NAMES)
        if better and better[0] not in GENERIC_NAMES:
            return better[0]
        if export_name:
            return export_name
        if better and not name:
            return better[0]
    if not name and module_ids:
        return "module_%d" % module_ids[0]
    return name


Xrefs = namedtuple("Xrefs", "refs var_calls call_names modules exports native helpers reexports entry")


def _deep(work):
    """work 를 스택을 크게 잡은 스레드에서 돌린다. 서로 결과를 돌려주는 함수가 길게 이어지면 값을 따라가는 재귀가 깊다."""
    def run(*args):
        done = []

        def call():
            try:
                done.append((work(*args), None))
            except BaseException as e:
                done.append((None, e))
        limit, size = sys.getrecursionlimit(), threading.stack_size(STACK)
        try:
            sys.setrecursionlimit(MAX_DEPTH)
            t = threading.Thread(target=call, daemon=True)
            t.start()
            t.join()
        finally:
            sys.setrecursionlimit(limit)
            threading.stack_size(size)
        if done[0][1]:
            raise done[0][1]
        return done[0][0]
    return functools.wraps(work)(run)


@_deep
def build_refs(hf, funcs, codes):
    """상호참조 목록을 만든다. funcs: 함수 메타 목록, codes: {함수 id: 명령 목록}
    funcs 의 assigned_names 와 label 을 채운다.

    반환: Xrefs
      refs = [[from_addr, kind, target, op_index], ...]
        kind "s": 문자열(target=string_id), "f": 클로저 생성(target=function_id),
             "c": 호출(target=function_id)
      var_calls = {from_addr: [function_id, ...]}  변수·속성·모듈을 따라가 찾은 호출 대상
      call_names = {from_addr: 이름}  var_calls 에 없는 호출이 부르는 것 (JSON.stringify, NativeModules.X.y)
      modules = {모듈 id: (factory 함수 id, [의존 모듈 id 또는 None])}
      exports = {모듈 id: [내보낸 이름]}
      native = {함수 id: [쓰는 네이티브 모듈 이름]}
      helpers = Babel 도우미 모듈 id 들, reexports = export * from 이 있는 모듈 id 들, entry = 앱을 시작하는 모듈 id
    """
    by_id = {f["id"]: f for f in funcs}
    fns = {f.id: f for f in hf.functions}
    facts = {fid: analyze(hf, fns[fid], code) for fid, code in codes.items()}
    res = Resolver(facts)
    modules = find_modules(facts, fns)
    flow = Flow(hf.strings, facts, res, modules)
    members = Members(hf.strings, facts, res, flow)

    # 속성 이름 -> 그 이름으로 저장된 함수 (obj.foo = function ... , 클래스 메서드)
    name_to_fids = {}
    for f in funcs:
        if f["name"]:
            name_to_fids.setdefault(f["name"], set()).add(f["id"])

    def assign(target, prop):
        if target not in by_id:
            return
        name_to_fids.setdefault(prop, set()).add(target)
        names = by_id[target]["assigned_names"]
        if prop not in names and len(names) < 3:
            names.append(prop)

    methods = flow.method_names()
    for fid in sorted(methods):
        assign(fid, methods[fid])
    for fid in sorted(facts):
        for base, prop, vals in facts[fid].stores:
            if flow.functions(fid, vals):
                for target in sorted(t for v in vals for k, t, *_ in flow.targets.get(("value", fid, v), ())
                                     if k == "f"):
                    if not (target in methods and prop in ("value", "get", "set")):
                        assign(target, prop)
    export_names = {}                           # 함수 id -> module_12_default (모듈이 통째로 내보낸 함수)
    for holder, prop, fids in flow.fields():    # Object.defineProperty 로 내보낸 함수
        for target in fids:
            if (holder[0], prop) in (("X", "default"), ("module", "exports")):
                export_names.setdefault(target, "module_%d_%s" % (holder[1], prop))
            if not (target in methods and prop in ("value", "get", "set")):
                assign(target, prop)
    for f in funcs:
        f["label"] = pick_label(f, methods.get(f["id"]), flow.module_ids.get(f["id"]),
                                export_names.get(f["id"]))
    async_names(members, by_id)

    refs, var_calls, call_names, seen = [], {}, {}, set()

    def add(*ref):
        if ref not in seen:                     # 바이트코드를 공유하는 함수들은 같은 참조를 만든다
            seen.add(ref)
            refs.append(list(ref))

    for fid, code in codes.items():
        base = fns[fid].offset
        calls = {ins.offset: vals for ins, vals in facts[fid].calls}
        for ins in code:
            addr = base + ins.offset
            for i, (_, v, m) in enumerate(ins.operands):
                if m == "string_id":
                    add(addr, "s", v, i)
                elif m == "function_id" and v in by_id:
                    add(addr, "c" if ins.name.startswith("CallDirect") else "f", v, i)
            if ins.offset not in calls:
                continue
            vals = calls[ins.offset]
            exact = {t for t in flow.functions(fid, vals) if t in by_id}
            exact |= {modules[m][0] for m in flow.required(fid, ins, vals)}
            if len(exact) > MAX_VAR_TARGETS:
                exact = set()
            exact = exact or {t for t in members.targets(fid, vals) if t in by_id}
            guess = set()
            if not exact:
                guess = {t for v in res.values(fid, vals) if v[0] == "g" and v[2] not in NOT_GUESSED
                         for t in name_to_fids.get(v[2], ())}
                # function foo() { native.foo(); } 처럼 감싸는 함수가 자기 자신으로 이어지는 것을 막는다
                guess = {t for t in guess if fns[t].offset != fns[fid].offset}
                text = flow.call_name(fid, vals)
                if text:
                    call_names.setdefault(addr, text)
            op_index = [i for i, (t, _, _) in enumerate(ins.operands) if t.startswith("Reg")][1]
            for t in sorted(exact or (guess if len(guess) <= MAX_CALL_CANDIDATES else ())):
                add(addr, "c", t, op_index)
            if exact and any(v[0] != "f" for v in vals):
                old = var_calls.setdefault(addr, [])
                old.extend(t for t in sorted(exact) if t not in old)
    return Xrefs(refs, var_calls, call_names, modules, {m: flow.exports(m) for m in modules},
                 flow.native_users(), flow.babel_helpers(), flow.reexports, find_entry(facts, modules))
