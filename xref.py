#!/usr/bin/env python3
"""
xref.py - 디스어셈블 결과에서 문자열·클로저·호출 상호참조를 만든다 (hbcconvertghidra.py 가 쓴다).

호출 대상은 레지스터에 담긴 값을 추적해 찾는다.
  1) 함수마다 제어 흐름을 따라 레지스터 값(클로저, 속성 이름, 환경, 환경에서 읽은 값)을 구한다.
  2) 어느 함수가 어느 환경에서 만들어졌는지 이어서, 바깥 함수의 변수(환경 슬롯)에 저장된 함수를 찾는다.
     슬롯은 Hermes 가 컴파일할 때 정한 위치라 이름으로 추측하지 않는다.
  3) 속성으로 꺼낸 함수는 그 이름으로 저장된 함수가 적을 때만 연결한다 (추정).

레지스터 값은 튜플로 나타낸다.
    ("f", 함수 id)              클로저
    ("p", 이름)                 속성에서 꺼낸 값
    ("s", 문자열 id)            문자열 상수
    ("e", 기준, 단계)           환경. 기준에서 부모로 단계만큼 올라간 것.
                                기준: None = 이 함수를 만든 환경, 정수 = 그 오프셋의 명령이 만든 환경,
                                      ("f"·"l" 값) = 그 함수를 만든 환경
    ("l", 환경 값, 슬롯)        환경 슬롯에서 읽은 값
"""
from hbc import END_OPS, EXTRA_WRITES, HBCError, SWITCH_OPS, has_dst

CLOSURE_OPS = ("CreateClosure", "CreateGeneratorClosure", "CreateAsyncClosure", "CreateGenerator",
               "CreateBaseClass", "CreateDerivedClass")
CLASS_OPS = ("CreateBaseClass", "CreateDerivedClass")
PROP_LOAD_OPS = ("GetById", "TryGetById")
PROP_STORE_OPS = ("PutById", "TryPutById", "PutNewOwnById", "PutNewOwnNEById", "PutOwnById", "DefineOwnById")
VAL_STORE_OPS = ("PutByVal", "PutOwnByVal", "DefineOwnByVal")
NEW_ENV_OPS = ("CreateEnvironment", "CreateInnerEnvironment", "CreateFunctionEnvironment",
               "CreateTopLevelEnvironment")
# 여기서 꺼낸 함수는 엔진 내장이다. 번들에 같은 이름의 함수(lodash 의 max 등)가 있어도 연결하지 않는다
BUILTIN_OBJECTS = frozenset(("p", n) for n in (
    "Array", "ArrayBuffer", "BigInt", "Date", "JSON", "Math", "Number", "Object", "Promise", "Proxy",
    "Reflect", "String", "Symbol"))
MAX_CALL_CANDIDATES = 3         # 속성 이름으로 추정할 때 허용하는 후보 수
MAX_VAR_TARGETS = 8             # 변수로 찾은 대상이 이보다 많으면 연결하지 않는다 (공용 래퍼 등)
MAX_VALUES = 16                 # 레지스터 하나에 대해 기억하는 값의 수
EMPTY = frozenset()


def is_call(name):
    """대상이 두 번째 레지스터에 있는 호출인가."""
    return (name.startswith(("Call", "Construct"))
            and not name.startswith(("CallDirect", "CallBuiltin", "CallRequire")))


class _Facts:
    """한 함수에서 모은 사실."""
    __slots__ = ("created", "envs", "slot_stores", "prop_stores", "calls")

    def __init__(self):
        self.created = []           # (함수 id, 환경 값들)
        self.envs = {}              # 오프셋 -> 부모 환경 값들 (빈 집합이면 부모 없음)
        self.slot_stores = []       # (환경 값, 슬롯, 값들)
        self.prop_stores = []       # (속성 이름, 값들)
        self.calls = []             # (명령, 값들)


def _step(ins, state, strings, facts):
    """명령 하나를 실행해 state(레지스터 -> 값 집합)를 고친다. facts 가 있으면 사실을 기록한다."""
    name, ops = ins.name, ins.operands
    regs = [v for t, v, _ in ops if t.startswith("Reg")]
    get = state.get
    new = EMPTY                                 # 첫 레지스터에 들어갈 값
    if name in ("Mov", "MovLong"):
        new = get(regs[1], EMPTY)
    elif name.startswith(CLOSURE_OPS):
        fid = next((v for _, v, m in ops if m == "function_id"), None)
        if fid is not None:
            new = frozenset([("f", fid)])
            if facts:
                env = regs[2 if name.startswith(CLASS_OPS) else 1]
                facts.created.append((fid, frozenset(x for x in get(env, EMPTY) if x[0] == "e")))
    elif name.startswith("LoadConstString"):
        new = frozenset([("s", ops[1][1])])
    elif name.startswith(PROP_LOAD_OPS):
        sid = next((v for _, v, m in ops if m == "string_id"), None)
        if sid is not None and sid < len(strings) and (
                strings[sid] == "prototype" or not get(regs[1], EMPTY) & BUILTIN_OBJECTS):
            new = frozenset([("p", strings[sid])])
    elif name == "GetByVal":
        new = frozenset(("p", strings[s[1]]) for s in get(regs[2], EMPTY) if s[0] == "s" and s[1] < len(strings))
    elif name.startswith("LoadFromEnvironment"):
        new = frozenset(("l", e, ops[2][1]) for e in get(regs[1], EMPTY) if e[0] == "e")
    elif name in NEW_ENV_OPS:
        new = frozenset([("e", ins.offset, 0)])
        if facts:
            if name == "CreateTopLevelEnvironment":
                parent = EMPTY
            elif len(regs) > 1:
                parent = frozenset(x for x in get(regs[1], EMPTY) if x[0] == "e")
            else:
                parent = frozenset([("e", None, 0)])
            facts.envs[ins.offset] = parent
    elif name == "GetParentEnvironment" or (name == "GetEnvironment" and len(regs) == 1):
        new = frozenset([("e", None, ops[1][1])])
    elif name == "GetEnvironment":
        new = frozenset(("e", e[1], e[2] + ops[2][1]) for e in get(regs[1], EMPTY) if e[0] == "e")
    elif name == "GetClosureEnvironment":
        new = frozenset(("e", x, 0) for x in get(regs[1], EMPTY) if x[0] in ("f", "l"))
    elif facts:
        if name.startswith("StoreToEnvironment"):
            for e in get(regs[0], EMPTY):
                if e[0] == "e":
                    facts.slot_stores.append((e, ops[1][1], get(regs[1], EMPTY)))
        elif name.startswith(PROP_STORE_OPS):
            sid = next((v for _, v, m in ops if m == "string_id"), None)
            if sid is not None and sid < len(strings) and get(regs[1]):
                facts.prop_stores.append((strings[sid], state[regs[1]]))
        elif name.startswith(VAL_STORE_OPS) and len(regs) >= 3 and get(regs[1]):
            for s in get(regs[2], EMPTY):
                if s[0] == "s" and s[1] < len(strings):
                    facts.prop_stores.append((strings[s[1]], state[regs[1]]))
        elif is_call(name) and len(regs) >= 2 and get(regs[1]):
            facts.calls.append((ins, state[regs[1]]))
    if regs and has_dst(name, [ops[0][0]]):
        if new:
            state[regs[0]] = new if len(new) <= MAX_VALUES else frozenset(sorted(new, key=repr)[:MAX_VALUES])
        else:
            state.pop(regs[0], None)
    for i, _ in EXTRA_WRITES.get(name, ()):
        state.pop(ops[i][1], None)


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
    facts, strings = _Facts(), hf.strings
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
            _step(ins, state, strings, facts)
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
            _step(code[i], state, strings, None)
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
                _step(code[i], state, strings, facts)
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
        """값 집합에서 환경 읽기를 풀어 ("f", …)·("p", …) 만 남긴다."""
        out, todo, seen = set(), [(fid, v) for v in vals], set()
        while todo:
            f, v = todo.pop()
            if v[0] in ("f", "p"):
                out.add(v)
            elif v[0] == "l":
                for site in self.env(f, v[1]):
                    key = (site, v[2])
                    if key not in seen:
                        seen.add(key)
                        todo.extend(self.slots.get(key, ()))
        return out


def build_refs(hf, funcs, codes):
    """상호참조 목록을 만든다. funcs: 함수 메타 목록, codes: {함수 id: 명령 목록}

    반환: (refs, var_calls)
      refs = [[from_addr, kind, target, op_index], ...]
        kind "s": 문자열(target=string_id), "f": 클로저 생성(target=function_id),
             "c": 호출(target=function_id)
      var_calls = {from_addr: [function_id, ...]}  바깥 함수의 변수로 찾은 호출 대상
    """
    by_id = {f["id"]: f for f in funcs}
    fns = {f.id: f for f in hf.functions}
    facts = {fid: analyze(hf, fns[fid], code) for fid, code in codes.items()}
    res = Resolver(facts)

    # 속성 이름 -> 그 이름으로 저장된 함수 (obj.foo = function ... , 클래스 메서드)
    name_to_fids = {}
    for f in funcs:
        if f["name"]:
            name_to_fids.setdefault(f["name"], set()).add(f["id"])
    for fid in sorted(facts):
        for prop, vals in facts[fid].prop_stores:
            for _, target in sorted(v for v in res.values(fid, vals) if v[0] == "f"):
                if target not in by_id:
                    continue
                name_to_fids.setdefault(prop, set()).add(target)
                names = by_id[target]["assigned_names"]
                if prop not in names and len(names) < 3:
                    names.append(prop)

    refs, var_calls, seen = [], {}, set()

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
            found = res.values(fid, calls[ins.offset])
            exact = {v[1] for v in found if v[0] == "f" and v[1] in by_id}
            if len(exact) > MAX_VAR_TARGETS:
                exact = set()
            guess = {t for v in found if v[0] == "p" for t in name_to_fids.get(v[1], ())}
            op_index = [i for i, (t, _, _) in enumerate(ins.operands) if t.startswith("Reg")][1]
            for t in sorted(exact | (guess if len(guess) <= MAX_CALL_CANDIDATES else set())):
                add(addr, "c", t, op_index)
            if exact and any(v[0] == "l" for v in calls[ins.offset]):
                old = var_calls.setdefault(addr, [])
                old.extend(t for t in sorted(exact) if t not in old)
    return refs, var_calls
