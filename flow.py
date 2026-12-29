#!/usr/bin/env python3
"""
flow.py - 객체 속성·모듈·호출 결과를 지나 함수가 어디까지 전달되는지 추적한다 (xref.py 가 쓴다).

xref.py 가 함수마다 모은 사실(_Facts)을 번들 전체에서 잇는다. 특히 Metro 가 나눈 React Native 모듈을 따라간다.
    __d(function (global, require, importDefault, importAll, module, exports, deps) {...}, id, [deps])   deps 는 없을 수 있다
    require(deps[k]).login(...)      ->  그 모듈이 exports.login 에 넣은 함수
Babel 이 넣는 _interopRequireDefault, Object.defineProperty(exports, 이름, {get}), _createClass 도 따라간다.

값(노드)마다 가질 수 있는 구체적인 대상의 집합을 구하고, 대상이 늘면 이어진 노드로 퍼뜨린다. 대상은 튜플이다.
    ("f", 함수 id)                  함수
    ("o", 함수 id, 오프셋)          그 명령이 만든 객체
    ("p", 함수 id)                  그 클래스의 prototype
    ("n", 수)  ("s", 문자열 id)     상수
    ("req"|"rdef"|"rall"|"module"|"X"|"deps", 모듈 id)   모듈 함수가 받는 인자 (X = exports)
    ("w", 노드)                     interopRequireDefault 가 감싼 모듈
    ("call"|"apply"|"bind", 함수 id)  f.call, f.apply, f.bind
    ("b", 이름)                     엔진 내장 함수
    ("nat", 이름)                   네이티브 모듈 (NativeModules.이름, TurboModuleRegistry.get(이름))
"""
MODULE_PARAMS = {2: "req", 3: "rdef", 4: "rall", 5: "module", 6: "X", 7: "deps"}
MODULE_PARAM_COUNT = 8              # this 와 위 인자 7개
NATIVE_TABLES = ("NativeModules", "nativeModuleProxy")
MODULE_PARAM_NAMES = {1: "global", 2: "require"}
MAX_DEPENDENCIES = 10000            # 손상된 번들의 터무니없는 번호를 막는다
MAX_NAME_DEPTH = 6                  # 호출 이름을 만들 때 거슬러 올라가는 단계
MAX_NAME_LEN = 120
# 값을 따라가며 겹쳐 들어가는 단계. 넘으면 남은 일을 미뤄 두고 밖에서 이어 한다 (긴 호출 사슬).
# 미룬 일은 순서가 늦어져 MAX_TARGETS 에 걸린 값에서는 남는 대상이 달라질 수 있으므로, 실제 번들에서는 닿지 않을 만큼 크게 둔다.
# 한 단계에 호출이 4~6겹 쌓인다. Windows 의 재귀 한도(xref.MAX_DEPTH 150000)보다 넉넉히 작아야 한다
MAX_NESTED = 10000
MAX_TARGETS = 100                   # 값 하나가 가질 수 있는 대상 수. 넘는 것은 버린다 (큰 라이브러리의 공용 함수에서 몇백 개씩 모인다)
HOLDERS = ("f", "o", "p", "X", "module")     # 속성을 저장할 수 있는 대상


def _dependencies(f, vals):
    """__d 의 의존 모듈 목록. 최근 Metro 는 가져오는 것이 없으면 빼거나 null 을 넣고,
    import() 를 쓰는 개발용 번들에서는 {0: id, 1: id, paths: {...}} 모양으로 넣는다."""
    items = []
    if len(vals) == 1:
        (kind, at, *_), = vals
        if kind == "a":
            items = f.arrays.get(at, ())
        elif kind == "o":
            fields = {int(k[1]): v for k, v in f.objects.get(at, {}).items()
                      if isinstance(k, tuple) and k[0] == "n" and k[1] == k[1] // 1 and 0 <= k[1] < MAX_DEPENDENCIES}
            items = [fields.get(i, ("", None)) for i in range(max(fields, default=-1) + 1)]
    return [int(v) if k == "n" and v == v // 1 else None for k, v in items]


def find_modules(facts, functions):
    """__d(factory, id, deps) 호출을 찾는다. 반환: {모듈 id: (factory 함수 id, [의존 모듈 id 또는 None])}"""
    modules = {}
    for fid in sorted(facts):
        f = facts[fid]
        for off in sorted(f.results):
            callee, args = f.results[off]
            if len(args) < 3 or not any(v[0] == "g" and v[2].endswith("__d") for v in callee):
                continue
            factory, number = ([v[1] for v in args[i] if v[0] == k] for i, k in ((1, "f"), (2, "n")))
            if len(factory) == len(number) == 1 and factory[0] in functions \
                    and functions[factory[0]].param_count == MODULE_PARAM_COUNT:
                modules.setdefault(number[0], (factory[0], _dependencies(f, args[3] if len(args) > 3 else ())))
    return modules


def find_entry(facts, modules):
    """앱을 시작하는 모듈 id. 번들 끝의 마지막 __r(id) 이다. 없으면 아무도 가져오지 않는 첫 모듈."""
    entry = None
    for off, (callee, args) in sorted(facts[0].results.items()) if 0 in facts else ():
        if len(args) > 1 and any(v[0] == "g" and v[2].endswith("__r") for v in callee):
            entry = next((v[1] for v in args[1] if v[0] == "n" and v[1] in modules), entry)
    if entry is None:
        used = {d for _, deps in modules.values() for d in deps}
        entry = min((m for m in modules if m not in used), default=None)
    return entry


class Flow:
    def __init__(self, strings, facts, resolver, modules):
        self.strings, self.facts, self.res, self.modules = strings, facts, resolver, modules
        self.module_ids = {}                    # factory 함수 id -> 모듈 id 들
        for m in sorted(modules):
            self.module_ids.setdefault(modules[m][0], []).append(m)
        self.es_modules = {m for m, (fid, _) in modules.items() if fid in facts and facts[fid].es_module}
        self.registries = {m for m, (fid, _) in modules.items() if fid in facts and any(
            name == "getEnforcing" for _, name, _ in facts[fid].stores)}    # TurboModuleRegistry
        self.written = {}                       # 대상 -> {저장된 속성 이름: None}
        self.reexports = set()                  # export * from 이 있는 모듈 id
        self.calls_of = {}                      # 함수 id -> [(그 자리에서 바로 부른 함수 id, 오프셋)]  (function (x) {...})(y)
        for fid in sorted(facts):
            for off, (callee, _) in facts[fid].results.items():
                for v in callee:
                    if v[0] == "f":
                        self.calls_of.setdefault(v[1], []).append((fid, off))
        self.interop = {fid for fid, f in facts.items() if self._is_interop(f)}
        self.targets = {}                       # 노드 -> {대상: None}  (넣은 순서를 지켜 결과가 늘 같다)
        self.once = self._called_once()
        self._results = {}              # 함수 id -> 돌려주는 값들
        self._next, self._watch, self._queue, self._seen = {}, {}, [], set()
        self._later, self._nested = [], 0       # 너무 깊어 미뤄 둔 (action, 대상), 지금 겹친 단계
        for fid in sorted(facts):
            for base, name, vals in facts[fid].stores:
                self._store(fid, base, name, vals)
                for v in _ordered(vals):        # 어느 객체인지 몰라도 저장된 함수에는 이름이 생긴다
                    self._value(fid, v)
            for base, name, vals in facts[fid].getters:
                self._store_getter(fid, base, name, vals)
            for off, fields in facts[fid].objects.items():
                for name, (kind, v) in fields.items():
                    if kind == "s":
                        self._add(self._field(("o", fid, off), name), ("s", v))
            for off in facts[fid].results:      # 결과를 쓰지 않는 호출도 defineProperty 처럼 효과가 있다
                self._value(fid, ("r", off))
            for ins, vals in facts[fid].calls:
                for v in _ordered(vals):
                    self._value(fid, v)
        self._run()

    @staticmethod
    def _is_interop(f):
        """인자를 그대로, 또는 {default: 인자} 로 감싸 돌려주는 함수인가 (_interopRequireDefault/Wildcard)."""
        return ("P", 1) in f.returns and any(
            name == "default" and ("P", 1) in vals and base & f.returns for base, name, vals in f.stores)

    # ---- 전파 ----
    def _add(self, node, target):
        now = self.targets.setdefault(node, {})
        if target not in now and len(now) < MAX_TARGETS:
            now[target] = None
            self._queue.append((node, target))

    def _edge(self, src, dst):
        """src 의 대상을 모두 dst 로 보낸다."""
        after = self._next.setdefault(src, {})
        if dst not in after:
            after[dst] = None
            for t in list(self.targets.get(src, ())):
                self._add(dst, t)

    def _on(self, node, action):
        """node 에 대상이 생길 때마다 action(대상) 을 부른다."""
        self._watch.setdefault(node, []).append(action)
        found = list(self.targets.get(node, ()))
        if not found:
            return
        if self._nested >= MAX_NESTED:          # 다음 함수의 결과를 돌려주는 함수가 수만 개 이어지면 스택이 모자란다
            self._later.extend((action, t) for t in reversed(found))
            return
        self._nested += 1
        for t in found:
            action(t)
        self._nested -= 1

    def _run(self):
        while self._queue or self._later:
            if not self._queue:
                action, target = self._later.pop()
                action(target)
                continue
            node, target = self._queue.pop()
            for dst in list(self._next.get(node, ())):
                self._add(dst, target)
            for action in list(self._watch.get(node, ())):
                action(target)

    def _once(self, *key):
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    # ---- 노드 ----
    def _field(self, holder, name):
        node = ("field", holder, name)
        if holder[0] == "module" and name == "exports" and self._once(node):
            self._add(node, ("X", holder[1]))
        return node

    def _exports(self, module_id):
        """require(module_id) 의 결과."""
        return self._field(("module", module_id), "exports")

    def _slot(self, site, slot):
        node = ("slot", site, slot)
        if self._once(node):
            for fid, v in _ordered(self.res.slots.get((site, slot), ())):
                self._edge(self._value(fid, v), node)
        return node

    def _value(self, fid, v):
        """함수 fid 안의 레지스터 값 v 의 노드."""
        node = ("value", fid, v)
        if not self._once(node):
            return node
        f, kind = self.facts[fid], v[0]
        if kind in ("f", "p", "n", "s", "b"):
            self._add(node, v)
        elif kind == "o":
            self._add(node, ("o", fid, v[1]))
        elif kind == "c":
            for c in _ordered(f.built.get(v[1], ())):
                self._on(self._value(fid, c), lambda t: self._constructed(t, node))
        elif kind == "P" and v[1] in MODULE_PARAMS:
            for m in self.module_ids.get(fid, ()):
                self._add(node, (MODULE_PARAMS[v[1]], m))
        if kind == "P" and v[1] > 0 and fid not in self.module_ids:
            for caller, off in self.calls_of.get(fid, ()):
                self._edge(self._arg(caller, off, v[1]), node)
        elif kind == "l":
            for site in sorted(self.res.env(fid, v[1])):
                self._edge(self._slot(site, v[2]), node)
        elif kind == "g":
            for b in _ordered(f.loads.get(v[1], ())):
                self._on(self._value(fid, b), lambda t: self._read(t, v[2], node))
                if b[0] == "g" and b[2] in NATIVE_TABLES:
                    self._add(node, ("nat", v[2]))
        elif kind == "i":
            for b in _ordered(f.loads.get(v[1], ())):
                self._on(self._value(fid, b), lambda t: self._index(t, v[2], node))
        elif kind == "r" and v[1] in f.results:
            for c in _ordered(f.results[v[1]][0]):
                self._on(self._value(fid, c), lambda t: self._call(t, fid, v[1], node))
                if c[0] == "g" and c[2] in ("get", "getEnforcing"):
                    self._native_lookup(fid, c, v[1], node)
        return node

    def _arg(self, fid, off, i):
        """fid 의 off 에 있는 호출의 i번째 인자 (0 = this)."""
        node = ("arg", fid, off, i)
        args = self.facts[fid].results[off][1]
        if i < len(args) and self._once(node):
            for v in _ordered(args[i]):
                self._edge(self._value(fid, v), node)
        return node

    # ---- 명령의 의미 ----
    def _native_lookup(self, fid, callee, off, dst):
        """TurboModuleRegistry.get("이름") 의 결과는 네이티브 모듈이다."""
        def named(s):
            if s[0] == "s" and s[1] < len(self.strings):
                self._add(dst, ("nat", self.strings[s[1]]))

        def registry(t):
            if t[0] == "X" and t[1] in self.registries and self._once("registry", dst):
                self._on(self._arg(fid, off, 1), named)

        for b in _ordered(self.facts[fid].loads.get(callee[1], ())):
            if b[0] == "g" and b[2] == "TurboModuleRegistry":
                self._on(self._arg(fid, off, 1), named)
            self._on(self._value(fid, b), registry)

    def _write(self, holder, name):
        self.written.setdefault(holder, {})[name] = None
        return self._field(holder, name)

    def _called_once(self):
        """만든 자리에서 한 번 부르고 다른 데로 넘기지 않는 함수들. (function (부모) {...})(Base) 의 인자는 하나로 정해져 있다."""
        passed = set()
        for f in self.facts.values():
            kept = [v for *_, v in f.slot_stores + f.stores + f.getters + f.setters + f.elements]
            for vals in kept + [a for _, args in f.results.values() for a in args] + [f.returns, *f.built.values()]:
                passed.update(v[1] for v in vals if v[0] == "f")
        return {fid for fid, calls in self.calls_of.items() if len(calls) == 1 and fid not in passed}

    def _varies(self, fid, v):
        """부르는 쪽이 준 인자에서 온 값이라 부를 때마다 다른가."""
        todo, seen = [(fid, v)], {(fid, v)}
        while todo:
            f, x = todo.pop()
            after = ()
            if x[0] == "P" and x[1] > 0 and f not in self.module_ids:
                if f not in self.once:
                    return True
                (caller, off), = self.calls_of[f]
                args = self.facts[caller].results[off][1]
                after = [(caller, y) for y in args[x[1]]] if x[1] < len(args) else ()
                if len(after) > 1:              # 반복문에서 부르면 부를 때마다 다를 수 있다
                    return True
            elif x[0] == "g":
                after = [(f, y) for y in self.facts[f].loads.get(x[1], ())]
            elif x[0] == "l":
                after = self._stored(f, x)
            if len(seen) + len(after) > MAX_TARGETS:    # 너무 많으면 하나로 정해지지 않은 것으로 본다
                return True
            for y in after:
                if y not in seen:
                    seen.add(y)
                    todo.append(y)
        return False

    def creates(self, fid, off):
        """Object.create(부모) 의 부모가 이 자리에서 정해지는가. 인자로 받은 부모면 부를 때마다 다르다."""
        args = self.facts[fid].results[off][1]
        return len(args) > 1 and not any(self._varies(fid, v) for v in args[1])

    def _store(self, fid, base, name, vals):
        def put(t):
            if t[0] in HOLDERS:
                self._write(t, name)
                for v in _ordered(vals):
                    self._edge(self._value(fid, v), self._field(t, name))
        if name == "prototype" and any(b[0] in ("P", "l") and self._varies(fid, b) for b in base):
            # 상속 도우미의 자식.prototype = new T() 는 부르는 클래스마다 다른 객체다. 하나로 보면 남의 메서드가 섞인다
            vals = [v for v in vals if v[0] not in ("o", "c", "r")]
        for b in _ordered(base):
            self._on(self._value(fid, b), put)

    def _store_getter(self, fid, base, name, vals):
        """{get 이름() {...}}: 속성에는 getter 가 돌려주는 값이 들어 있는 것으로 본다."""
        def put(t):
            if t[0] in HOLDERS:
                for v in _ordered(vals):
                    self._on(self._value(fid, v), lambda g: self._returned(g, self._write(t, name)))
        for b in _ordered(base):
            self._on(self._value(fid, b), put)

    def _returns(self, fid):
        """fid 가 돌려주는 값들. MAX_TARGETS 개를 넘으면 모르는 것으로 본다."""
        if fid not in self._results:
            returns = self.facts[fid].returns
            self._results[fid] = _ordered(returns) if len(returns) <= MAX_TARGETS else ()
        return self._results[fid]

    def _returned(self, g, dst):
        """인자 없이 부른 g 의 결과를 dst 로 보낸다."""
        if g[0] == "f" and g[1] in self.facts:
            for v in self._returns(g[1]):
                self._edge(self._value(g[1], v), dst)

    def _read(self, t, name, dst):
        """t.name 의 대상을 dst 로 보낸다."""
        if not self._once("read", t, name, dst):
            return
        if t[0] in HOLDERS:
            self._edge(self._field(t, name), dst)
            if t[0] == "f" and name in ("call", "apply", "bind"):
                self._add(dst, (name, t[1]))
            elif t[0] == "f" and name == "prototype":
                self._add(dst, ("p", t[1]))
        elif t[0] == "w":
            def unwrap(m):
                if name != "default" or m[0] != "X" or m[1] in self.es_modules:
                    self._read(m, name, dst)
                if name == "default" and not (m[0] == "X" and m[1] in self.es_modules):
                    self._add(dst, m)
            self._on(t[1], unwrap)

    def _index(self, t, k, dst):
        if t[0] == "deps":
            deps = self.modules[t[1]][1]
            if 0 <= k < len(deps) and deps[k] is not None:
                self._add(dst, ("n", deps[k]))

    def _call(self, t, fid, off, dst):
        """대상 t 를 부른 결과를 dst 로 보낸다."""
        if not self._once("call", t, dst):
            return
        kind = t[0]
        if kind in ("req", "rdef", "rall"):
            def loaded(m):
                if m[0] != "n" or m[1] not in self.modules:
                    return
                if kind == "req":
                    self._edge(self._exports(m[1]), dst)
                elif kind == "rdef":
                    self._read(("w", self._exports(m[1])), "default", dst)
                else:
                    self._edge(self._exports(m[1]), dst)
                    self._add(dst, ("w", self._exports(m[1])))
            self._on(self._arg(fid, off, 1), loaded)
        elif kind in ("f", "call", "apply") and t[1] in self.facts:
            shift = 1 if kind == "call" else 0
            for v in self._returns(t[1]):
                if v[0] != "P":
                    self._edge(self._value(t[1], v), dst)
                elif kind != "apply":
                    self._edge(self._arg(fid, off, v[1] + shift), dst)
            if t[1] in self.interop and kind == "f":
                self._add(dst, ("w", self._arg(fid, off, 1)))
        elif kind == "bind":
            self._add(dst, ("f", t[1]))
        elif t == ("b", "Object.defineProperty"):
            self._define_property(fid, off)
            self._edge(self._arg(fid, off, 1), dst)
        elif t == ("b", "Object.create") and self.creates(fid, off):
            self._add(dst, ("o", fid, off))

    def _constructed(self, t, dst):
        """new 로 부른 대상 t 가 this 대신 돌려주는 값을 dst 로 보낸다."""
        if t[0] == "f" and t[1] in self.facts and self._once("new", t, dst):
            for v in self._returns(t[1]):
                if v[0] != "P":
                    self._edge(self._value(t[1], v), dst)

    def _define_property(self, fid, off):
        """Object.defineProperty(대상, 이름, {value} 또는 {get})"""
        content = ("content", fid, off)

        def described(d):
            if d[0] == "o":
                self._edge(self._field(d, "value"), content)
                self._on(self._field(d, "get"), lambda g: self._returned(g, content))

        args = self.facts[fid].results[off][1]
        by_param = len(args) > 2 and ("P", 1) in args[2]

        def target(t):
            if t[0] == "X" and by_param and fid not in self.module_ids:
                self.reexports.add(t[1])        # Object.keys(m).forEach(function (key) { defineProperty(exports, key, ...) })
            if t[0] in HOLDERS:
                self._on(self._arg(fid, off, 2), lambda s: s[0] == "s" and s[1] < len(self.strings) and
                         self._edge(content, self._write(t, self.strings[s[1]])))

        self._on(self._arg(fid, off, 3), described)
        self._on(self._arg(fid, off, 1), target)

    # ---- 결과 ----
    def functions(self, fid, vals):
        """값들이 가리키는 함수 id 의 집합. f.call 과 f.apply 는 f 를 부르는 것으로 본다."""
        return {t[1] for v in vals for t in self.targets.get(("value", fid, v), ()) if t[0] in ("f", "call", "apply")}

    def reach(self, fid, vals):
        """값들이 가리키는 대상들. 아직 따라가지 않은 값은 지금 따라간다."""
        nodes = [self._value(fid, v) for v in _ordered(vals)]
        self._run()
        return list(dict.fromkeys(t for node in nodes for t in self.targets.get(node, ())))

    def required(self, fid, ins, vals):
        """require 계열 호출이 가져오는 모듈 id 의 집합."""
        if not any(t[0] in ("req", "rdef", "rall") for v in vals for t in self.targets.get(("value", fid, v), ())):
            return set()
        return {t[1] for t in self.targets.get(("arg", fid, ins.offset, 1), ()) if t[0] == "n" and t[1] in self.modules}

    def fields(self):
        """함수가 저장된 속성들. [(대상, 이름, 함수 id 들)]"""
        for (kind, *rest), found in self.targets.items():
            if kind == "field":
                fids = [t[1] for t in found if t[0] == "f"]
                if fids:
                    yield rest[0], rest[1], fids

    def exports(self, m):
        """모듈이 내보낸 이름들."""
        names = dict(self.written.get(("X", m), ()))
        for t in list(self.targets.get(self._exports(m), ())):
            names.update(self.written.get(t, ()))
            if t[0] == "o" and t[1] in self.facts:
                names.update((n, None) for n in self.facts[t[1]].objects.get(t[2], ()) if isinstance(n, str))
        names.pop("__esModule", None)
        return list(names)

    def babel_helpers(self):
        """module.exports = f, f.default = f 모양의 모듈들 (@babel/runtime/helpers)."""
        return {m for m in self.modules if any(
            t[0] == "f" and {"default", "__esModule"} <= set(self.written.get(t, ()))
            for t in self.targets.get(self._exports(m), ()))}

    def native_users(self):
        """함수 id -> 그 함수가 꺼내 쓰는 네이티브 모듈 이름들."""
        users = {}
        for node in self.targets:
            if node[0] == "value" and node[2][0] in ("g", "r"):
                for t in self.targets[node]:
                    if t[0] == "nat" and t[1] not in users.setdefault(node[1], []):
                        users[node[1]].append(t[1])
        return {fid: names for fid, names in users.items() if names}

    def call_name(self, fid, vals):
        """부르는 대상을 코드처럼 쓴 이름 (JSON.stringify, NativeModules.FileCheck.exists). 알 수 없으면 None."""
        text = self._describe(fid, vals, MAX_NAME_DEPTH)
        if not text or text.startswith("?") and text.count(".") < 1:
            return None
        return (text if len(text) <= MAX_NAME_LEN else "..." + text[-MAX_NAME_LEN:]).replace("*/", "* /")

    def _describe(self, fid, vals, depth):
        """값들을 가리키는 이름. 갈래마다 다르거나 모르면 "?"."""
        if not depth or not vals:
            return "?"
        return self._common(self._describe_one(fid, v, depth) for v in vals)

    @staticmethod
    def _common(names):
        """모두 같으면 그 이름, 아니면 "?". 값이 수천 개일 수 있어 답이 정해지면 나머지는 보지 않는다."""
        found = None
        for name in names:
            if name == "?" or found not in (None, name):
                return "?"
            found = name
        return "?" if found is None else found

    def _stored(self, fid, v):
        """환경 슬롯 값 v 에 저장되는 {(저장한 함수 id, 값)}."""
        found = [self.res.slots.get((site, v[2]), ()) for site in self.res.env(fid, v[1])]
        return found[0] if len(found) == 1 else {s for part in found for s in part}     # 수천 개인 슬롯이 있어 복사하지 않는다

    def _describe_outer(self, fid, owner, v, depth):
        """바깥 함수에서 저장한 값의 이름. 바깥 함수의 this 와 arg1 은 이 함수의 것이 아니므로 "?" 로 바꾼다."""
        text = self._describe_one(owner, v, depth)
        root, dot, rest = text.partition(".")
        if owner != fid and (root == "this" or root.startswith("arg") and root[3:].isdigit()):
            return "?" + dot + rest
        return text

    def _describe_one(self, fid, v, depth):
        kind, f = v[0], self.facts[fid]
        if kind in ("g", "l", "r"):             # 무엇인지 알면 꺼낸 과정 대신 그 이름을 쓴다
            known = self.targets.get(("value", fid, v), ())
            stored = self._stored(fid, v) if kind == "l" else ()
            natives = {t[1] for t in known if t[0] == "nat"}
            if natives and len(stored) < 2:     # 여러 값이 들어가는 변수는 아래에서 값마다 견준다
                return "NativeModules." + natives.pop() if len(natives) == 1 else "?"
            for t in known:
                if t[0] == "w":
                    known = list(known) + list(self.targets.get(t[1], ()))
            modules = {t[1] for t in known if t[0] == "X"}
            if kind != "g" and len(modules) == 1:
                return "module_%d" % modules.pop()
        if kind == "b":
            return v[1]
        if kind == "P":
            if fid in self.module_ids and v[1] in MODULE_PARAM_NAMES:
                return MODULE_PARAM_NAMES[v[1]]
            return "this" if v[1] == 0 else "arg%d" % v[1]
        if kind == "G":
            return "global"
        if kind == "s" and v[1] < len(self.strings):
            text = self.strings[v[1]]
            return repr(text if len(text) <= 20 else text[:20] + "...")
        if kind == "g":
            base = self._describe(fid, f.loads.get(v[1], ()), depth - 1)
            return v[2] if base == "global" else "%s.%s" % (base, v[2])
        if kind == "r" and v[1] in f.results:
            return self._describe(fid, f.results[v[1]][0], depth - 1) + "()"
        if kind == "l":
            if depth <= 1 or len(stored) > MAX_TARGETS:
                return "?"
            return self._common(self._describe_outer(fid, owner, value, depth - 1) for owner, value in stored)
        return "?"

    def method_names(self):
        """Babel 클래스의 메서드 표 {key: 이름, value|get|set: 함수} 에서 이름을 찾는다. {함수 id: 이름}"""
        names = {}
        for holder, name, fids in self.fields():
            if holder[0] == "o" and name in ("value", "get", "set") and len(fids) == 1:
                keys = [t[1] for t in self.targets.get(("field", holder, "key"), ()) if t[0] == "s"]
                if len(keys) == 1 and keys[0] < len(self.strings) and self.strings[keys[0]]:
                    names.setdefault(fids[0], self.strings[keys[0]])
        return names


def _ordered(vals):
    """값 집합을 늘 같은 순서로 돌려준다."""
    return vals if len(vals) < 2 else sorted(vals, key=repr)
