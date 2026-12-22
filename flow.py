#!/usr/bin/env python3
"""
flow.py - 객체 속성·모듈·호출 결과를 지나 함수가 어디까지 전달되는지 추적한다 (xref.py 가 쓴다).

xref.py 가 함수마다 모은 사실(_Facts)을 번들 전체에서 잇는다. 특히 Metro 가 나눈 React Native 모듈을 따라간다.
    __d(function (global, require, importDefault, importAll, module, exports, deps) {...}, id, [deps])
    require(deps[k]).login(...)      ->  그 모듈이 exports.login 에 넣은 함수
Babel 이 넣는 _interopRequireDefault, Object.defineProperty(exports, 이름, {get}), _createClass 도 따라간다.

값(노드)마다 가질 수 있는 구체적인 대상의 집합을 구하고, 대상이 늘면 이어진 노드로 퍼뜨린다. 대상은 튜플이다.
    ("f", 함수 id)                  함수
    ("o", 함수 id, 오프셋)          그 명령이 만든 객체
    ("n", 수)  ("s", 문자열 id)     상수
    ("req"|"rdef"|"rall"|"module"|"X"|"deps", 모듈 id)   모듈 함수가 받는 인자 (X = exports)
    ("w", 노드)                     interopRequireDefault 가 감싼 모듈
    ("call"|"apply"|"bind", 함수 id)  f.call, f.apply, f.bind
    ("b", 이름)                     Object 의 내장 함수
"""
MODULE_PARAMS = {2: "req", 3: "rdef", 4: "rall", 5: "module", 6: "X", 7: "deps"}
MODULE_PARAM_COUNT = 8              # this 와 위 인자 7개
HOLDERS = ("f", "o", "X", "module")     # 속성을 저장할 수 있는 대상


def find_modules(facts, functions):
    """__d(factory, id, deps) 호출을 찾는다. 반환: {모듈 id: (factory 함수 id, [의존 모듈 id 또는 None])}"""
    modules = {}
    for fid in sorted(facts):
        f = facts[fid]
        for off in sorted(f.results):
            callee, args = f.results[off]
            if len(args) < 4 or not any(v[0] == "g" and v[2].endswith("__d") for v in callee):
                continue
            factory, number, deps = ([v[1] for v in args[i] if v[0] == k] for i, k in ((1, "f"), (2, "n"), (3, "a")))
            if len(factory) == len(number) == len(deps) == 1 and factory[0] in functions \
                    and functions[factory[0]].param_count == MODULE_PARAM_COUNT:
                items = [int(v) if k == "n" else None for k, v in f.arrays.get(deps[0], ())]
                modules.setdefault(number[0], (factory[0], items))
    return modules


class Flow:
    def __init__(self, strings, facts, resolver, modules):
        self.strings, self.facts, self.res, self.modules = strings, facts, resolver, modules
        self.module_ids = {}                    # factory 함수 id -> 모듈 id 들
        for m in sorted(modules):
            self.module_ids.setdefault(modules[m][0], []).append(m)
        self.es_modules = {m for m, (fid, _) in modules.items() if fid in facts and facts[fid].es_module}
        self.interop = {fid for fid, f in facts.items() if self._is_interop(f)}
        self.targets = {}                       # 노드 -> {대상: None}  (넣은 순서를 지켜 결과가 늘 같다)
        self._next, self._watch, self._queue, self._seen = {}, {}, [], set()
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
        if target not in now:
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
        for t in list(self.targets.get(node, ())):
            action(t)

    def _run(self):
        while self._queue:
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
        if kind in ("f", "n", "s", "b"):
            self._add(node, v)
        elif kind == "o":
            self._add(node, ("o", fid, v[1]))
        elif kind == "P" and v[1] in MODULE_PARAMS:
            for m in self.module_ids.get(fid, ()):
                self._add(node, (MODULE_PARAMS[v[1]], m))
        elif kind == "l":
            for site in sorted(self.res.env(fid, v[1])):
                self._edge(self._slot(site, v[2]), node)
        elif kind == "g":
            for b in _ordered(f.loads.get(v[1], ())):
                self._on(self._value(fid, b), lambda t: self._read(t, v[2], node))
        elif kind == "i":
            for b in _ordered(f.loads.get(v[1], ())):
                self._on(self._value(fid, b), lambda t: self._index(t, v[2], node))
        elif kind == "r" and v[1] in f.results:
            for c in _ordered(f.results[v[1]][0]):
                self._on(self._value(fid, c), lambda t: self._call(t, fid, v[1], node))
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
    def _store(self, fid, base, name, vals):
        def put(t):
            if t[0] in HOLDERS:
                for v in _ordered(vals):
                    self._edge(self._value(fid, v), self._field(t, name))
        if vals:
            for b in _ordered(base):
                self._on(self._value(fid, b), put)

    def _store_getter(self, fid, base, name, vals):
        """{get 이름() {...}}: 속성에는 getter 가 돌려주는 값이 들어 있는 것으로 본다."""
        def put(t):
            if t[0] in HOLDERS:
                for v in _ordered(vals):
                    self._on(self._value(fid, v), lambda g: self._returned(g, self._field(t, name)))
        for b in _ordered(base):
            self._on(self._value(fid, b), put)

    def _returned(self, g, dst):
        """인자 없이 부른 g 의 결과를 dst 로 보낸다."""
        if g[0] == "f" and g[1] in self.facts:
            for v in _ordered(self.facts[g[1]].returns):
                self._edge(self._value(g[1], v), dst)

    def _read(self, t, name, dst):
        """t.name 의 대상을 dst 로 보낸다."""
        if not self._once("read", t, name, dst):
            return
        if t[0] in HOLDERS:
            self._edge(self._field(t, name), dst)
            if t[0] == "f" and name in ("call", "apply", "bind"):
                self._add(dst, (name, t[1]))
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
            for v in _ordered(self.facts[t[1]].returns):
                if v[0] != "P":
                    self._edge(self._value(t[1], v), dst)
                elif kind != "apply":
                    self._edge(self._arg(fid, off, v[1] + shift), dst)
            if t[1] in self.interop and kind == "f":
                self._add(dst, ("w", self._arg(fid, off, 1)))
        elif kind == "bind":
            self._add(dst, ("f", t[1]))
        elif t == ("b", "defineProperty"):
            self._define_property(fid, off)
            self._edge(self._arg(fid, off, 1), dst)

    def _define_property(self, fid, off):
        """Object.defineProperty(대상, 이름, {value} 또는 {get})"""
        content = ("content", fid, off)

        def described(d):
            if d[0] == "o":
                self._edge(self._field(d, "value"), content)
                self._on(self._field(d, "get"), lambda g: self._returned(g, content))

        def target(t):
            if t[0] in HOLDERS:
                self._on(self._arg(fid, off, 2), lambda s: s[0] == "s" and s[1] < len(self.strings) and
                         self._edge(content, self._field(t, self.strings[s[1]])))

        self._on(self._arg(fid, off, 3), described)
        self._on(self._arg(fid, off, 1), target)

    # ---- 결과 ----
    def functions(self, fid, vals):
        """값들이 가리키는 함수 id 의 집합. f.call 과 f.apply 는 f 를 부르는 것으로 본다."""
        return {t[1] for v in vals for t in self.targets.get(("value", fid, v), ()) if t[0] in ("f", "call", "apply")}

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
