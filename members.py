#!/usr/bin/env python3
"""
members.py - this 가 가리키는 클래스와 객체, async 함수의 본문을 찾는다 (xref.py 가 쓴다).

this.메서드()
  1) 어느 함수가 어느 클래스나 객체의 메서드인지 모은다: class, Babel 의 _createClass, C.prototype.이름 = 함수, {이름: 함수}
  2) 화살표 함수의 _this, bind(this), super() 의 결과처럼 this 가 다른 함수로 넘어간 자리를 거슬러 올라간다
  3) 그 클래스, 부모 클래스 순으로 찾고, 자식 클래스에서 다시 정의한 메서드도 더한다
  4) new C() 로 만든 객체의 메서드는 변수, 모듈, this.이름 에 담긴 것을 따라가 C 와 그 부모에서 찾는다
클래스와 객체(소유자)는 flow.py 의 대상으로 나타낸다: ("p", 함수 id) 인스턴스, ("f", 함수 id) 클래스 자체, ("o", …) 객체, ("X", 모듈 id)

async 함수
  컴파일하면 이름이 있는 겉 함수, 제너레이터를 만드는 함수, 실제 코드가 든 본문으로 나뉘고 뒤의 둘은 이름을 잃는다.
      function login() { return _login.apply(this, arguments); }     _login = _asyncToGenerator(function* () { 본문 })
"""
import re

OWNERS = ("f", "o", "p", "X")
FORWARD = ("call", "apply", "bind")     # f.call(this, ...)
ACCESSORS = ("value", "get", "set")
MAX_OWNERS = 8                          # 한 자리에 올 수 있는 클래스나 함수가 이보다 많으면 공용 도우미로 보고 쓰지 않는다
MAX_METHODS = 32                         # 자식 클래스마다 다시 정의한 메서드가 이보다 많으면 this 의 클래스 것만 잇는다
# 아래 넷은 일부러 만든 번들에서 곱으로 느려지지 않게 한다. 넘으면 그 자리는 모르는 것으로 둔다
MAX_SHARED = 100                        # 메서드 표나 함수 하나를 함께 쓰는 클래스 수
MAX_WALK = 300                          # 호출 하나의 대상을 찾으려고 보는 클래스의 수
MAX_BELOW = 1000000                     # 다시 정의한 메서드를 찾으려고 부모 쪽으로 올라가는 걸음의 합
MAX_THIS = 1000                         # this 하나가 어디서 왔는지 찾으려고 보는 자리의 수
LOST_NAME = re.compile(r"\A(\?anon_[0-9]+_)*(_callee[0-9]*\$?\Z)?")     # 컴파일러와 Babel 이 붙인 이름


def own_name(name):
    """컴파일러가 붙인 앞부분을 뺀 이름. 원래 이름이 없으면 ""."""
    return LOST_NAME.sub("", name, count=1)


def _ordered(vals):
    return vals if len(vals) < 2 else sorted(vals, key=repr)


def is_callee(name):
    return name.startswith("_callee") and not own_name(name)


def _put(table, owner, name, found):
    """table[owner][name] 에 found 를 더한다. MAX_METHODS 를 넘으면 쓰지 않으므로 넘은 것을 알 만큼만 둔다."""
    kept = table.setdefault(owner, {}).setdefault(name, set())
    for x in found:
        if len(kept) <= MAX_METHODS:
            kept.add(x)


class Members:
    def __init__(self, strings, facts, resolver, flow):
        self.strings, self.facts, self.res, self.flow = strings, facts, resolver, flow
        self.members = {}               # 소유자 -> {메서드 이름: 함수 id 집합}
        self.owners = {}                # 함수 id -> 소유자 집합
        self.parents = {}               # 소유자 -> {부모: None} (찾은 순서)
        self.links = {}                 # 함수 id -> [(다른 함수 id, 값들)]  이 함수의 this 는 그 함수의 그 값이다
        self.bodies = {}                # 본문 함수 id -> 제너레이터를 만드는 함수 id
        self.asyncs = {}                # 제너레이터를 만드는 함수 id -> (감싼 함수 id, 오프셋)
        self.outer = {}                 # 제너레이터를 만드는 함수 id -> 겉 함수 id 들
        self.props = {}                 # 제너레이터를 만드는 함수 id -> 감싼 결과를 저장한 속성 이름
        self.made = set()               # new 와 Object.create 로 만든 객체들
        self.held = {}                  # 소유자 -> {속성 이름: this.이름 = new C() 로 담아 둔 객체들}
        self._cache, self._below, self._room = {}, {}, MAX_BELOW
        self._find_tables()
        self._find_fields()
        self._find_generators()
        self._find_links()
        self._find_instance_fields()
        self._definers = ({}, {})       # 메서드, 담아 둔 객체의 이름 -> 그 이름을 정의한 소유자들
        for table, definers in zip((self.members, self.held), self._definers):
            for owner, names in table.items():
                for name in names:
                    definers.setdefault(name, []).append(owner)

    # ---- 값 ----
    def _calls(self):
        for fid in sorted(self.facts):
            for off, (callee, args) in self.facts[fid].results.items():
                yield fid, off, callee, args

    def _functions(self, fid, vals):
        """값들이 가리키는 함수 id 들. 너무 많으면 빈 목록."""
        found = sorted({t[1] for t in self.flow.reach(fid, vals) if t[0] == "f" and t[1] in self.facts})
        return found if len(found) <= MAX_OWNERS else []

    def _stored(self, fid, vals):
        """환경 슬롯을 한 번 풀어 {(함수 id, 값)} 으로."""
        out = set()
        for v in vals:
            if v[0] == "l":
                for site in self.res.env(fid, v[1]):
                    out |= self.res.slots.get((site, v[2]), set())
            else:
                out.add((fid, v))
        return out

    # ---- 클래스와 객체 ----
    def _own(self, fid, owner):
        self.owners.setdefault(fid, set()).add(owner)

    def _member(self, owner, name, fids):
        _put(self.members, owner, name, fids)
        for f in fids:
            self._own(f, owner)

    def _inherit(self, child, parent):
        if child != parent:
            self.parents.setdefault(child, {})[parent] = None

    def _extends(self, child, parent):
        self._inherit(("p", child), ("p", parent))
        self._inherit(("f", child), ("f", parent))

    def _find_tables(self):
        """Babel 클래스: _createClass(C, [{key, value}...], [static...]) 와 _inherits(자식, 부모)."""
        flow = self.flow
        inherits = {fid for fid, f in self.facts.items()    # 첫 인자의 prototype 을 바꾸는 함수
                    if any(name == "prototype" and ("P", 1) in base for base, name, _ in f.stores)}
        statics = {fid for fid, f in self.facts.items() if self._defines_on_argument(f)}
        self.tables = set()
        elements = {}                       # (함수 id, 배열 값) -> [원소 값들]
        for fid, f in self.facts.items():
            for base, items in f.elements:
                for v in base:
                    if v[0] == "a":
                        elements.setdefault((fid, v), []).append(items)
        rows, users = {}, {}                # 표 -> 항목들, 표 -> 넘겨받은 소유자들. 여러 번 넘기는 표도 한 번만 읽는다
        for fid, off, callee, args in self._calls():
            if ("b", "Object.create") in callee and flow.creates(fid, off):
                for t in flow.reach(fid, args[1]):
                    if t[0] in OWNERS:
                        self.made.add(("o", fid, off))
                        self._inherit(("o", fid, off), t)
            if len(args) < 3:
                continue
            if inherits.intersection(flow.functions(fid, callee)):
                for child in self._functions(fid, args[1]):
                    for parent in self._functions(fid, args[2]):
                        self._extends(child, parent)
            if ("b", "Object.assign") in callee:
                for into in flow.reach(fid, args[1]):
                    for vals in args[2:] if into[0] in OWNERS else ():
                        for t in flow.reach(fid, vals):
                            if t[0] == "o":
                                self._inherit(into, t)
            for vals, kind in zip(args[2:4], "pf"):
                if not any(v[0] == "a" for v in vals):
                    continue
                found = []                  # [(배열, 그 배열의 (표 항목, 메서드 이름) 들)]
                for v in _ordered(vals):
                    if v[0] != "a":
                        continue
                    if (fid, v) not in rows:
                        objects = dict.fromkeys(t for items in dict.fromkeys(elements.get((fid, v), ()))
                                                for t in flow.reach(fid, items) if t[0] == "o")
                        rows[fid, v] = [(t, key) for t in objects for key in [self._key(t)] if key]
                    if rows[fid, v]:
                        found.append((fid, v))
                static = kind == "f" or bool(statics.intersection(flow.functions(fid, callee)))
                for t in flow.reach(fid, args[1]) if found else ():
                    if t[0] not in ("f", "p"):
                        continue
                    owner = ("f" if t[0] == "f" and static else "p", t[1])
                    for table in found:
                        users.setdefault(table, set()).add(owner)
        for table, owners in users.items():
            self.tables.update(o for o, _ in rows[table])
            for owner in owners if len(owners) <= MAX_SHARED else ():
                self._add_table(owner, rows[table])
        for fid in sorted(self.facts):          # class A extends B
            for child, vals in self.facts[fid].parents:
                for parent in self._functions(fid, vals):
                    self._extends(child, parent)
            for off, vals in self.facts[fid].made.items():
                for c in self._functions(fid, vals):
                    self.made.add(("o", fid, off))
                    self._inherit(("o", fid, off), ("p", c))

    def _add_table(self, owner, rows):
        for o, key in rows:
            for part in ACCESSORS:
                fids = self._field_functions(o, part)
                if part == "value":
                    self._member(owner, key, fids)
                for f in fids:
                    self._own(f, owner)

    def _defines_on_argument(self, f):
        """_defineProperties(C, [static...]) 처럼 첫 인자에 그대로 정의하는 함수인가. _createClass 는 prototype 에 정의한다.
        Hermes 가 _createClass 를 부르는 자리에 펼치면 이 함수만 남는다."""
        found = False
        for callee, args in f.results.values():
            if ("b", "Object.defineProperty") not in callee or len(args) < 3:
                continue
            if any(v[0] == "g" and v[2] == "prototype" and ("P", 1) in f.loads.get(v[1], ()) for v in args[1]):
                return False
            if ("P", 1) in args[1]:
                if any(v[0] == "s" and v[1] < len(self.strings) and self.strings[v[1]] == "prototype" for v in args[2]):
                    return False
                found = True
        return found

    def _field_functions(self, obj, name):
        return [t[1] for t in self.flow.targets.get(("field", obj, name), ()) if t[0] == "f"]

    def _key(self, obj):
        keys = [t[1] for t in self.flow.targets.get(("field", obj, "key"), ()) if t[0] == "s"]
        return self.strings[keys[0]] if len(keys) == 1 and keys[0] < len(self.strings) else None

    def _find_fields(self):
        """객체와 prototype 에 저장된 함수."""
        for holder, name, fids in list(self.flow.fields()):
            if holder[0] in OWNERS and holder not in self.tables and isinstance(name, str) and name != "prototype":
                self._member(holder, name, fids)
        for fid in sorted(self.facts):
            for base, vals in [(base, vals) for base, _, vals in self.facts[fid].getters] + self.facts[fid].setters:
                for t in self.flow.reach(fid, base):
                    for f in self._functions(fid, vals) if t[0] in OWNERS else ():
                        self._own(f, t)
        for node, found in list(self.flow.targets.items()):
            if node[0] == "field" and node[1][0] == "f" and node[2] == "prototype":     # C.prototype = {...}
                for t in found:
                    if t[0] == "o":
                        self._inherit(("p", node[1][1]), t)
        for owner in set(self.members) | set(self.parents):
            if owner[0] == "p":
                self._own(owner[1], owner)

    # ---- async 와 제너레이터 ----
    def _find_generators(self):
        facts = self.facts
        for fid, f in facts.items():
            for body in f.generators:
                if body in facts:
                    self.bodies.setdefault(body, fid)
        makers = set(self.bodies.values())
        marked = {}                             # regenerator.mark(함수) 의 결과 -> 함수 id
        for fid, off, callee, args in self._calls():
            inner = [v[1] for v in args[1] if v[0] == "f" and v[1] in facts] if len(args) > 1 else ()
            if len(inner) == 1 and any(v[0] == "g" and v[2] in ("mark", "m") for v in callee):
                marked[fid, off] = inner[0]
        for fid, off, callee, args in self._calls():
            names = {v[2] for v in callee if v[0] == "g"}
            inner = [v[1] for v in args[1] if v[0] == "f" and v[1] in facts] if len(args) > 1 else ()
            if len(inner) != 1:
                continue
            if names & {"wrap", "w"} and len(args) > 2 and (
                    fid in self._functions(fid, args[2])
                    or fid in {marked.get((f, v[1])) for f, v in self._stored(fid, args[2]) if v[0] == "r"}):
                self.bodies.setdefault(inner[0], fid)
                makers.add(fid)
                if len(args) > 3:
                    self._link(inner[0], fid, args[3])
            elif "async" in names and len(args) > 3 and ("r", off) in facts[fid].returns:
                # 예전 Babel: function login() { return regenerator.async(function (context) { 본문 }, null, this) }
                self.bodies.setdefault(inner[0], fid)
                self.asyncs.setdefault(fid, (fid, off))
                self._link(inner[0], fid, args[3])
        wrapped = {}                            # 감싼 결과 (함수 id, 오프셋) -> 제너레이터를 만드는 함수 id
        for fid, off, callee, args in self._calls():
            if len(args) < 2 or (fid, off) in marked:
                continue
            if not callee and len(args) == 4 and ("r", off) in facts[fid].returns:
                # 엔진의 spawnAsync(제너레이터, this, arguments)
                inner = [g for g in self._functions(fid, args[1]) if g in makers]
                if len(inner) == 1:
                    self.asyncs.setdefault(inner[0], (fid, off))
                    self.outer.setdefault(inner[0], []).append(fid)
                    self._link(inner[0], fid, args[2])
                    continue
            inner = {v[1] if v[0] == "f" else marked.get((fid, v[1])) for v in args[1] if v[0] in ("f", "r")} & makers
            if len(inner) == 1:
                g = min(inner)
                wrapped[fid, off] = g
                self.asyncs.setdefault(g, (fid, off))
        if not wrapped:
            return
        for fid, off, callee, args in self._calls():
            for v in _ordered(callee):          # 감싼 결과.apply(this, arguments)
                forward = v[0] == "g" and v[2] in FORWARD
                for f, x in sorted(self._stored(fid, facts[fid].loads.get(v[1], ()) if forward else (v,)), key=repr):
                    g = wrapped.get((f, x[1])) if x[0] == "r" else None
                    if g is not None:
                        if ("r", off) in facts[fid].returns:
                            self.outer.setdefault(g, []).append(fid)
                        if forward and len(args) > 1:
                            self._link(g, fid, args[1])
        for fid in sorted(facts):
            for _, name, vals in facts[fid].stores + self._defined(facts[fid]):
                for f, x in sorted(self._stored(fid, vals), key=repr):
                    if x[0] == "r" and (f, x[1]) in wrapped and name not in ACCESSORS:
                        self.props.setdefault(wrapped[f, x[1]], name)

    def _defined(self, f):
        """_defineProperty(객체, "이름", 값) 모양의 호출들. [(객체 값들, 이름, 값들)]"""
        return [(args[1], self.strings[s[1]], args[3]) for callee, args in f.results.values()
                if len(args) > 3 and ("b", "Object.defineProperty") not in callee
                for s in _ordered(args[2]) if s[0] == "s" and s[1] < len(self.strings)]

    # ---- this ----
    def _link(self, fid, source, vals):
        vals = [v for v in vals if v[0] in ("P", "l", "r")]     # 그 밖의 값은 this 가 아니다
        if vals:
            self.links.setdefault(fid, []).append((source, vals))

    def _find_links(self):
        this = frozenset([("P", 0)])
        for body in sorted(self.bodies):
            self._link(body, self.bodies[body], this)
        for fid, off, callee, args in self._calls():
            for v in _ordered(callee):
                if v[0] == "g" and v[2] in FORWARD and len(args) > 1:
                    for f in self._functions(fid, self.facts[fid].loads.get(v[1], ())):
                        self._link(f, fid, args[1])
                elif v[0] in ("f", "l") and args and args[0]:   # class 의 필드를 채우는 함수
                    for f in self._functions(fid, (v,)):
                        self._link(f, fid, args[0])

    def _this(self, fid, vals):
        """값들이 this 라면 그 소유자들. 하나라도 this 가 아니면 빈 집합."""
        out = set()
        for v in vals:
            if (fid, v) not in self._cache:
                self._cache[fid, v] = self._trace(fid, v)
            if self._cache[fid, v] is None:
                return set()
            out |= self._cache[fid, v]
        return out if len(out) <= MAX_SHARED else set()

    def _trace(self, fid, value):
        """값이 this 면 그 소유자들, 아니거나 소유자가 MAX_SHARED 를 넘으면 None."""
        out, is_this, todo, seen = set(), False, [(fid, value)], {(fid, value)}
        while todo:
            if len(seen) > MAX_THIS:
                return None
            f, v = todo.pop()
            after = ()
            if v == ("P", 0):
                is_this = True
                owners = self.owners.get(f, ())
                if len(owners) > MAX_SHARED:
                    return None
                out.update(owners)
                if len(out) > MAX_SHARED:
                    return None
                after = [(source, x) for source, vals in self.links.get(f, ()) for x in vals]
            elif v[0] == "l":
                after = self._stored(f, (v,))
            elif v[0] == "r" and v[1] in self.facts[f].results:
                callee, args = self.facts[f].results[v[1]]
                if len(args) > 1:
                    made = ("P", 0) in args[1] and ("p", f) in self.owners.get(f, ())       # _this = _callSuper(this, C)
                    same = any(("P", 1) in self.facts[g].returns for g in self.flow.functions(f, callee) if g in self.facts)
                    after = [(f, x) for x in args[1]] if made or same else ()
            for x in after:
                if x not in seen:
                    seen.add(x)
                    todo.append(x)
        return out if is_this else None

    def _find_instance_fields(self):
        """this.이름 = 함수, _defineProperty(this, "이름", 함수)"""
        found = []
        for fid in sorted(self.facts):
            f = self.facts[fid]
            for callee, args in f.results.values():     # defineProperty(this, 이름 또는 심벌, {value: 함수})
                if len(args) > 3 and ("b", "Object.defineProperty") in callee:
                    fids = {x for t in self.flow.reach(fid, args[3]) if t[0] == "o" for x in self._field_functions(t, "value")}
                    if fids and len(fids) <= MAX_OWNERS:
                        names = {self.strings[s[1]] for s in args[2] if s[0] == "s" and s[1] < len(self.strings)}
                        found.append((self._this(fid, args[1]), names.pop() if len(names) == 1 else None, sorted(fids)))
            for base, name, vals in f.stores + self._defined(f):
                if not any(v[0] in ("P", "l", "r") for v in base):
                    continue
                fids = self._functions(fid, vals)
                made = self._made(fid, vals)
                if made:
                    for owner in self._this(fid, base) or ({("p", fid)} if ("P", 0) in base else ()):
                        _put(self.held, owner, name, made)
                if fids:
                    owners = self._this(fid, base)
                    if not owners and ("P", 0) in base:
                        owners = {("p", fid)}
                    found.append((owners, name, fids))
        for owners, name, fids in found:
            for owner in owners:
                self._member(owner, name, fids)     # 이름을 모르면 None. this 를 찾는 데만 쓴다
        for owner in list(self.members):
            if owner[0] == "p":
                self._own(owner[1], owner)
        self._cache.clear()

    # ---- 결과 ----
    def _levels(self, owner):
        """소유자, 그 부모들, 또 그 부모들 순으로 한 단계씩. 다 합쳐 MAX_WALK 를 넘는 단계부터는 보지 않는다."""
        level, seen = [owner], {owner}
        while level:
            yield level
            if len(seen) + sum(len(self.parents.get(o, ())) for o in level) > MAX_WALK:
                return
            level = [x for o in level for x in self.parents.get(o, ()) if not (x in seen or seen.add(x))]

    def _lookup(self, owner, name):
        """소유자와 부모에서 가장 가까운 메서드들과, 찾느라 본 클래스 수."""
        looked = 0
        for level in self._levels(owner):
            looked += len(level)
            found = set().union(*(self.members.get(o, {}).get(name, ()) for o in level))
            if found:
                return found, looked
        return set(), looked

    def _made(self, fid, vals):
        """값들이 가리키는, new 로 만든 객체들. 따로 저장한 메서드가 없는 객체는 그 클래스로 나타낸다."""
        out = set()
        for t in self.flow.reach(fid, vals):
            if t[0] == "p" or t in self.made and t in self.members:
                out.add(t)
            elif t in self.made:
                out.update(self.parents.get(t, ()))
        return out if len(out) <= MAX_OWNERS else set()

    def _instances(self, fid, vals):
        """값들이 가리키는 객체들. 변수나 모듈에 든 것과, this.이름 이나 (new C()).이름 에 담아 둔 것."""
        out, looked = self._made(fid, vals), 0
        for v in _ordered(vals):
            base = self.facts[fid].loads.get(v[1], ()) if v[0] == "g" else ()
            this = self._this(fid, base)
            for owner in this or self._made(fid, base):
                if this:                        # 자식 클래스에서 다른 객체를 담았을 수 있다
                    more = self._overrides(self.held, owner, v[2])
                    if more is None:
                        return set()
                    out |= more
                for level in self._levels(owner):
                    looked += len(level)
                    if looked > MAX_WALK:
                        return set()
                    found = set().union(*(self.held.get(o, {}).get(v[2], ()) for o in level))
                    if found:
                        out |= found
                        break
        return out if len(out) <= MAX_OWNERS else set()

    def _overrides(self, table, owner, name):
        """자식 클래스에서 다시 정의한 것들 (table: 메서드면 members, 담아 둔 객체면 held). 살펴볼 것이 너무 많으면 None.
        한도를 넘는 것은 어차피 쓰지 않으므로 MAX_METHODS 를 넘을 때까지만 모은다."""
        key = (table is self.held, name)
        if key not in self._below:          # 이름마다 한 번, 정의한 클래스에서 부모 쪽으로 올라가며 모은다
            below = self._below[key] = {}
            for definer in self._definers[key[0]].get(name, ()):
                found = frozenset(table[definer][name])
                for level in self._levels(definer):
                    if level == [definer]:
                        continue
                    self._room -= len(level)
                    if self._room < 0:
                        self._room, self._below[key] = 0, None
                        return None
                    for o in level:
                        old = below.get(o, frozenset())
                        if len(old) <= MAX_METHODS:
                            below[o] = old | found if old else found
        below = self._below[key]
        return None if below is None else below.get(owner, frozenset())

    def targets(self, fid, vals):
        """this.이름() 이나 (new C()).이름() 이 부르는 함수 id 의 집합. 모르면 빈 집합."""
        out, more, looked = set(), set(), 0
        loads = self.facts[fid].loads
        for v in vals:
            if v[0] == "g" and v[2] in ("call", "apply"):       # this.이름.call(...)
                inner = loads.get(v[1], ())
                v = next(iter(inner)) if len(inner) == 1 else v
            if v[0] != "g":
                return set()
            base = loads.get(v[1], ())
            this = self._this(fid, base)
            owners = this or self._instances(fid, base)
            if not owners:
                return set()
            for owner in owners:
                found, n = self._lookup(owner, v[2])
                looked += n
                if looked > MAX_WALK:
                    return set()
                out |= found
                if this:                        # new C() 는 C 그 자체라 자식 클래스는 볼 필요가 없다
                    below = self._overrides(self.members, owner, v[2])
                    if below is None:
                        return set()
                    more |= below
        if len(out) > MAX_METHODS:
            return set()
        return out | more if len(out | more) <= MAX_METHODS else out


def async_names(members, by_id):
    """async 와 제너레이터의 본문처럼 이름을 잃은 함수의 라벨을 겉 함수의 이름으로 바꾼다."""
    names = {}                                  # 제너레이터를 만드는 함수 id -> 원래 이름
    for g in sorted(set(members.bodies.values())):
        name = ""
        if g in members.asyncs:
            creator = members.asyncs[g][0]
            outer = [w for w in members.outer.get(g, ()) if w != creator] or members.outer.get(g, ())
            name = next((own_name(by_id[w]["label"]) for w in outer if own_name(by_id[w]["label"])), "")
            name = name or members.props.get(g, "")
        names[g] = name or own_name(by_id[g]["label"])
    for g, name in names.items():
        label = by_id[g]["label"]
        if name and g in members.asyncs and own_name(label) != label or name and not label:
            by_id[g]["label"] = name + "_generator"
    for body, g in members.bodies.items():
        label = by_id[body]["label"]
        if not label or own_name(label) != label or label == names[g]:
            by_id[body]["label"] = (names[g] or own_name(label) or ("async" if g in members.asyncs else "generator")) + "_body"
