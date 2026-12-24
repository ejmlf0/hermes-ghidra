package hermes;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * this 가 가리키는 클래스와 객체, async 함수의 본문을 찾는다. members.py 를 옮긴 것이고 설명은 그 머리말에 있다.
 * 값을 따라가는 순서까지 같아야 결과가 같다.
 */
final class Members {
    private record Link(long function, Set<Tup> vals) { }
    private record Site(long function, long offset) { }
    private record Call(long function, long offset, Set<Tup> callee, List<Set<Tup>> args) { }
    private record Row(Tup object, String key) { }

    private static final Set<String> OWNERS = Set.of("f", "o", "p", "X");
    private static final Set<String> FORWARD = Set.of("call", "apply", "bind");
    private static final List<String> ACCESSORS = List.of("value", "get", "set");
    private static final int MAX_OWNERS = 8;        // 이보다 많으면 공용 도우미로 보고 쓰지 않는다
    private static final int MAX_METHODS = 32;      // 다시 정의한 메서드가 이보다 많으면 this 의 클래스 것만 잇는다
    // 아래 넷은 일부러 만든 번들에서 곱으로 느려지지 않게 한다. 넘으면 그 자리는 모르는 것으로 둔다
    private static final int MAX_BELOW = 1000000;   // 다시 정의한 메서드를 찾으려고 부모 쪽으로 올라가는 걸음의 합
    private static final int MAX_SHARED = 100;      // 메서드 표나 함수 하나를 함께 쓰는 클래스 수
    private static final int MAX_WALK = 300;        // 호출 하나의 대상을 찾으려고 보는 클래스의 수
    private static final int MAX_THIS = 1000;     // this 하나가 어디서 왔는지 찾으려고 보는 자리의 수
    /** 컴파일러와 Babel 이 붙인 이름 */
    private static final Pattern LOST_NAME = Pattern.compile("\\A(\\?anon_[0-9]+_)*(_callee[0-9]*\\$?\\z)?");
    private static final Tup DEFINE = Tup.of("b", "Object.defineProperty"), ASSIGN = Tup.of("b", "Object.assign");
    private static final Tup CREATE = Tup.of("b", "Object.create");
    private static final Tup P1 = Tup.of("P", 1);

    private final HbcFile hf;
    private final Map<Long, Facts> facts;
    private final Resolver res;
    private final Flow flow;
    private final List<Call> calls = new ArrayList<>();
    private final Map<Tup, Map<String, Set<Long>>> members = new HashMap<>();   // 소유자 -> {메서드 이름: 함수 id 들}
    private final Map<Long, Set<Tup>> owners = new HashMap<>();
    private final Map<Tup, Set<Tup>> parents = new HashMap<>();
    private final Below<Long> methodsBelow = new Below<>();
    private final Below<Tup> heldBelow = new Below<>();
    private int room = MAX_BELOW;
    private final Set<Tup> tables = new HashSet<>();
    private final Set<Tup> made = new HashSet<>();                  // new 와 Object.create 로 만든 객체들
    private final Map<Tup, Map<String, Set<Tup>>> held = new HashMap<>();   // 소유자 -> {속성 이름: this.이름 = new C() 로 담아 둔 객체들}
    private final Map<Long, List<Link>> links = new HashMap<>();
    private final Map<Long, Long> bodies = new LinkedHashMap<>();   // 본문 함수 id -> 제너레이터를 만드는 함수 id
    private final Map<Long, Site> asyncs = new HashMap<>();         // 제너레이터를 만드는 함수 id -> 감싼 자리
    private final Map<Long, List<Long>> outer = new HashMap<>();    // 제너레이터를 만드는 함수 id -> 겉 함수 id 들
    private final Map<Long, String> props = new HashMap<>();        // 제너레이터를 만드는 함수 id -> 저장한 속성 이름
    private final Map<Tup, Set<Tup>> cache = new HashMap<>();       // (함수 id, 값) -> 소유자들. this 가 아니면 null

    Members(HbcFile hf, Map<Long, Facts> facts, Resolver resolver, Flow flow) {
        this.hf = hf;
        this.facts = facts;
        this.res = resolver;
        this.flow = flow;
        for (long fid : new TreeSet<>(facts.keySet())) {
            facts.get(fid).results.forEach((off, r) -> calls.add(new Call(fid, off, r.callee(), r.args())));
        }
        findTables();
        findFields();
        findGenerators();
        findLinks();
        findInstanceFields();
        members.forEach((owner, names) -> names.keySet().forEach(n -> methodsBelow.define(n, owner)));
        held.forEach((owner, names) -> names.keySet().forEach(n -> heldBelow.define(n, owner)));
    }

    /** 컴파일러가 붙인 앞부분을 뺀 이름. 원래 이름이 없으면 "". */
    static String ownName(String name) { return LOST_NAME.matcher(name).replaceFirst(""); }

    static boolean isCallee(String name) { return name.startsWith("_callee") && ownName(name).isEmpty(); }

    /** 이름마다 그 이름을 정의한 소유자들과, 부모 클래스 -> 자식에서 다시 정의한 것들 */
    private static final class Below<T> {
        final Map<String, List<Tup>> definers = new HashMap<>();
        final Map<String, Map<Tup, Set<T>>> found = new HashMap<>();

        void define(String name, Tup owner) { definers.computeIfAbsent(name, k -> new ArrayList<>()).add(owner); }
    }

    // ---- 값 ----
    /** 값들이 가리키는 함수 id 들. 너무 많으면 빈 목록. */
    private List<Long> functions(long fid, Collection<Tup> vals) {
        Set<Long> out = new TreeSet<>();
        for (Tup t : flow.reach(fid, vals)) if (t.is("f") && facts.containsKey(t.num(1))) out.add(t.num(1));
        return out.size() <= MAX_OWNERS ? new ArrayList<>(out) : List.of();
    }

    /** 환경 슬롯을 한 번 풀어 {(함수 id, 값)} 으로. */
    private Set<Tup> stored(long fid, Collection<Tup> vals) {
        Set<Tup> out = new HashSet<>();
        for (Tup v : vals) {
            if (v.is("l")) {
                for (Tup site : res.env(fid, v.tup(1))) out.addAll(res.slots.getOrDefault(Tup.of(site, v.at(2)), Set.of()));
            } else {
                out.add(Tup.of(fid, v));
            }
        }
        return out;
    }

    private boolean known(Tup s) { return s.is("s") && s.num(1) < hf.strings.size(); }

    private Set<Tup> loaded(long fid, Tup v) { return facts.get(fid).loads.getOrDefault(v.num(1), Set.of()); }

    private static boolean intersects(Set<Long> a, Set<Long> b) { return b.stream().anyMatch(a::contains); }

    // ---- 클래스와 객체 ----
    private void own(long fid, Tup owner) { owners.computeIfAbsent(fid, k -> new HashSet<>()).add(owner); }

    /** table[owner][name] 에 found 를 더한다. MAX_METHODS 를 넘으면 쓰지 않으므로 넘은 것을 알 만큼만 둔다. */
    private static <T> void put(Map<Tup, Map<String, Set<T>>> table, Tup owner, String name, Collection<T> found) {
        Set<T> kept = table.computeIfAbsent(owner, k -> new HashMap<>()).computeIfAbsent(name, k -> new HashSet<>());
        for (T x : found) if (kept.size() <= MAX_METHODS) kept.add(x);
    }

    private void member(Tup owner, String name, Collection<Long> fids) {
        put(members, owner, name, fids);
        for (long f : fids) own(f, owner);
    }

    private void inherit(Tup child, Tup parent) {
        if (!child.equals(parent)) parents.computeIfAbsent(child, k -> new LinkedHashSet<>()).add(parent);
    }

    private void extend(long child, long parent) {
        inherit(Tup.of("p", child), Tup.of("p", parent));
        inherit(Tup.of("f", child), Tup.of("f", parent));
    }

    /** Babel 클래스: _createClass(C, [{key, value}...], [static...]) 와 _inherits(자식, 부모) */
    private void findTables() {
        Set<Long> inherits = new HashSet<>(), statics = new HashSet<>();
        facts.forEach((fid, f) -> {         // inherits: 첫 인자의 prototype 을 바꾸는 함수
            if (f.stores.stream().anyMatch(s -> s.name().equals("prototype") && s.base().contains(P1))) inherits.add(fid);
            if (definesOnArgument(f)) statics.add(fid);
        });
        Map<Tup, List<Set<Tup>>> elements = new HashMap<>();    // (함수 id, 배열 값) -> 원소 값들
        facts.forEach((fid, f) -> {
            for (Facts.Element e : f.elements) {
                for (Tup v : e.array()) if (v.is("a")) elements.computeIfAbsent(Tup.of(fid, v), k -> new ArrayList<>()).add(e.vals());
            }
        });
        Map<Tup, List<Row>> rows = new HashMap<>();             // 같은 표를 여러 번 넘기는 번들에서도 표마다 한 번만 읽는다
        Map<Tup, Set<Tup>> users = new LinkedHashMap<>();       // 표 -> 넘겨받은 소유자들
        for (Call c : calls) {
            long fid = c.function;
            List<Set<Tup>> args = c.args;
            if (c.callee.contains(CREATE) && flow.creates(fid, c.offset)) {
                for (Tup t : flow.reach(fid, args.get(1))) {
                    if (!OWNERS.contains(t.kind())) continue;
                    made.add(Tup.of("o", fid, c.offset));
                    inherit(Tup.of("o", fid, c.offset), t);
                }
            }
            if (args.size() < 3) continue;
            if (intersects(inherits, flow.functions(fid, c.callee))) {
                for (long child : functions(fid, args.get(1))) {
                    for (long parent : functions(fid, args.get(2))) extend(child, parent);
                }
            }
            if (c.callee.contains(ASSIGN)) {
                for (Tup into : flow.reach(fid, args.get(1))) {
                    if (!OWNERS.contains(into.kind())) continue;
                    for (Set<Tup> vals : args.subList(2, args.size())) {
                        for (Tup t : flow.reach(fid, vals)) if (t.is("o")) inherit(into, t);
                    }
                }
            }
            for (int i = 2; i < Math.min(4, args.size()); i++) {
                if (args.get(i).stream().anyMatch(v -> v.is("a"))) readTable(c, args.get(i), i == 3, statics, elements, rows, users);
            }
        }
        users.forEach((table, owners) -> {
            for (Row row : rows.get(table)) tables.add(row.object);
            if (owners.size() <= MAX_SHARED) for (Tup owner : owners) addTable(owner, rows.get(table));
        });
        for (long fid : new TreeSet<>(facts.keySet())) {        // class A extends B
            for (Facts.Parent p : facts.get(fid).parents) {
                for (long parent : functions(fid, p.vals())) extend(p.function(), parent);
            }
            facts.get(fid).made.forEach((off, vals) -> {
                for (long c : functions(fid, vals)) {
                    made.add(Tup.of("o", fid, off));
                    inherit(Tup.of("o", fid, off), Tup.of("p", c));
                }
            });
        }
    }

    private void readTable(Call c, Set<Tup> vals, boolean second, Set<Long> statics,
            Map<Tup, List<Set<Tup>>> elements, Map<Tup, List<Row>> rows, Map<Tup, Set<Tup>> users) {
        long fid = c.function;
        List<Tup> found = new ArrayList<>();                    // 항목이 있는 표들
        for (Tup v : Tup.ordered(vals)) {
            if (!v.is("a")) continue;
            Tup table = Tup.of(fid, v);
            if (!rows.containsKey(table)) {
                Set<Tup> objects = new LinkedHashSet<>();
                for (Set<Tup> items : new LinkedHashSet<>(elements.getOrDefault(table, List.of()))) {
                    for (Tup t : flow.reach(fid, items)) if (t.is("o")) objects.add(t);
                }
                List<Row> read = new ArrayList<>();
                for (Tup t : objects) if (!key(t).isEmpty()) read.add(new Row(t, key(t)));
                rows.put(table, read);
            }
            if (!rows.get(table).isEmpty()) found.add(table);
        }
        if (found.isEmpty()) return;
        boolean isStatic = second || intersects(statics, flow.functions(fid, c.callee));
        for (Tup t : flow.reach(fid, c.args.get(1))) {
            if (!t.is("f") && !t.is("p")) continue;
            Tup owner = Tup.of(t.is("f") && isStatic ? "f" : "p", t.at(1));
            for (Tup table : found) users.computeIfAbsent(table, k -> new HashSet<>()).add(owner);
        }
    }

    private void addTable(Tup owner, List<Row> rows) {
        for (Row row : rows) {
            for (String part : ACCESSORS) {
                List<Long> fids = fieldFunctions(row.object, part);
                if (part.equals("value")) member(owner, row.key, fids);
                for (long f : fids) own(f, owner);
            }
        }
    }

    /** _defineProperties(C, [static...]) 처럼 첫 인자에 그대로 정의하는 함수인가. _createClass 는 prototype 에 정의한다. */
    private boolean definesOnArgument(Facts f) {
        boolean found = false;
        for (Facts.Result r : f.results.values()) {
            if (!r.callee().contains(DEFINE) || r.args().size() < 3) continue;
            for (Tup v : r.args().get(1)) {
                if (v.is("g") && v.str(2).equals("prototype") && f.loads.getOrDefault(v.num(1), Set.of()).contains(P1)) return false;
            }
            if (!r.args().get(1).contains(P1)) continue;
            if (r.args().get(2).stream().anyMatch(v -> known(v) && hf.string(v.num(1), "").equals("prototype"))) return false;
            found = true;
        }
        return found;
    }

    private Collection<Tup> field(Tup object, String name) {
        return flow.targets.getOrDefault(Tup.of("field", object, name), Set.of());
    }

    private List<Long> fieldFunctions(Tup object, String name) {
        List<Long> out = new ArrayList<>();
        for (Tup t : field(object, name)) if (t.is("f")) out.add(t.num(1));
        return out;
    }

    private String key(Tup object) {
        List<Tup> keys = new ArrayList<>();
        for (Tup t : field(object, "key")) if (t.is("s")) keys.add(t);
        return keys.size() == 1 && known(keys.get(0)) ? hf.string(keys.get(0).num(1), "") : "";
    }

    /** 객체와 prototype 에 저장된 함수 */
    private void findFields() {
        for (Flow.Field x : flow.fields()) {
            if (OWNERS.contains(x.holder().kind()) && !tables.contains(x.holder()) && x.name() instanceof String name
                    && !name.equals("prototype")) {
                member(x.holder(), name, x.functions());
            }
        }
        for (long fid : new TreeSet<>(facts.keySet())) {
            for (Facts.Store s : facts.get(fid).getters) ownAccessor(fid, s.base(), s.vals());
            for (Facts.Setter s : facts.get(fid).setters) ownAccessor(fid, s.base(), s.vals());
        }
        new ArrayList<>(flow.targets.entrySet()).forEach(e -> {     // C.prototype = {...}
            Tup node = e.getKey();
            if (!node.is("field") || !node.tup(1).is("f") || !"prototype".equals(node.at(2))) return;
            for (Tup t : e.getValue()) if (t.is("o")) inherit(Tup.of("p", node.tup(1).at(1)), t);
        });
        Set<Tup> classes = new HashSet<>(members.keySet());
        classes.addAll(parents.keySet());
        for (Tup owner : classes) if (owner.is("p")) own(owner.num(1), owner);
    }

    private void ownAccessor(long fid, Set<Tup> base, Set<Tup> vals) {
        for (Tup t : flow.reach(fid, base)) {
            if (OWNERS.contains(t.kind())) for (long f : functions(fid, vals)) own(f, t);
        }
    }

    // ---- async 와 제너레이터 ----
    private void findGenerators() {
        facts.forEach((fid, f) -> { for (long body : f.generators) if (facts.containsKey(body)) bodies.putIfAbsent(body, fid); });
        Set<Long> makers = new HashSet<>(bodies.values());
        Map<Site, Long> marked = new HashMap<>();               // regenerator.mark(함수) 의 결과 -> 함수 id
        for (Call c : calls) {
            List<Long> inner = closures(c);
            if (inner.size() == 1 && named(c, "mark", "m")) marked.put(new Site(c.function, c.offset), inner.get(0));
        }
        for (Call c : calls) {
            List<Long> inner = closures(c);
            if (inner.size() != 1) continue;
            long body = inner.get(0), fid = c.function;
            if (named(c, "wrap", "w") && c.args.size() > 2 && (functions(fid, c.args.get(2)).contains(fid)
                    || stored(fid, c.args.get(2)).stream().anyMatch(x -> x.tup(1).is("r")
                        && Long.valueOf(fid).equals(marked.get(new Site(x.num(0), x.tup(1).num(1))))))) {
                bodies.putIfAbsent(body, fid);
                makers.add(fid);
                if (c.args.size() > 3) link(body, fid, c.args.get(3));
            } else if (named(c, "async") && c.args.size() > 3 && returned(c)) {
                // 예전 Babel: function login() { return regenerator.async(function (context) { 본문 }, null, this) }
                bodies.putIfAbsent(body, fid);
                asyncs.putIfAbsent(fid, new Site(fid, c.offset));
                link(body, fid, c.args.get(3));
            }
        }
        Map<Site, Long> wrapped = new HashMap<>();              // 감싼 결과 -> 제너레이터를 만드는 함수 id
        for (Call c : calls) {
            Site at = new Site(c.function, c.offset);
            if (c.args.size() < 2 || marked.containsKey(at)) continue;
            if (c.callee.isEmpty() && c.args.size() == 4 && returned(c)) {
                // 엔진의 spawnAsync(제너레이터, this, arguments)
                List<Long> found = functions(c.function, c.args.get(1)).stream().filter(makers::contains).toList();
                if (found.size() == 1) {
                    long g = found.get(0);
                    asyncs.putIfAbsent(g, at);
                    outer.computeIfAbsent(g, k -> new ArrayList<>()).add(c.function);
                    link(g, c.function, c.args.get(2));
                    continue;
                }
            }
            Set<Long> inner = new HashSet<>();
            for (Tup v : c.args.get(1)) {
                Long g = v.is("f") ? (Long) v.num(1) : v.is("r") ? marked.get(new Site(c.function, v.num(1))) : null;
                if (g != null && makers.contains(g)) inner.add(g);
            }
            if (inner.size() == 1) {
                long g = inner.iterator().next();
                wrapped.put(at, g);
                asyncs.putIfAbsent(g, at);
            }
        }
        if (wrapped.isEmpty()) return;
        for (Call c : calls) {
            for (Tup v : Tup.ordered(c.callee)) {               // 감싼 결과.apply(this, arguments)
                boolean forward = v.is("g") && FORWARD.contains(v.str(2));
                for (Tup x : Tup.ordered(stored(c.function, forward ? loaded(c.function, v) : Set.of(v)))) {
                    Long g = x.tup(1).is("r") ? wrapped.get(new Site(x.num(0), x.tup(1).num(1))) : null;
                    if (g == null) continue;
                    if (returned(c)) outer.computeIfAbsent(g, k -> new ArrayList<>()).add(c.function);
                    if (forward && c.args.size() > 1) link(g, c.function, c.args.get(1));
                }
            }
        }
        for (long fid : new TreeSet<>(facts.keySet())) {
            List<Facts.Store> stores = new ArrayList<>(facts.get(fid).stores);
            stores.addAll(defined(facts.get(fid)));
            for (Facts.Store s : stores) {
                for (Tup x : Tup.ordered(stored(fid, s.vals()))) {
                    Long g = x.tup(1).is("r") ? wrapped.get(new Site(x.num(0), x.tup(1).num(1))) : null;
                    if (g != null && !ACCESSORS.contains(s.name())) props.putIfAbsent(g, s.name());
                }
            }
        }
    }

    /** 첫 인자로 바로 넘긴 함수들 */
    private List<Long> closures(Call c) {
        List<Long> out = new ArrayList<>();
        if (c.args.size() > 1) for (Tup v : c.args.get(1)) if (v.is("f") && facts.containsKey(v.num(1))) out.add(v.num(1));
        return out;
    }

    private static boolean named(Call c, String... names) {
        return c.callee.stream().anyMatch(v -> v.is("g") && List.of(names).contains(v.str(2)));
    }

    private boolean returned(Call c) { return facts.get(c.function).returns.contains(Tup.of("r", c.offset)); }

    /** _defineProperty(객체, "이름", 값) 모양의 호출들 */
    private List<Facts.Store> defined(Facts f) {
        List<Facts.Store> out = new ArrayList<>();
        for (Facts.Result r : f.results.values()) {
            if (r.args().size() < 4 || r.callee().contains(DEFINE)) continue;
            for (Tup s : Tup.ordered(r.args().get(2))) {
                if (known(s)) out.add(new Facts.Store(r.args().get(1), hf.string(s.num(1), ""), r.args().get(3)));
            }
        }
        return out;
    }

    // ---- this ----
    /** 함수 fid 의 this 는 source 안의 값 vals 다. */
    private void link(long fid, long source, Set<Tup> vals) {
        Set<Tup> kept = new HashSet<>();                        // 그 밖의 값은 this 가 아니다
        for (Tup v : vals) if (v.is("P") || v.is("l") || v.is("r")) kept.add(v);
        if (!kept.isEmpty()) links.computeIfAbsent(fid, k -> new ArrayList<>()).add(new Link(source, kept));
    }

    private void findLinks() {
        bodies.forEach((body, maker) -> link(body, maker, Facts.THIS));
        for (Call c : calls) {
            for (Tup v : Tup.ordered(c.callee)) {
                if (v.is("g") && FORWARD.contains(v.str(2)) && c.args.size() > 1) {
                    for (long f : functions(c.function, loaded(c.function, v))) link(f, c.function, c.args.get(1));
                } else if ((v.is("f") || v.is("l")) && !c.args.isEmpty() && !c.args.get(0).isEmpty()) {
                    for (long f : functions(c.function, Set.of(v))) link(f, c.function, c.args.get(0));  // class 의 필드를 채우는 함수
                }
            }
        }
    }

    /** 값들이 this 라면 그 소유자들. 하나라도 this 가 아니면 빈 집합. */
    private Set<Tup> self(long fid, Set<Tup> vals) {
        Set<Tup> out = new HashSet<>();
        for (Tup v : vals) {
            Tup key = Tup.of(fid, v);
            if (!cache.containsKey(key)) cache.put(key, trace(key));
            Set<Tup> found = cache.get(key);
            if (found == null) return Set.of();
            out.addAll(found);
        }
        return out.size() <= MAX_SHARED ? out : Set.of();
    }

    /** (함수 id, 값) 이 this 면 그 소유자들, 아니거나 소유자가 MAX_SHARED 를 넘으면 null. */
    private Set<Tup> trace(Tup start) {
        Set<Tup> out = new HashSet<>(), seen = new HashSet<>(Set.of(start));
        boolean isThis = false;
        List<Tup> todo = new ArrayList<>(List.of(start));
        while (!todo.isEmpty()) {
            if (seen.size() > MAX_THIS) return null;
            Tup x = todo.remove(todo.size() - 1), v = x.tup(1);
            long f = x.num(0);
            Collection<Tup> after = List.of();
            if (v.equals(Facts.SELF)) {
                isThis = true;
                Set<Tup> of = owners.getOrDefault(f, Set.of());
                if (of.size() > MAX_SHARED) return null;
                out.addAll(of);
                if (out.size() > MAX_SHARED) return null;
                after = new ArrayList<>();
                for (Link l : links.getOrDefault(f, List.of())) for (Tup y : l.vals) after.add(Tup.of(l.function, y));
            } else if (v.is("l")) {
                after = stored(f, Set.of(v));
            } else if (v.is("r")) {
                Facts.Result r = facts.get(f).results.get(v.num(1));
                if (r != null && r.args().size() > 1) {
                    boolean made = r.args().get(1).contains(Facts.SELF)             // _this = _callSuper(this, C)
                        && owners.getOrDefault(f, Set.of()).contains(Tup.of("p", f));
                    boolean same = flow.functions(f, r.callee()).stream()
                        .anyMatch(g -> facts.containsKey(g) && facts.get(g).returns.contains(P1));
                    if (made || same) after = pairs(f, r.args().get(1));
                }
            }
            for (Tup y : after) if (seen.add(y)) todo.add(y);
        }
        return isThis ? out : null;
    }

    private static List<Tup> pairs(long fid, Set<Tup> vals) {
        List<Tup> out = new ArrayList<>();
        for (Tup v : vals) out.add(Tup.of(fid, v));
        return out;
    }

    /** this.이름 = 함수, _defineProperty(this, "이름", 함수) */
    private void findInstanceFields() {
        record Found(Set<Tup> owners, String name, Collection<Long> functions) { }
        List<Found> found = new ArrayList<>();
        for (long fid : new TreeSet<>(facts.keySet())) {
            Facts f = facts.get(fid);
            for (Facts.Result r : f.results.values()) {         // defineProperty(this, 이름 또는 심벌, {value: 함수})
                if (r.args().size() < 4 || !r.callee().contains(DEFINE)) continue;
                Set<Long> fids = new TreeSet<>();
                for (Tup t : flow.reach(fid, r.args().get(3))) if (t.is("o")) fids.addAll(fieldFunctions(t, "value"));
                if (fids.isEmpty() || fids.size() > MAX_OWNERS) continue;
                Set<String> names = new HashSet<>();
                for (Tup s : r.args().get(2)) if (known(s)) names.add(hf.string(s.num(1), ""));
                found.add(new Found(self(fid, r.args().get(1)), names.size() == 1 ? names.iterator().next() : null, fids));
            }
            List<Facts.Store> stores = new ArrayList<>(f.stores);
            stores.addAll(defined(f));
            for (Facts.Store s : stores) {
                if (s.base().stream().noneMatch(v -> v.is("P") || v.is("l") || v.is("r"))) continue;
                List<Long> fids = functions(fid, s.vals());
                Set<Tup> objects = instancesOf(fid, s.vals());
                if (!objects.isEmpty()) {
                    Set<Tup> holders = self(fid, s.base());
                    if (holders.isEmpty() && s.base().contains(Facts.SELF)) holders = Set.of(Tup.of("p", fid));
                    for (Tup o : holders) {
                        put(held, o, s.name(), objects);
                    }
                }
                if (fids.isEmpty()) continue;
                Set<Tup> to = self(fid, s.base());
                if (to.isEmpty() && s.base().contains(Facts.SELF)) to = Set.of(Tup.of("p", fid));
                found.add(new Found(to, s.name(), fids));
            }
        }
        for (Found x : found) for (Tup owner : x.owners) member(owner, x.name, x.functions);   // 이름을 모르면 null
        for (Tup owner : new ArrayList<>(members.keySet())) if (owner.is("p")) own(owner.num(1), owner);
        cache.clear();
    }

    // ---- 결과 ----
    private Set<Long> at(Tup owner, String name) {
        return members.getOrDefault(owner, Map.of()).getOrDefault(name, Set.of());
    }

    /** 다음 단계의 부모들. 지금까지 본 것과 합쳐 MAX_WALK 를 넘으면 더 보지 않는다. */
    private List<Tup> above(List<Tup> level, Set<Tup> seen) {
        int size = seen.size();
        for (Tup o : level) size += parents.getOrDefault(o, Set.of()).size();
        List<Tup> out = new ArrayList<>();
        if (size > MAX_WALK) return out;
        for (Tup o : level) for (Tup x : parents.getOrDefault(o, Set.of())) if (seen.add(x)) out.add(x);
        return out;
    }

    /** 소유자와 부모에서 가장 가까운 메서드들을 out 에 넣고, 찾느라 본 클래스 수를 돌려준다. */
    private int lookup(Tup owner, String name, Set<Long> out) {
        int looked = 0;
        Set<Tup> seen = new HashSet<>(Set.of(owner));
        for (List<Tup> level = List.of(owner); !level.isEmpty(); level = above(level, seen)) {
            looked += level.size();
            Set<Long> found = new HashSet<>();
            for (Tup o : level) found.addAll(at(o, name));
            if (!found.isEmpty()) {
                out.addAll(found);
                break;
            }
        }
        return looked;
    }

    /** 값들이 가리키는, new 로 만든 객체들. 따로 저장한 메서드가 없는 객체는 그 클래스로 나타낸다. */
    private Set<Tup> instancesOf(long fid, Set<Tup> vals) {
        Set<Tup> out = new HashSet<>();
        for (Tup t : flow.reach(fid, vals)) {
            if (t.is("p") || made.contains(t) && members.containsKey(t)) out.add(t);
            else if (made.contains(t)) out.addAll(parents.getOrDefault(t, Set.of()));
        }
        return out.size() <= MAX_OWNERS ? out : Set.of();
    }

    /** 값들이 가리키는 객체들. 변수나 모듈에 든 것과, this.이름 이나 (new C()).이름 에 담아 둔 것. */
    private Set<Tup> instances(long fid, Set<Tup> vals) {
        Set<Tup> out = new HashSet<>(instancesOf(fid, vals));
        int looked = 0;
        for (Tup v : vals) {
            if (!v.is("g")) continue;
            Set<Tup> base = loaded(fid, v), holders = self(fid, base);
            for (Tup owner : holders.isEmpty() ? instancesOf(fid, base) : holders) {
                if (!holders.isEmpty()) {                       // 자식 클래스에서 다른 객체를 담았을 수 있다
                    Set<Tup> more = overrides(held, heldBelow, owner, v.str(2));
                    if (more == null) return Set.of();
                    out.addAll(more);
                }
                Set<Tup> seen = new HashSet<>(Set.of(owner)), found = new HashSet<>();
                for (List<Tup> level = List.of(owner); !level.isEmpty() && found.isEmpty(); level = above(level, seen)) {
                    looked += level.size();
                    if (looked > MAX_WALK) return Set.of();
                    for (Tup o : level) found.addAll(held.getOrDefault(o, Map.of()).getOrDefault(v.str(2), Set.of()));
                }
                out.addAll(found);
            }
        }
        return out.size() <= MAX_OWNERS ? out : Set.of();
    }

    /**
     * 자식 클래스에서 다시 정의한 것들 (table: 메서드면 members, 담아 둔 객체면 held). 살펴볼 것이 너무 많으면 null.
     * 한도를 넘는 것은 어차피 쓰지 않으므로 MAX_METHODS 를 넘을 때까지만 모은다.
     */
    private <T> Set<T> overrides(Map<Tup, Map<String, Set<T>>> table, Below<T> below, Tup owner, String name) {
        if (!below.found.containsKey(name)) {               // 이름마다 한 번, 정의한 클래스에서 부모 쪽으로 올라가며 모은다
            Map<Tup, Set<T>> out = new HashMap<>();
            below.found.put(name, out);
            for (Tup definer : below.definers.getOrDefault(name, List.of())) {
                Set<T> found = table.get(definer).get(name);
                Set<Tup> seen = new HashSet<>(Set.of(definer));
                for (List<Tup> level = above(List.of(definer), seen); !level.isEmpty(); level = above(level, seen)) {
                    room -= level.size();
                    if (room < 0) {
                        room = 0;
                        below.found.put(name, null);
                        return null;
                    }
                    for (Tup o : level) {
                        Set<T> old = out.get(o);
                        if (old == null) {
                            out.put(o, found);              // 정의한 곳의 집합을 함께 쓴다. 고치지 않는다
                        } else if (old.size() <= MAX_METHODS) {
                            Set<T> all = new HashSet<>(old);
                            all.addAll(found);
                            out.put(o, all);
                        }
                    }
                }
            }
        }
        Map<Tup, Set<T>> out = below.found.get(name);
        return out == null ? null : out.getOrDefault(owner, Set.of());
    }

    /** this.이름() 이나 (new C()).이름() 이 부르는 함수 id 의 집합. 모르면 빈 집합. */
    Set<Long> targets(long fid, Set<Tup> vals) {
        Set<Long> out = new TreeSet<>(), all = new TreeSet<>();
        int looked = 0;
        for (Tup x : vals) {
            Tup v = x;
            if (v.is("g") && (v.str(2).equals("call") || v.str(2).equals("apply"))) {   // this.이름.call(...)
                Set<Tup> inner = loaded(fid, v);
                if (inner.size() == 1) v = inner.iterator().next();
            }
            if (!v.is("g")) return Set.of();
            Set<Tup> base = loaded(fid, v), to = self(fid, base);
            boolean isThis = !to.isEmpty();
            if (!isThis) to = instances(fid, base);
            if (to.isEmpty()) return Set.of();
            for (Tup owner : to) {
                looked += lookup(owner, v.str(2), out);
                if (looked > MAX_WALK) return Set.of();
                if (!isThis) continue;                      // new C() 는 C 그 자체라 자식 클래스는 볼 필요가 없다
                Set<Long> more = overrides(members, methodsBelow, owner, v.str(2));
                if (more == null) return Set.of();
                all.addAll(more);
            }
        }
        if (out.size() > MAX_METHODS) return Set.of();
        all.addAll(out);
        return all.size() <= MAX_METHODS ? all : out;
    }

    /** async 와 제너레이터의 본문처럼 이름을 잃은 함수의 라벨을 겉 함수의 이름으로 바꾼다. */
    void nameAsync(List<Analysis.Meta> metas) {
        Map<Long, String> names = new TreeMap<>();              // 제너레이터를 만드는 함수 id -> 원래 이름
        for (long g : new TreeSet<>(bodies.values())) {
            String name = "";
            if (asyncs.containsKey(g)) {
                List<Long> all = outer.getOrDefault(g, List.of());
                List<Long> others = all.stream().filter(w -> w != asyncs.get(g).function).toList();
                for (long w : others.isEmpty() ? all : others) if (name.isEmpty()) name = ownName(metas.get((int) w).label);
                if (name.isEmpty()) name = props.getOrDefault(g, "");
            }
            names.put(g, name.isEmpty() ? ownName(metas.get((int) g).label) : name);
        }
        names.forEach((g, name) -> {
            String label = metas.get(g.intValue()).label;
            if (!name.isEmpty() && (asyncs.containsKey(g) && !ownName(label).equals(label) || label.isEmpty())) {
                metas.get(g.intValue()).label = name + "_generator";
            }
        });
        bodies.forEach((body, g) -> {
            String label = metas.get(body.intValue()).label, own = ownName(label), name = names.get(g);
            if (!label.isEmpty() && own.equals(label) && !label.equals(name)) return;
            metas.get(body.intValue()).label = (!name.isEmpty() ? name : !own.isEmpty() ? own
                : asyncs.containsKey(g) ? "async" : "generator") + "_body";
        });
    }
}
