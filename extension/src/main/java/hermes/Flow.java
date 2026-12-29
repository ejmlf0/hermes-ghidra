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
import java.util.function.Consumer;

import hermes.HbcFile.Func;
import hermes.HbcFile.Insn;
import hermes.HbcFile.Lit;

/**
 * 객체 속성·모듈·호출 결과를 지나 함수가 어디까지 전달되는지 추적한다. flow.py 를 옮긴 것이고,
 * 노드와 대상의 종류는 그 머리말에 있다. 대상을 넣는 순서까지 같아야 결과(이름, 내보낸 이름 순서)가 같다.
 */
final class Flow {
    /** React Native 모듈: factory 함수 id, 의존 모듈 id 들 (모르면 null) */
    record Module(long function, List<Long> deps) { }
    record Field(Tup holder, Object name, List<Long> functions) { }
    private record Later(Consumer<Tup> action, Tup target) { }

    private static final Map<Long, String> MODULE_PARAMS =
        Map.of(2L, "req", 3L, "rdef", 4L, "rall", 5L, "module", 6L, "X", 7L, "deps");
    private static final int MODULE_PARAM_COUNT = 8;        // this 와 위 인자 7개
    private static final Set<String> NATIVE_TABLES = Set.of("NativeModules", "nativeModuleProxy");
    private static final Set<String> HOLDERS = Set.of("f", "o", "p", "X", "module");     // 속성을 저장할 수 있는 대상
    /** 값 하나가 가질 수 있는 대상 수. 넘는 것은 버린다 (큰 라이브러리의 공용 함수에서 몇백 개씩 모인다) */
    private static final int MAX_TARGETS = 100;
    /** 값을 따라가며 겹쳐 들어가는 단계. 넘으면 남은 일을 미뤄 두고 밖에서 이어 한다. 파이썬의 flow.MAX_NESTED 와 같아야 한다 */
    private static final int MAX_NESTED = 10000;
    private static final int MAX_DEPENDENCIES = 10000;      // 손상된 번들의 터무니없는 번호를 막는다
    private static final int MAX_NAME_DEPTH = 6;            // 호출 이름을 만들 때 거슬러 올라가는 단계
    private static final int MAX_NAME_LEN = 120;
    private static final Tup P1 = Tup.of("P", 1);

    private final HbcFile hf;
    private final Map<Long, Facts> facts;
    private final Resolver res;
    private final Map<Long, Module> modules;
    final Map<Long, List<Long>> moduleIds = new HashMap<>();        // factory 함수 id -> 모듈 id 들
    private final Set<Long> esModules = new HashSet<>(), registries = new HashSet<>(), interop = new HashSet<>();
    /** 함수 id -> {그 자리에서 바로 부른 함수 id, 오프셋}  (function (x) {...})(y) */
    private final Map<Long, List<long[]>> callsOf = new HashMap<>();
    private final Set<Long> once = new HashSet<>();
    private final Map<Tup, Set<Object>> written = new HashMap<>();  // 대상 -> 저장된 속성 이름들
    final Set<Long> reexports = new TreeSet<>();                    // export * from 이 있는 모듈 id
    final Map<Tup, Set<Tup>> targets = new LinkedHashMap<>();       // 노드 -> 대상들 (넣은 순서를 지킨다)
    private final Map<Tup, Set<Tup>> next = new HashMap<>();
    private final Map<Tup, List<Consumer<Tup>>> watch = new HashMap<>();
    private final List<Tup[]> queue = new ArrayList<>();
    private final List<Later> later = new ArrayList<>();            // 너무 깊어 미뤄 둔 일
    private int nested;                                             // 지금 겹친 단계
    private final Set<Tup> seen = new HashSet<>();
    private final Map<Long, List<Tup>> results = new HashMap<>();   // 함수 id -> 돌려주는 값들

    /** __d(factory, id, deps) 호출을 찾는다. */
    static Map<Long, Module> findModules(Map<Long, Facts> facts, Map<Long, Func> functions) {
        Map<Long, Module> modules = new TreeMap<>();
        for (long fid : new TreeSet<>(facts.keySet())) {
            Facts f = facts.get(fid);
            for (long off : new TreeSet<>(f.results.keySet())) {
                Facts.Result r = f.results.get(off);
                if (r.args().size() < 3 || !calls(r.callee(), "__d")) continue;
                List<Long> factory = pick(r.args().get(1), "f"), number = pick(r.args().get(2), "n");
                if (factory.size() != 1 || number.size() != 1) continue;
                Func fn = functions.get(factory.get(0));
                if (fn == null || fn.paramCount != MODULE_PARAM_COUNT) continue;
                modules.putIfAbsent(number.get(0), new Module(factory.get(0),
                    dependencies(f, r.args().size() > 3 ? r.args().get(3) : Set.of())));
            }
        }
        return modules;
    }

    /**
     * __d 의 의존 모듈 목록. 최근 Metro 는 가져오는 것이 없으면 빼거나 null 을 넣고,
     * import() 를 쓰는 개발용 번들에서는 {0: id, 1: id, paths: {...}} 모양으로 넣는다.
     */
    private static List<Long> dependencies(Facts f, Set<Tup> vals) {
        List<Long> items = new ArrayList<>();
        if (vals.size() != 1) return items;
        Tup v = vals.iterator().next();
        if (v.is("a")) {
            for (Lit x : f.arrays.getOrDefault(v.num(1), List.of())) items.add(integer(x));
        } else if (v.is("o")) {
            TreeMap<Long, Lit> fields = new TreeMap<>();
            f.objects.getOrDefault(v.num(1), Map.of()).forEach((key, x) -> {
                if (key instanceof Tup k && k.is("n") && k.at(1) instanceof Long n && n >= 0 && n < MAX_DEPENDENCIES) fields.put(n, x);
            });
            for (long i = 0; !fields.isEmpty() && i <= fields.lastKey(); i++) items.add(fields.containsKey(i) ? integer(fields.get(i)) : null);
        }
        return items;
    }

    private static Long integer(Lit x) {
        if (x.kind() != 'n') return null;
        if (x.value() instanceof Long n) return n;
        double d = (Double) x.value();
        return d == Math.rint(d) && !Double.isInfinite(d) ? (Long) (long) d : null;
    }

    private static boolean calls(Set<Tup> callee, String suffix) {
        return callee.stream().anyMatch(v -> v.is("g") && v.str(2).endsWith(suffix));
    }

    private static List<Long> pick(Set<Tup> vals, String kind) {
        List<Long> out = new ArrayList<>();
        for (Tup v : vals) if (v.is(kind)) out.add(v.num(1));
        return out;
    }

    /** 앱을 시작하는 모듈 id. 번들 끝의 마지막 __r(id) 이다. 없으면 아무도 가져오지 않는 첫 모듈. */
    static Long findEntry(Map<Long, Facts> facts, Map<Long, Module> modules) {
        Long entry = null;
        if (facts.containsKey(0L)) {
            Facts f = facts.get(0L);
            for (long off : new TreeSet<>(f.results.keySet())) {
                Facts.Result r = f.results.get(off);
                if (r.args().size() < 2 || !calls(r.callee(), "__r")) continue;
                for (Tup v : Tup.ordered(r.args().get(1))) {
                    if (v.is("n") && modules.containsKey(v.num(1))) {
                        entry = v.num(1);
                        break;
                    }
                }
            }
        }
        if (entry != null) return entry;
        Set<Long> used = new HashSet<>();
        for (Module m : modules.values()) used.addAll(m.deps);
        for (Long m : modules.keySet()) if (!used.contains(m)) return m;
        return null;
    }

    Flow(HbcFile hf, Map<Long, Facts> facts, Resolver resolver, Map<Long, Module> modules) {
        this.hf = hf;
        this.facts = facts;
        this.res = resolver;
        this.modules = modules;
        modules.forEach((m, x) -> {
            moduleIds.computeIfAbsent(x.function, k -> new ArrayList<>()).add(m);
            Facts f = facts.get(x.function);
            if (f == null) return;
            if (f.esModule) esModules.add(m);
            if (f.stores.stream().anyMatch(s -> s.name().equals("getEnforcing"))) registries.add(m);   // TurboModuleRegistry
        });
        for (long fid : new TreeSet<>(facts.keySet())) {
            facts.get(fid).results.forEach((off, r) -> {
                for (Tup v : r.callee()) {
                    if (v.is("f")) callsOf.computeIfAbsent(v.num(1), k -> new ArrayList<>()).add(new long[] {fid, off});
                }
            });
        }
        findOnce();
        facts.forEach((fid, f) -> { if (isInterop(f)) interop.add(fid); });
        for (long fid : new TreeSet<>(facts.keySet())) {
            Facts f = facts.get(fid);
            for (Facts.Store s : f.stores) {
                store(fid, s);
                for (Tup v : Tup.ordered(s.vals())) value(fid, v);  // 어느 객체인지 몰라도 저장된 함수에는 이름이 생긴다
            }
            for (Facts.Store s : f.getters) storeGetter(fid, s);
            f.objects.forEach((off, fields) -> fields.forEach((name, x) -> {
                if (x.kind() == 's') add(field(Tup.of("o", fid, off), name), Tup.of("s", x.value()));
            }));
            for (long off : f.results.keySet()) value(fid, Tup.of("r", off));   // 결과를 쓰지 않는 호출도 효과가 있다
            for (Facts.Call c : f.calls) for (Tup v : Tup.ordered(c.vals())) value(fid, v);
        }
        run();
    }

    private void run() {
        while (!queue.isEmpty() || !later.isEmpty()) {
            if (queue.isEmpty()) {
                Later l = later.remove(later.size() - 1);
                l.action().accept(l.target());
                continue;
            }
            Tup[] x = queue.remove(queue.size() - 1);
            for (Tup dst : copy(next.get(x[0]))) add(dst, x[1]);
            for (Consumer<Tup> action : copy(watch.get(x[0]))) action.accept(x[1]);
        }
    }

    private static <T> List<T> copy(Collection<T> c) { return c == null ? List.of() : new ArrayList<>(c); }

    /** 인자를 그대로, 또는 {default: 인자} 로 감싸 돌려주는 함수인가 (_interopRequireDefault/Wildcard). */
    private static boolean isInterop(Facts f) {
        return f.returns.contains(P1) && f.stores.stream().anyMatch(s -> s.name().equals("default")
            && s.vals().contains(P1) && s.base().stream().anyMatch(f.returns::contains));
    }

    // ---- 전파 ----
    private void add(Tup node, Tup target) {
        Set<Tup> now = targets.computeIfAbsent(node, k -> new LinkedHashSet<>());
        if (now.size() < MAX_TARGETS && now.add(target)) queue.add(new Tup[] {node, target});
    }

    /** src 의 대상을 모두 dst 로 보낸다. */
    private void edge(Tup src, Tup dst) {
        if (next.computeIfAbsent(src, k -> new LinkedHashSet<>()).add(dst)) {
            for (Tup t : copy(targets.get(src))) add(dst, t);
        }
    }

    /** node 에 대상이 생길 때마다 action 을 부른다. */
    private void on(Tup node, Consumer<Tup> action) {
        watch.computeIfAbsent(node, k -> new ArrayList<>()).add(action);
        List<Tup> found = copy(targets.get(node));
        if (found.isEmpty()) return;
        if (nested >= MAX_NESTED) {             // 다음 함수의 결과를 돌려주는 함수가 수만 개 이어지면 스택이 모자란다
            for (int i = found.size() - 1; i >= 0; i--) later.add(new Later(action, found.get(i)));
            return;
        }
        nested++;
        for (Tup t : found) action.accept(t);
        nested--;
    }

    private Collection<Tup> found(Tup node) { return targets.getOrDefault(node, Set.of()); }

    // ---- 노드 ----
    private Tup field(Tup holder, Object name) {
        Tup node = Tup.of("field", holder, name);
        if (holder.is("module") && "exports".equals(name) && seen.add(node)) add(node, Tup.of("X", holder.at(1)));
        return node;
    }

    /** require(moduleId) 의 결과 */
    private Tup exportsOf(long moduleId) { return field(Tup.of("module", moduleId), "exports"); }

    private Tup slot(Tup site, Object slot) {
        Tup node = Tup.of("slot", site, slot);
        if (seen.add(node)) {
            for (Tup x : Tup.ordered(res.slots.getOrDefault(Tup.of(site, slot), Set.of()))) {
                edge(value(x.num(0), x.tup(1)), node);
            }
        }
        return node;
    }

    /** 함수 fid 안의 레지스터 값 v 의 노드 */
    private Tup value(long fid, Tup v) {
        Tup node = Tup.of("value", fid, v);
        if (!seen.add(node)) return node;
        Facts f = facts.get(fid);
        switch (v.kind()) {
            case "f": case "p": case "n": case "s": case "b":
                add(node, v);
                break;
            case "o":
                add(node, Tup.of("o", fid, v.at(1)));
                break;
            case "c":
                for (Tup c : Tup.ordered(f.built.getOrDefault(v.num(1), Set.of()))) on(value(fid, c), t -> constructed(t, node));
                break;
            case "P":
                String param = MODULE_PARAMS.get(v.num(1));
                if (param != null) for (long m : moduleIds.getOrDefault(fid, List.of())) add(node, Tup.of(param, m));
                if (v.num(1) > 0 && !moduleIds.containsKey(fid)) {
                    for (long[] c : callsOf.getOrDefault(fid, List.of())) edge(arg(c[0], c[1], v.num(1)), node);
                }
                break;
            case "l":
                List<Tup> sites = new ArrayList<>(res.env(fid, v.tup(1)));
                sites.sort((a, b) -> a.num(0) != b.num(0) ? Long.compare(a.num(0), b.num(0)) : Long.compare(a.num(1), b.num(1)));
                for (Tup site : sites) edge(slot(site, v.at(2)), node);
                break;
            case "g":
                for (Tup b : Tup.ordered(f.loads.getOrDefault(v.num(1), Set.of()))) {
                    on(value(fid, b), t -> read(t, v.str(2), node));
                    if (b.is("g") && NATIVE_TABLES.contains(b.str(2))) add(node, Tup.of("nat", v.at(2)));
                }
                break;
            case "i":
                for (Tup b : Tup.ordered(f.loads.getOrDefault(v.num(1), Set.of()))) {
                    on(value(fid, b), t -> index(t, v.num(2), node));
                }
                break;
            case "r":
                Facts.Result r = f.results.get(v.num(1));
                if (r == null) break;
                for (Tup c : Tup.ordered(r.callee())) {
                    on(value(fid, c), t -> call(t, fid, v.num(1), node));
                    if (c.is("g") && (c.str(2).equals("get") || c.str(2).equals("getEnforcing"))) {
                        nativeLookup(fid, c, v.num(1), node);
                    }
                }
                break;
            default:
        }
        return node;
    }

    /** fid 의 off 에 있는 호출의 i번째 인자 (0 = this) */
    private Tup arg(long fid, long off, long i) {
        Tup node = Tup.of("arg", fid, off, i);
        List<Set<Tup>> args = facts.get(fid).results.get(off).args();
        if (i < args.size() && seen.add(node)) {
            for (Tup v : Tup.ordered(args.get((int) i))) edge(value(fid, v), node);
        }
        return node;
    }

    // ---- 명령의 의미 ----
    private boolean isString(Tup s) { return s.is("s") && s.num(1) < hf.strings.size(); }

    /** TurboModuleRegistry.get("이름") 의 결과는 네이티브 모듈이다. */
    private void nativeLookup(long fid, Tup callee, long off, Tup dst) {
        Consumer<Tup> named = s -> { if (isString(s)) add(dst, Tup.of("nat", hf.string(s.num(1), ""))); };
        for (Tup b : Tup.ordered(facts.get(fid).loads.getOrDefault(callee.num(1), Set.of()))) {
            if (b.is("g") && b.str(2).equals("TurboModuleRegistry")) on(arg(fid, off, 1), named);
            on(value(fid, b), t -> {
                if (t.is("X") && registries.contains(t.num(1)) && seen.add(Tup.of("registry", dst))) {
                    on(arg(fid, off, 1), named);
                }
            });
        }
    }

    private Tup write(Tup holder, Object name) {
        written.computeIfAbsent(holder, k -> new LinkedHashSet<>()).add(name);
        return field(holder, name);
    }

    /** 만든 자리에서 한 번 부르고 다른 데로 넘기지 않는 함수들. (function (부모) {...})(Base) 의 인자는 하나로 정해져 있다. */
    private void findOnce() {
        Set<Long> passed = new HashSet<>();
        Consumer<Set<Tup>> pass = vals -> { for (Tup v : vals) if (v.is("f")) passed.add(v.num(1)); };
        for (Facts f : facts.values()) {
            f.slotStores.forEach(x -> pass.accept(x.vals()));
            f.stores.forEach(x -> pass.accept(x.vals()));
            f.getters.forEach(x -> pass.accept(x.vals()));
            f.setters.forEach(x -> pass.accept(x.vals()));
            f.elements.forEach(x -> pass.accept(x.vals()));
            f.results.values().forEach(r -> r.args().forEach(pass));
            pass.accept(f.returns);
            f.built.values().forEach(pass);
        }
        callsOf.forEach((fid, calls) -> { if (calls.size() == 1 && !passed.contains(fid)) once.add(fid); });
    }

    /** 부르는 쪽이 준 인자에서 온 값이라 부를 때마다 다른가. */
    private boolean varies(long fid, Tup v) {
        List<Tup> todo = new ArrayList<>(List.of(Tup.of(fid, v)));
        Set<Tup> found = new HashSet<>(todo);
        while (!todo.isEmpty()) {
            Tup at = todo.remove(todo.size() - 1), x = at.tup(1);
            long f = at.num(0);
            Collection<Tup> after = new ArrayList<>();
            if (x.is("P") && x.num(1) > 0 && !moduleIds.containsKey(f)) {
                if (!once.contains(f)) return true;
                long[] call = callsOf.get(f).get(0);
                List<Set<Tup>> args = facts.get(call[0]).results.get(call[1]).args();
                if (x.num(1) < args.size()) for (Tup y : args.get((int) x.num(1))) after.add(Tup.of(call[0], y));
                if (after.size() > 1) return true;                  // 반복문에서 부르면 부를 때마다 다를 수 있다
            } else if (x.is("g")) {
                for (Tup y : facts.get(f).loads.getOrDefault(x.num(1), Set.of())) after.add(Tup.of(f, y));
            } else if (x.is("l")) {
                after = stored(f, x);
            }
            if (found.size() + after.size() > MAX_TARGETS) return true;     // 너무 많으면 하나로 정해지지 않은 것으로 본다
            for (Tup y : after) if (found.add(y)) todo.add(y);
        }
        return false;
    }

    /** Object.create(부모) 의 부모가 이 자리에서 정해지는가. 인자로 받은 부모면 부를 때마다 다르다. */
    boolean creates(long fid, long off) {
        List<Set<Tup>> args = facts.get(fid).results.get(off).args();
        return args.size() > 1 && args.get(1).stream().noneMatch(v -> varies(fid, v));
    }

    /** fid 가 돌려주는 값들. MAX_TARGETS 개를 넘으면 모르는 것으로 본다. */
    private Collection<Tup> returns(long fid) {
        Set<Tup> all = facts.get(fid).returns;
        return all.size() > MAX_TARGETS ? List.of() : results.computeIfAbsent(fid, k -> new ArrayList<>(Tup.ordered(all)));
    }

    private void store(long fid, Facts.Store s) {
        // 상속 도우미의 자식.prototype = new T() 는 부르는 클래스마다 다른 객체다. 하나로 보면 남의 메서드가 섞인다
        boolean shared = s.name().equals("prototype") && s.base().stream().anyMatch(b -> (b.is("P") || b.is("l")) && varies(fid, b));
        for (Tup b : Tup.ordered(s.base())) {
            on(value(fid, b), t -> {
                if (!HOLDERS.contains(t.kind())) return;
                write(t, s.name());
                for (Tup v : Tup.ordered(s.vals())) {
                    if (!shared || !v.is("o") && !v.is("c") && !v.is("r")) edge(value(fid, v), field(t, s.name()));
                }
            });
        }
    }

    /** {get 이름() {...}}: 속성에는 getter 가 돌려주는 값이 들어 있는 것으로 본다. */
    private void storeGetter(long fid, Facts.Store s) {
        for (Tup b : Tup.ordered(s.base())) {
            on(value(fid, b), t -> {
                if (!HOLDERS.contains(t.kind())) return;
                for (Tup v : Tup.ordered(s.vals())) on(value(fid, v), g -> returned(g, write(t, s.name())));
            });
        }
    }

    /** 인자 없이 부른 g 의 결과를 dst 로 보낸다. */
    private void returned(Tup g, Tup dst) {
        if (g.is("f") && facts.containsKey(g.num(1))) {
            for (Tup v : returns(g.num(1))) edge(value(g.num(1), v), dst);
        }
    }

    /** t.name 의 대상을 dst 로 보낸다. */
    private void read(Tup t, String name, Tup dst) {
        if (!seen.add(Tup.of("read", t, name, dst))) return;
        if (HOLDERS.contains(t.kind())) {
            edge(field(t, name), dst);
            if (t.is("f") && (name.equals("call") || name.equals("apply") || name.equals("bind"))) {
                add(dst, Tup.of(name, t.at(1)));
            } else if (t.is("f") && name.equals("prototype")) {
                add(dst, Tup.of("p", t.at(1)));
            }
        } else if (t.is("w")) {
            on(t.tup(1), m -> {
                boolean es = m.is("X") && esModules.contains(m.num(1));
                if (!name.equals("default") || !m.is("X") || es) read(m, name, dst);
                if (name.equals("default") && !es) add(dst, m);
            });
        }
    }

    private void index(Tup t, long k, Tup dst) {
        if (!t.is("deps")) return;
        List<Long> deps = modules.get(t.num(1)).deps;
        if (k >= 0 && k < deps.size() && deps.get((int) k) != null) add(dst, Tup.of("n", deps.get((int) k)));
    }

    /** 대상 t 를 부른 결과를 dst 로 보낸다. */
    private void call(Tup t, long fid, long off, Tup dst) {
        if (!seen.add(Tup.of("call", t, dst))) return;
        String kind = t.kind();
        switch (kind) {
            case "req": case "rdef": case "rall":
                on(arg(fid, off, 1), m -> {
                    if (!m.is("n") || !modules.containsKey(m.num(1))) return;
                    if (kind.equals("rdef")) {
                        read(Tup.of("w", exportsOf(m.num(1))), "default", dst);
                    } else {
                        edge(exportsOf(m.num(1)), dst);
                        if (kind.equals("rall")) add(dst, Tup.of("w", exportsOf(m.num(1))));
                    }
                });
                break;
            case "f": case "call": case "apply":
                Facts f = facts.get(t.num(1));
                if (f == null) break;
                for (Tup v : returns(t.num(1))) {
                    if (!v.is("P")) edge(value(t.num(1), v), dst);
                    else if (!kind.equals("apply")) edge(arg(fid, off, v.num(1) + (kind.equals("call") ? 1 : 0)), dst);
                }
                if (kind.equals("f") && interop.contains(t.num(1))) add(dst, Tup.of("w", arg(fid, off, 1)));
                break;
            case "bind":
                add(dst, Tup.of("f", t.at(1)));
                break;
            case "b":
                if (t.str(1).equals("Object.defineProperty")) {
                    defineProperty(fid, off);
                    edge(arg(fid, off, 1), dst);
                } else if (t.str(1).equals("Object.create") && creates(fid, off)) {
                    add(dst, Tup.of("o", fid, off));
                }
                break;
            default:
        }
    }

    /** new 로 부른 대상 t 가 this 대신 돌려주는 값을 dst 로 보낸다. */
    private void constructed(Tup t, Tup dst) {
        if (!t.is("f") || !facts.containsKey(t.num(1)) || !seen.add(Tup.of("new", t, dst))) return;
        for (Tup v : returns(t.num(1))) if (!v.is("P")) edge(value(t.num(1), v), dst);
    }

    /** Object.defineProperty(대상, 이름, {value} 또는 {get}) */
    private void defineProperty(long fid, long off) {
        Tup content = Tup.of("content", fid, off);
        List<Set<Tup>> args = facts.get(fid).results.get(off).args();
        boolean byParam = args.size() > 2 && args.get(2).contains(P1);
        on(arg(fid, off, 3), d -> {
            if (d.is("o")) {
                edge(field(d, "value"), content);
                on(field(d, "get"), g -> returned(g, content));
            }
        });
        on(arg(fid, off, 1), t -> {
            // Object.keys(m).forEach(function (key) { defineProperty(exports, key, ...) })
            if (t.is("X") && byParam && !moduleIds.containsKey(fid)) reexports.add(t.num(1));
            if (HOLDERS.contains(t.kind())) {
                on(arg(fid, off, 2), s -> { if (isString(s)) edge(content, write(t, hf.string(s.num(1), ""))); });
            }
        });
    }

    // ---- 결과 ----
    /** 값이 가리키는 대상들 */
    Collection<Tup> of(long fid, Tup v) { return found(Tup.of("value", fid, v)); }

    /** 값들이 가리키는 함수 id 의 집합. f.call 과 f.apply 는 f 를 부르는 것으로 본다. */
    Set<Long> functions(long fid, Set<Tup> vals) {
        Set<Long> out = new TreeSet<>();
        for (Tup v : vals) {
            for (Tup t : of(fid, v)) if (t.is("f") || t.is("call") || t.is("apply")) out.add(t.num(1));
        }
        return out;
    }

    /** 값들이 가리키는 대상들. 아직 따라가지 않은 값은 지금 따라간다. */
    List<Tup> reach(long fid, Collection<Tup> vals) {
        List<Tup> nodes = new ArrayList<>();
        for (Tup v : Tup.ordered(vals)) nodes.add(value(fid, v));
        run();
        Set<Tup> out = new LinkedHashSet<>();
        for (Tup node : nodes) out.addAll(found(node));
        return new ArrayList<>(out);
    }

    /** require 계열 호출이 가져오는 모듈 id 의 집합 */
    Set<Long> required(long fid, Insn ins, Set<Tup> vals) {
        Set<Long> out = new TreeSet<>();
        if (vals.stream().flatMap(v -> of(fid, v).stream()).anyMatch(t -> t.is("req") || t.is("rdef") || t.is("rall"))) {
            for (Tup t : found(Tup.of("arg", fid, ins.offset, 1))) {
                if (t.is("n") && modules.containsKey(t.num(1))) out.add(t.num(1));
            }
        }
        return out;
    }

    /** 함수가 저장된 속성들 */
    List<Field> fields() {
        List<Field> out = new ArrayList<>();
        targets.forEach((node, found) -> {
            if (!node.is("field")) return;
            List<Long> fids = new ArrayList<>();
            for (Tup t : found) if (t.is("f")) fids.add(t.num(1));
            if (!fids.isEmpty()) out.add(new Field(node.tup(1), node.at(2), fids));
        });
        return out;
    }

    /** 모듈이 내보낸 이름들 */
    List<String> exports(long m) {
        Set<Object> names = new LinkedHashSet<>(written.getOrDefault(Tup.of("X", m), Set.of()));
        for (Tup t : copy(found(exportsOf(m)))) {
            names.addAll(written.getOrDefault(t, Set.of()));
            if (t.is("o") && facts.containsKey(t.num(1))) {
                for (Object n : facts.get(t.num(1)).objects.getOrDefault(t.num(2), Map.of()).keySet()) {
                    if (n instanceof String) names.add(n);
                }
            }
        }
        names.remove("__esModule");
        return names.stream().map(String.class::cast).toList();
    }

    /** module.exports = f, f.default = f 모양의 모듈들 (@babel/runtime/helpers) */
    Set<Long> babelHelpers() {
        Set<Long> out = new HashSet<>();
        for (long m : modules.keySet()) {
            for (Tup t : found(exportsOf(m))) {
                if (t.is("f") && written.getOrDefault(t, Set.of()).containsAll(Set.of("default", "__esModule"))) out.add(m);
            }
        }
        return out;
    }

    /** 함수 id -> 그 함수가 꺼내 쓰는 네이티브 모듈 이름들 */
    Map<Long, Set<String>> nativeUsers() {
        Map<Long, Set<String>> users = new HashMap<>();
        targets.forEach((node, found) -> {
            if (!node.is("value") || !node.tup(2).is("g") && !node.tup(2).is("r")) return;
            for (Tup t : found) {
                if (t.is("nat")) users.computeIfAbsent(node.num(1), k -> new LinkedHashSet<>()).add(t.str(1));
            }
        });
        return users;
    }

    /** 부르는 대상을 코드처럼 쓴 이름 (JSON.stringify, NativeModules.FileCheck.exists). 알 수 없으면 null. */
    String callName(long fid, Set<Tup> vals) {
        String text = describe(fid, vals, MAX_NAME_DEPTH);
        if (text.isEmpty() || text.startsWith("?") && text.indexOf('.') < 0) return null;
        return (Py.len(text) <= MAX_NAME_LEN ? text : "..." + Py.tail(text, MAX_NAME_LEN)).replace("*/", "* /");
    }

    /** 값들을 가리키는 이름. 갈래마다 다르거나 모르면 "?". */
    private String describe(long fid, Collection<Tup> vals, int depth) {
        if (depth == 0 || vals.isEmpty()) return "?";
        return common(vals, v -> describeOne(fid, v, depth));
    }

    /** 이름이 모두 같으면 그 이름, 아니면 "?". 값이 수천 개일 수 있어 답이 정해지면 나머지는 보지 않는다. */
    private static String common(Collection<Tup> vals, java.util.function.Function<Tup, String> describe) {
        String found = null;
        for (Tup v : vals) {
            String name = describe.apply(v);
            if (name.equals("?") || found != null && !found.equals(name)) return "?";
            found = name;
        }
        return found == null ? "?" : found;
    }

    /** 바깥 함수에서 저장한 값의 이름. 바깥 함수의 this 와 arg1 은 이 함수의 것이 아니므로 "?" 로 바꾼다. */
    private String describeOuter(long fid, long owner, Tup v, int depth) {
        String text = describeOne(owner, v, depth);
        int dot = text.indexOf('.');
        String root = dot < 0 ? text : text.substring(0, dot);
        if (owner != fid && (root.equals("this") || root.length() > 3 && root.startsWith("arg")
                && root.substring(3).codePoints().allMatch(Py::digit))) {
            return "?" + text.substring(root.length());
        }
        return text;
    }

    /** 환경 슬롯 값 v 에 저장되는 (저장한 함수 id, 값) 들. */
    private Set<Tup> stored(long fid, Tup v) {
        Collection<Tup> sites = res.env(fid, v.tup(1));
        if (sites.size() == 1) {                    // 수천 개인 슬롯이 있어 복사하지 않는다
            return res.slots.getOrDefault(Tup.of(sites.iterator().next(), v.at(2)), Set.of());
        }
        Set<Tup> out = new HashSet<>();
        for (Tup site : sites) out.addAll(res.slots.getOrDefault(Tup.of(site, v.at(2)), Set.of()));
        return out;
    }

    private String describeOne(long fid, Tup v, int depth) {
        Facts f = facts.get(fid);
        String kind = v.kind();
        Set<Tup> stored = kind.equals("l") ? stored(fid, v) : Set.of();
        if (kind.equals("g") || kind.equals("l") || kind.equals("r")) {     // 무엇인지 알면 꺼낸 과정 대신 그 이름을 쓴다
            List<Tup> known = new ArrayList<>(of(fid, v));
            Set<String> natives = new HashSet<>();
            for (Tup t : known) if (t.is("nat")) natives.add(t.str(1));
            if (!natives.isEmpty() && stored.size() < 2) {      // 여러 값이 들어가는 변수는 아래에서 값마다 견준다
                return natives.size() == 1 ? "NativeModules." + natives.iterator().next() : "?";
            }
            for (Tup t : copy(known)) if (t.is("w")) known.addAll(found(t.tup(1)));
            Set<Long> mods = new HashSet<>();
            for (Tup t : known) if (t.is("X")) mods.add(t.num(1));
            if (!kind.equals("g") && mods.size() == 1) return "module_" + mods.iterator().next();
        }
        switch (kind) {
            case "b":
                return v.str(1);
            case "P":
                if (moduleIds.containsKey(fid) && v.num(1) == 1) return "global";
                if (moduleIds.containsKey(fid) && v.num(1) == 2) return "require";
                return v.num(1) == 0 ? "this" : "arg" + v.num(1);
            case "G":
                return "global";
            case "s":
                if (!isString(v)) return "?";
                String text = hf.string(v.num(1), "");
                return Py.repr(Py.len(text) <= 20 ? text : Py.head(text, 20) + "...");
            case "g":
                String base = describe(fid, f.loads.getOrDefault(v.num(1), Set.of()), depth - 1);
                return base.equals("global") ? v.str(2) : base + "." + v.str(2);
            case "r":
                Facts.Result r = f.results.get(v.num(1));
                return r == null ? "?" : describe(fid, r.callee(), depth - 1) + "()";
            case "l":
                if (depth <= 1 || stored.size() > MAX_TARGETS) return "?";
                return common(stored, x -> describeOuter(fid, x.num(0), x.tup(1), depth - 1));
            default:
                return "?";
        }
    }

    /** Babel 클래스의 메서드 표 {key: 이름, value|get|set: 함수} 에서 찾은 이름. {함수 id: 이름} */
    Map<Long, String> methodNames() {
        Map<Long, String> names = new TreeMap<>();
        for (Field x : fields()) {
            if (!x.holder.is("o") || x.functions.size() != 1
                    || !Set.of("value", "get", "set").contains(x.name)) continue;
            List<Tup> keys = new ArrayList<>();
            for (Tup t : found(Tup.of("field", x.holder, "key"))) if (t.is("s")) keys.add(t);
            if (keys.size() == 1 && !hf.string(keys.get(0).num(1), "").isEmpty()) {
                names.putIfAbsent(x.functions.get(0), hf.string(keys.get(0).num(1), ""));
            }
        }
        return names;
    }
}
