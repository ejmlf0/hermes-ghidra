package hermes;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import hermes.HbcFile.Func;
import hermes.HbcFile.Handler;
import hermes.HbcFile.Insn;
import hermes.HbcFile.Lit;
import hermes.HbcFile.Literal;

/**
 * 한 함수에서 레지스터 값을 제어 흐름을 따라 추적해 모은 사실. xref.py 의 analyze 를 옮긴 것이다.
 * 레지스터 값의 종류는 xref.py 머리말에 있다.
 */
final class Facts {
    record Created(long function, Set<Tup> envs) { }
    record SlotStore(Tup env, long slot, Set<Tup> vals) { }
    record Store(Set<Tup> base, String name, Set<Tup> vals) { }
    record Call(Insn ins, Set<Tup> vals) { }
    record Parent(long function, Set<Tup> vals) { }
    record Element(Set<Tup> array, Set<Tup> vals) { }
    record Setter(Set<Tup> base, Set<Tup> vals) { }
    record Result(Set<Tup> callee, List<Set<Tup>> args) { }

    private static final Set<Tup> EMPTY = Set.of();
    static final Tup SELF = Tup.of("P", 0);
    static final Set<Tup> THIS = Set.of(SELF);
    private static final Tup NEW_TARGET = Tup.of("N"), NEW_PROTOTYPE = Tup.of("Np");
    private static final int MAX_VALUES = 16;       // 레지스터 하나에 대해 기억하는 값의 수
    /** 여기서 꺼낸 함수는 엔진 내장이다. 번들에 같은 이름의 함수가 있어도 연결하지 않는다 */
    private static final Set<String> BUILTIN_OBJECTS = Set.of("Array", "ArrayBuffer", "BigInt", "Date", "JSON", "Math",
        "Number", "Object", "Promise", "Proxy", "Reflect", "String", "Symbol");

    final List<Created> created = new ArrayList<>();
    final Map<Long, Set<Tup>> envs = new HashMap<>();
    final List<SlotStore> slotStores = new ArrayList<>();
    final List<Store> stores = new ArrayList<>(), getters = new ArrayList<>();
    final List<Setter> setters = new ArrayList<>();
    final List<Element> elements = new ArrayList<>();
    final List<Parent> parents = new ArrayList<>();                 // class A extends B
    final List<Long> generators = new ArrayList<>();                // CreateGenerator 로 만드는 본문 함수 id 들
    final List<Call> calls = new ArrayList<>();
    final Map<Long, Set<Tup>> loads = new HashMap<>();
    final Map<Long, Result> results = new LinkedHashMap<>();
    final Map<Long, Map<Object, Lit>> objects = new LinkedHashMap<>();
    final Map<Long, Set<Tup>> made = new LinkedHashMap<>();         // 오프셋 -> 거기서 new 로 만든 객체의 클래스 값들
    final Map<Long, Set<Tup>> built = new HashMap<>();              // Construct 의 오프셋 -> 부른 값들
    final Map<Long, List<Lit>> arrays = new HashMap<>();
    Set<Tup> returns = new HashSet<>();
    boolean esModule;

    private final HbcFile hf;
    private final long thisReg;

    Facts(HbcFile hf, Func func, List<Insn> code) {
        this.hf = hf;
        thisReg = hf.thisReg(func);
        List<Handler> handlers;
        try {
            handlers = hf.handlers(func);
        } catch (HbcException e) {
            handlers = List.of();
        }
        Map<Long, Integer> index = HbcFile.index(code);
        Map<Integer, List<Integer>> targets = new HashMap<>();      // 명령 번호 -> 분기 대상 명령 번호들
        for (int i = 0; i < code.size(); i++) {
            List<Long> out;
            try {
                out = hf.branches(func, code.get(i));
            } catch (HbcException e) {
                out = new ArrayList<>();
                HbcFile.addAddresses(code.get(i), out);
            }
            if (!out.isEmpty()) targets.put(i, out.stream().filter(index::containsKey).map(index::get).toList());
        }
        if (targets.isEmpty() && handlers.isEmpty()) {              // 분기가 없으면 한 번만 훑으면 된다
            Map<Long, Set<Tup>> state = new HashMap<>();
            for (Insn ins : code) step(ins, state, true);
            return;
        }

        TreeSet<Integer> starts = new TreeSet<>(Set.of(0));
        targets.values().forEach(starts::addAll);
        for (Handler h : handlers) if (index.containsKey(h.target())) starts.add(index.get(h.target()));
        for (int i = 0; i + 1 < code.size(); i++) if (targets.containsKey(i) || code.get(i).op.end) starts.add(i + 1);
        int[] handlerOf = new int[code.size()];
        for (int i = 0; i < handlerOf.length; i++) {
            handlerOf[i] = -1;
            long at = code.get(i).offset;
            for (Handler h : handlers) {
                if (h.start() <= at && at < h.end() && index.containsKey(h.target())) {
                    handlerOf[i] = index.get(h.target());
                    break;
                }
            }
        }
        Map<Integer, Map<Long, Set<Tup>>> entry = new HashMap<>();
        entry.put(0, new HashMap<>());
        List<Integer> todo = new ArrayList<>(List.of(0));
        while (!todo.isEmpty()) {
            int b = todo.remove(todo.size() - 1), end = endOf(starts, b, code.size());
            Map<Long, Set<Tup>> state = new HashMap<>(entry.get(b));
            for (int i = b; i < end; i++) {
                if (handlerOf[i] >= 0) flowTo(handlerOf[i], state, entry, todo);    // 명령을 실행하기 전 상태로 나갈 수 있다
                step(code.get(i), state, false);
            }
            for (int t : targets.getOrDefault(end - 1, List.of())) flowTo(t, state, entry, todo);
            if (!code.get(end - 1).op.end && end < code.size()) flowTo(end, state, entry, todo);
        }
        for (int b : starts) {
            if (!entry.containsKey(b)) continue;
            Map<Long, Set<Tup>> state = new HashMap<>(entry.get(b));
            for (int i = b, end = endOf(starts, b, code.size()); i < end; i++) step(code.get(i), state, true);
        }
    }

    private static int endOf(TreeSet<Integer> starts, int b, int size) {
        Integer next = starts.higher(b);
        return next == null ? size : next;
    }

    /** state 를 블록 t 의 시작 상태에 더하고, 바뀌었으면 다시 훑을 목록에 넣는다. */
    private static void flowTo(int t, Map<Long, Set<Tup>> state, Map<Integer, Map<Long, Set<Tup>>> entry,
            List<Integer> todo) {
        boolean changed = !entry.containsKey(t);
        Map<Long, Set<Tup>> dst = entry.computeIfAbsent(t, k -> new HashMap<>());
        for (Map.Entry<Long, Set<Tup>> e : state.entrySet()) {
            Set<Tup> old = dst.getOrDefault(e.getKey(), EMPTY);
            if (old.size() < MAX_VALUES && !old.containsAll(e.getValue())) {
                Set<Tup> all = new HashSet<>(old);
                all.addAll(e.getValue());
                dst.put(e.getKey(), all);
                changed = true;
            }
        }
        if (changed && !todo.contains(t)) todo.add(t);
    }

    private static Set<Tup> only(Collection<Tup> vals, String... kinds) {
        Set<Tup> out = new HashSet<>();
        for (Tup x : vals) for (String k : kinds) if (x.is(k)) out.add(x);
        return out;
    }

    /** base 의 속성 prop 을 읽은 값. 엔진 내장 객체에서 꺼낸 것은 따라가지 않는다. */
    private static Tup load(Set<Tup> base, String prop, long offset) {
        if (prop.equals("prototype") && base.contains(NEW_TARGET)) return NEW_PROTOTYPE;
        String builtin = null;
        if (!prop.equals("prototype")) {
            for (Tup v : base) {
                if (v.is("g") && BUILTIN_OBJECTS.contains(v.str(2)) && (builtin == null || v.str(2).compareTo(builtin) < 0)) {
                    builtin = v.str(2);
                }
            }
        }
        return builtin != null ? Tup.of("b", builtin + "." + prop) : Tup.of("g", offset, prop);
    }

    /** prototype 값들의 클래스 값들. C.prototype -> C */
    private Set<Tup> classes(Set<Tup> vals) {
        Set<Tup> out = new HashSet<>();
        for (Tup v : vals) {
            if (v.is("p")) out.add(Tup.of("f", v.at(1)));
            else if (v.is("g") && v.str(2).equals("prototype")) out.addAll(loads.getOrDefault(v.num(1), EMPTY));
        }
        return out;
    }

    private boolean known(long string) { return string < hf.strings.size(); }

    /** 호출 명령의 인자 레지스터 [this, 인자 1, ...]. 모르면 null. */
    private long[] argRegs(Insn ins) {
        String name = ins.op.name;
        if (name.length() == 5 && name.charAt(4) >= '1' && name.charAt(4) <= '4') {     // Call1 ~ Call4
            long[] out = new long[ins.op.regs.length - 2];
            for (int i = 0; i < out.length; i++) out[i] = ins.reg(i + 2);
            return out;
        }
        if ((name.equals("Call") || name.equals("CallLong")) && thisReg >= 0) {
            long[] out = new long[(int) Math.min(ins.v[2], thisReg + 1)];
            for (int i = 0; i < out.length; i++) out[i] = thisReg - i;
            return out;
        }
        return null;
    }

    /** 값들이 환경으로 쓰일 때의 환경 값들. 최신 Hermes 의 async 본문은 바깥 환경을 슬롯에 담아 두었다가 다시 읽는다. */
    private static Set<Tup> environments(Set<Tup> vals) {
        Set<Tup> out = new HashSet<>();
        for (Tup x : vals) {
            if (x.is("e")) out.add(x);
            else if (x.is("l") && !(x.tup(1).at(1) instanceof Tup b && b.is("v"))) out.add(Tup.of("e", Tup.of("v", x), 0));
        }
        return out;
    }

    /** 명령 하나를 실행해 state(레지스터 -> 값 집합)를 고친다. record 면 사실을 기록한다. */
    private void step(Insn ins, Map<Long, Set<Tup>> state, boolean record) {
        Op op = ins.op;
        long at = ins.offset;
        long[] v = ins.v;
        Set<Tup> now = EMPTY;                       // 첫 레지스터에 들어갈 값
        Set<Tup> r0 = op.regs.length > 0 ? state.getOrDefault(ins.reg(0), EMPTY) : EMPTY;
        Set<Tup> r1 = op.regs.length > 1 ? state.getOrDefault(ins.reg(1), EMPTY) : EMPTY;
        Set<Tup> r2 = op.regs.length > 2 ? state.getOrDefault(ins.reg(2), EMPTY) : EMPTY;
        switch (op.act) {
            case MOV:
                now = r1;
                break;
            case CLOSURE:
                if (op.functionId >= 0) {
                    now = Set.of(Tup.of("f", v[op.functionId]));
                    if (record) {
                        created.add(new Created(v[op.functionId], environments(op.classOp ? r2 : r1)));
                        if (op.derivedClass) {
                            parents.add(new Parent(v[op.functionId], state.getOrDefault(ins.reg(3), EMPTY)));
                        } else if (op.generator) {
                            generators.add(v[op.functionId]);
                        }
                    }
                }
                break;
            case STRING:
                now = Set.of(Tup.of("s", v[1]));
                if (record && hf.string(v[1], "").equals("__esModule")) esModule = true;
                break;
            case NUMBER:
                now = Set.of(Tup.of("n", v.length > 1 ? v[1] : 0L));
                break;
            case DOUBLE:                            // 모듈 id 를 32비트보다 큰 수로 붙이는 번들이 있다
                double number = Double.longBitsToDouble(v[1]);
                if (number == Math.rint(number) && Math.abs(number) < 1L << 53) now = Set.of(Tup.of("n", (long) number));
                break;
            case GLOBAL:
                now = Set.of(Tup.of("G"));
                break;
            case PARAM:
                now = Set.of(Tup.of("P", v[1]));
                break;
            case THIS:
                now = THIS;
                break;
            case COERCE_THIS:
                now = r1;
                break;
            case MAKE_THIS:                         // new C()
                // CreateThisForSuper 는 생성자의 super() 이거나, new 자식() 의 생성자를 부르는 쪽에 펼친 것
                if (op.name.equals("CreateThisForSuper") && (r2.isEmpty() || r2.contains(NEW_TARGET))) {
                    now = THIS;
                    break;
                }
                now = Set.of(Tup.of("o", at));
                if (record) {
                    objects.put(at, new LinkedHashMap<>());
                    made.put(at, op.name.equals("CreateThisForNew") ? r1 : r2);
                }
                break;
            case SELECT_THIS:                       // super() 나 생성자가 돌려준 값과 this 가운데 하나
                now = only(r1, "o");
                if (r1.contains(SELF)) now.add(SELF);
                now.addAll(only(r2, "c"));
                break;
            case CONSTRUCT:                         // 최신 Hermes 는 class 의 결과를 SelectObject 없이 쓴다
                now = Set.of(Tup.of("c", at), Tup.of("o", at));
                if (record) {
                    objects.put(at, new LinkedHashMap<>());
                    made.put(at, r1);
                    built.put(at, r1);
                    if (!r1.isEmpty()) calls.add(new Call(ins, r1));
                }
                break;
            case NEW_TARGET:
                now = Set.of(NEW_TARGET);
                break;
            case PROP_LOAD:
                if (op.stringId >= 0 && known(v[op.stringId])) now = Set.of(load(r1, hf.string(v[op.stringId], ""), at));
                if (record) loads.put(at, r1);
                break;
            case INDEX_LOAD:
                now = new HashSet<>();
                for (Tup k : op.byVal ? r2 : Set.of(Tup.of("n", v[2]))) {
                    if (k.is("s") && known(k.num(1))) now.add(load(r1, hf.string(k.num(1), ""), at));
                    else if (k.is("n")) now.add(Tup.of("i", at, k.num(1)));
                }
                if (record) loads.put(at, r1);
                break;
            case NEW_WITH_PARENT:
                if (r1.contains(NEW_PROTOTYPE)) {   // class 의 생성자는 this 를 직접 만든다
                    now = THIS;
                    break;
                }
                // fall through
            case NEW_OBJECT:
                now = Set.of(Tup.of("o", at));
                if (record) {
                    objects.put(at, hf.fields(hf.literal(ins)));
                    if (op.act == Op.Act.NEW_WITH_PARENT) made.put(at, classes(r1));    // 생성자를 펼친 new C()
                }
                break;
            case NEW_ARRAY:
                now = Set.of(Tup.of("a", at));
                if (record) {
                    Literal lit = hf.literal(ins);
                    arrays.put(at, lit == null ? List.of() : lit.values());
                }
                break;
            case CALL:
                long[] args = argRegs(ins);
                if (args != null) {
                    now = Set.of(Tup.of("r", at));
                    if (record) {
                        List<Set<Tup>> vals = new ArrayList<>();
                        for (long r : args) vals.add(state.getOrDefault(r, EMPTY));
                        results.put(at, new Result(r1, vals));
                    }
                }
                if (record && !r1.isEmpty()) calls.add(new Call(ins, r1));
                break;
            case ENV_LOAD:
                now = new HashSet<>();
                for (Tup e : environments(r1)) now.add(Tup.of("l", e, v[2]));
                break;
            case NEW_ENV:
                now = Set.of(Tup.of("e", at, 0));
                if (record) {
                    envs.put(at, op.topLevelEnv ? EMPTY
                        : op.regs.length > 1 ? environments(r1) : Set.of(Tup.of("e", null, 0)));
                }
                break;
            case ENV_OUTER:
                now = Set.of(Tup.of("e", null, v[1]));
                break;
            case ENV_PARENT:
                now = new HashSet<>();
                for (Tup e : environments(r1)) now.add(Tup.of("e", e.at(1), e.num(2) + v[2]));
                break;
            case ENV_OF_CLOSURE:
                now = new HashSet<>();
                for (Tup x : only(r1, "f", "l")) now.add(Tup.of("e", x, 0));
                break;
            default:
                if (record) store(op, v, r0, r1, r2, op.regs.length > 3 ? state.getOrDefault(ins.reg(3), EMPTY) : EMPTY);
        }
        if (op.hasDst) {
            if (now.size() > MAX_VALUES) now = new HashSet<>(new ArrayList<>(Tup.ordered(now)).subList(0, MAX_VALUES));
            if (now.isEmpty()) state.remove(ins.reg(0));
            else state.put(ins.reg(0), now);
        }
        for (int[] x : op.extra) state.remove(v[x[0]]);
        if (op.classOp && !now.isEmpty()) state.put(ins.reg(1), Set.of(Tup.of("p", v[op.functionId])));
    }

    private void store(Op op, long[] v, Set<Tup> r0, Set<Tup> r1, Set<Tup> r2, Set<Tup> r3) {
        switch (op.act) {
            case ENV_STORE:
                for (Tup e : environments(r0)) slotStores.add(new SlotStore(e, v[1], r1));
                break;
            case PROP_STORE:
                if (op.stringId >= 0 && known(v[op.stringId])) {
                    String name = hf.string(v[op.stringId], "");
                    stores.add(new Store(r0, name, r1));
                    if (name.equals("__esModule")) esModule = true;
                }
                break;
            case SLOT_STORE:                        // 몇 번째 속성인지로 저장한다. 이름은 객체를 만든 명령에 있다
                for (Tup b : Tup.ordered(only(r0, "o"))) {
                    List<Object> fields = new ArrayList<>(objects.getOrDefault(b.num(1), Collections.emptyMap()).keySet());
                    if (v[2] < fields.size() && fields.get((int) v[2]) instanceof String name) {
                        stores.add(new Store(Set.of(b), name, r1));
                    }
                }
                break;
            case VAL_STORE:
                if (r1.isEmpty()) break;
                for (Tup s : Tup.ordered(only(r2, "s"))) {
                    if (known(s.num(1))) stores.add(new Store(r0, hf.string(s.num(1), ""), r1));
                }
                break;
            case ELEMENT_STORE:
                elements.add(new Element(r0, r1));
                break;
            case GETTER_STORE:
                for (Tup s : Tup.ordered(only(r1, "s"))) {
                    if (!known(s.num(1))) continue;
                    if (!r2.isEmpty()) getters.add(new Store(r0, hf.string(s.num(1), ""), r2));
                    if (!r3.isEmpty()) setters.add(new Setter(r0, r3));
                }
                break;
            case RET:
                returns.addAll(r0);
                break;
            default:
        }
    }
}
