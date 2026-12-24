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

import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

import hermes.HbcFile.Func;
import hermes.HbcFile.Insn;
import hermes.HbcFile.Literal;

/**
 * 번들 하나의 분석 결과: 함수 정보, 상호참조, 모듈. hbcconvertghidra.py 의 from_hbc 와 xref.py 의 build_refs 를
 * 옮긴 것이고, toJson() 은 변환기가 만드는 hermes_ghidra.json 과 같은 내용이다 (tests/test_extension.py 가 비교한다).
 */
final class Analysis {
    static final class Meta {
        final Func func;
        long calls;
        final List<Long> closures = new ArrayList<>();
        final Set<String> strings = new LinkedHashSet<>();
        final List<String> literals = new ArrayList<>();
        final List<String> assigned = new ArrayList<>();
        final List<JsonObject> switches = new ArrayList<>();
        List<long[]> catches = new ArrayList<>();
        long noreturnEnd = -1;
        String label;

        Meta(Func func) {
            this.func = func;
            label = func.name;
        }
    }

    private record Ref(long from, char kind, long target, int operand) { }

    private static final int MAX_STRINGS = 20, MAX_LITERALS = 5, MAX_LITERAL_LEN = 300, MAX_LITERAL_NOTE = 1000;
    private static final Set<String> GENERIC_NAMES =
        Set.of("default", "exports", "value", "get", "set", "constructor", "prototype", "key");
    private static final Set<String> NOT_GUESSED = Set.of("default", "exports", "call", "apply", "bind");
    private static final Set<String> ACCESSORS = Set.of("value", "get", "set");
    private static final int SHORT_NAME = 2;            // 압축 도구가 붙인 것으로 보는 이름의 길이
    private static final int MAX_CALL_CANDIDATES = 3;   // 속성 이름으로 추정할 때 허용하는 후보 수
    private static final int MAX_VAR_TARGETS = 8;       // 변수로 찾은 대상이 이보다 많으면 연결하지 않는다
    private static final long STACK = 1L << 29;         // 값을 따라가는 재귀가 깊다

    /** 오래 걸리는 단계 사이에 부른다. 취소하려면 예외를 던진다. */
    interface Progress { void at(String step); }

    final HbcFile hf;
    final List<Meta> metas = new ArrayList<>();
    final Map<Long, List<Insn>> codes = new LinkedHashMap<>();
    final List<String> warnings = new ArrayList<>();
    private final TreeMap<Long, String> literalNotes = new TreeMap<>();
    private final Set<Ref> refs = new LinkedHashSet<>();
    private final TreeMap<Long, List<Long>> varCalls = new TreeMap<>();
    private final TreeMap<Long, String> callNames = new TreeMap<>();
    Map<Long, Flow.Module> modules;
    final Map<Long, List<String>> exports = new HashMap<>();
    Map<Long, Set<String>> nativeUsers;
    Set<Long> helpers, reexports;
    Long entry;

    private Analysis(HbcFile hf) { this.hf = hf; }

    /** 번들을 분석한다. 스택을 크게 잡은 스레드에서 돌리고, 거기서 난 예외는 그대로 던진다. */
    static Analysis of(HbcFile hf, Progress progress) {
        Analysis a = new Analysis(hf);
        Throwable[] failed = new Throwable[1];
        Thread t = new Thread(null, () -> {
            try {
                a.readFunctions(progress);
                a.buildRefs(progress);
            } catch (Throwable e) {
                failed[0] = e;
            }
        }, "Hermes analysis", STACK);
        t.setDaemon(true);
        t.start();
        boolean interrupted = false;
        while (true) {
            try {
                t.join();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
        if (failed[0] instanceof RuntimeException e) throw e;
        if (failed[0] instanceof Error e) throw e;
        return a;
    }

    static String esc(String v, int max) {
        v = v.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "\\r");
        return cut(v, max, "...");
    }

    static String cut(String v, int max, String tail) {
        return Py.len(v) <= max ? v : Py.head(v, max) + tail;
    }

    // ---- 함수 ----
    private void readFunctions(Progress progress) {
        for (Func fn : hf.functions) {
            if (fn.id % 2000 == 0) progress.at("디스어셈블 " + fn.id + "/" + hf.functions.size());
            Meta meta = new Meta(fn);
            metas.add(meta);
            List<Insn> code;
            try {
                code = hf.disassemble(fn);
            } catch (HbcException e) {
                warnings.add(e.getMessage());
                continue;
            }
            codes.put((long) fn.id, code);
            try {
                meta.catches = hf.catchPoints(fn, code);
            } catch (HbcException e) {
                warnings.add(e.getMessage());
            }
            if (!code.isEmpty() && !code.get(code.size() - 1).op.end) {
                meta.noreturnEnd = fn.offset + code.get(code.size() - 1).offset;
            }
            for (Insn ins : code) readInstruction(meta, ins);
        }
    }

    private void readInstruction(Meta meta, Insn ins) {
        Op op = ins.op;
        long addr = meta.func.offset + ins.offset;
        for (int i = 0; i < ins.v.length; i++) {
            // 함수 주석에는 속성 이름(Identifier)이 아닌 문자열 상수만 모은다
            if ("string_id".equals(op.meanings[i]) && ins.v[i] < hf.strings.size() && !hf.isIdentifier.get((int) ins.v[i])
                    && !hf.string(ins.v[i], "").isEmpty() && meta.strings.size() < MAX_STRINGS) {
                meta.strings.add(hf.string(ins.v[i], ""));
            }
        }
        if (op.closure && op.functionId >= 0) meta.closures.add(ins.v[op.functionId]);
        if (op.anyCall) meta.calls++;
        if (op.isSwitch) {
            try {
                HbcFile.Switch s = hf.switchTable(meta.func, ins);
                JsonObject o = new JsonObject();
                o.addProperty("addr", addr);
                o.addProperty("default", meta.func.offset + s.fallback());
                o.addProperty("string", op.name.equals("StringSwitchImm"));
                JsonArray cases = new JsonArray();
                for (long[] c : s.cases()) {
                    JsonArray x = new JsonArray();
                    x.add(caseLabel(ins, c[0]));
                    x.add(meta.func.offset + c[1]);
                    cases.add(x);
                }
                o.add("cases", cases);
                meta.switches.add(o);
            } catch (HbcException e) {
                warnings.add(e.getMessage());
            }
        }
        Literal lit = hf.literal(ins);
        if (lit != null) {
            String text = hf.literalText(lit);
            // 디컴파일러 주석용. C 주석을 끝내는 문자열은 끊어 쓴다
            literalNotes.put(addr, cut(text.replace("*/", "* /"), MAX_LITERAL_NOTE, "... (전체는 out.hasm)"));
            if (meta.literals.size() < MAX_LITERALS) meta.literals.add(cut(text, MAX_LITERAL_LEN, "..."));
        }
    }

    String caseLabel(Insn ins, long value) {
        return ins.op.name.equals("StringSwitchImm") && value < hf.strings.size()
            ? "'" + esc(hf.string(value, ""), 60) + "'" : Long.toString(value);
    }

    // ---- 상호참조 ----
    private void buildRefs(Progress progress) {
        Map<Long, Func> fns = new HashMap<>();
        for (Func f : hf.functions) fns.put((long) f.id, f);
        progress.at("레지스터 값 추적");
        Map<Long, Facts> facts = new LinkedHashMap<>();
        codes.forEach((fid, code) -> {
            if (fid % 2000 == 0) progress.at("레지스터 값 추적 " + fid + "/" + codes.size());
            facts.put(fid, new Facts(hf, fns.get(fid), code));
        });
        progress.at("변수에 담긴 함수 찾기");
        Resolver res = new Resolver(facts);
        modules = Flow.findModules(facts, fns);
        progress.at("객체 속성과 모듈 따라가기");
        Flow flow = new Flow(hf, facts, res, modules);
        progress.at("메서드의 this 찾기");
        Members members = new Members(hf, facts, res, flow);
        progress.at("상호참조 만들기");

        // 속성 이름 -> 그 이름으로 저장된 함수 (obj.foo = function ... , 클래스 메서드)
        Map<Object, Set<Long>> byName = new HashMap<>();
        for (Func f : hf.functions) {
            if (!f.name.isEmpty()) byName.computeIfAbsent(f.name, k -> new TreeSet<>()).add((long) f.id);
        }
        Map<Long, String> methods = flow.methodNames();
        methods.forEach((fid, name) -> assign(byName, fid, name));
        for (long fid : new TreeSet<>(facts.keySet())) {
            for (Facts.Store s : facts.get(fid).stores) {
                Set<Long> to = new TreeSet<>();
                for (Tup v : s.vals()) for (Tup t : flow.of(fid, v)) if (t.is("f")) to.add(t.num(1));
                for (long t : to) if (!methods.containsKey(t) || !ACCESSORS.contains(s.name())) assign(byName, t, s.name());
            }
        }
        Map<Long, String> exportNames = new HashMap<>();    // 함수 id -> module_12_default (모듈이 통째로 내보낸 함수)
        for (Flow.Field x : flow.fields()) {                // Object.defineProperty 로 내보낸 함수
            for (long t : x.functions()) {
                if (x.holder().is("X") && "default".equals(x.name()) || x.holder().is("module") && "exports".equals(x.name())) {
                    exportNames.putIfAbsent(t, "module_" + x.holder().num(1) + "_" + x.name());
                }
                if (x.name() instanceof String name && (!methods.containsKey(t) || !ACCESSORS.contains(name))) {
                    assign(byName, t, name);
                }
            }
        }
        for (Meta m : metas) {
            long id = m.func.id;
            m.label = pickLabel(m, methods.get(id), flow.moduleIds.get(id), exportNames.get(id));
        }
        members.nameAsync(metas);

        codes.forEach((fid, code) -> {
            long base = fns.get(fid).offset;
            Map<Integer, Set<Tup>> calls = new HashMap<>();
            for (Facts.Call c : facts.get(fid).calls) calls.put(c.ins().offset, c.vals());
            for (Insn ins : code) {
                long addr = base + ins.offset;
                for (int i = 0; i < ins.v.length; i++) {
                    if ("string_id".equals(ins.op.meanings[i])) {
                        refs.add(new Ref(addr, 's', ins.v[i], i));
                    } else if ("function_id".equals(ins.op.meanings[i]) && ins.v[i] < metas.size()) {
                        refs.add(new Ref(addr, ins.op.name.startsWith("CallDirect") ? 'c' : 'f', ins.v[i], i));
                    }
                }
                Set<Tup> vals = calls.get(ins.offset);
                if (vals != null) linkCall(fid, ins, addr, vals, flow, res, members, byName);
            }
        });
        for (long m : modules.keySet()) exports.put(m, flow.exports(m));
        nativeUsers = flow.nativeUsers();
        helpers = flow.babelHelpers();
        reexports = flow.reexports;
        entry = Flow.findEntry(facts, modules);
    }

    private void assign(Map<Object, Set<Long>> byName, long target, String prop) {
        if (target >= metas.size()) return;
        byName.computeIfAbsent(prop, k -> new TreeSet<>()).add(target);
        List<String> names = metas.get((int) target).assigned;
        if (!names.contains(prop) && names.size() < 3) names.add(prop);
    }

    private void linkCall(long fid, Insn ins, long addr, Set<Tup> vals, Flow flow, Resolver res,
            Members members, Map<Object, Set<Long>> byName) {
        Set<Long> exact = new TreeSet<>();
        for (long t : flow.functions(fid, vals)) if (t < metas.size()) exact.add(t);
        for (long m : flow.required(fid, ins, vals)) exact.add(modules.get(m).function());
        if (exact.size() > MAX_VAR_TARGETS) exact.clear();
        if (exact.isEmpty()) for (long t : members.targets(fid, vals)) if (t < metas.size()) exact.add(t);
        Set<Long> guess = new TreeSet<>();
        if (exact.isEmpty()) {
            for (Tup v : res.values(fid, vals)) {
                if (!v.is("g") || NOT_GUESSED.contains(v.str(2))) continue;
                for (long t : byName.getOrDefault(v.str(2), Set.of())) {
                    // function foo() { native.foo(); } 처럼 감싸는 함수가 자기 자신으로 이어지는 것을 막는다
                    if (hf.functions.get((int) t).offset != hf.functions.get((int) fid).offset) guess.add(t);
                }
            }
            String text = flow.callName(fid, vals);
            if (text != null) callNames.putIfAbsent(addr, text);
        }
        Collection<Long> to = !exact.isEmpty() ? exact : guess.size() <= MAX_CALL_CANDIDATES ? guess : List.of();
        for (long t : to) refs.add(new Ref(addr, 'c', t, ins.op.regs[1]));
        if (!exact.isEmpty() && vals.stream().anyMatch(v -> !v.is("f"))) {
            List<Long> old = varCalls.computeIfAbsent(addr, k -> new ArrayList<>());
            for (long t : exact) if (!old.contains(t)) old.add(t);
        }
    }

    /** Ghidra 에 보일 함수 이름. 원래 이름이 없거나 압축된 이름이면 저장된 속성 이름 등으로 바꾼다. */
    private static String pickLabel(Meta m, String method, List<Long> moduleIds, String export) {
        if (Members.isCallee(m.func.name)) {        // Babel 이 이름 없는 async 함수에 붙인 이름
            String found = pickLabel(m, "", method, moduleIds, export);
            return found.isEmpty() ? m.func.name : found;
        }
        return pickLabel(m, m.func.name, method, moduleIds, export);
    }

    private static String pickLabel(Meta m, String name, String method, List<Long> moduleIds, String export) {
        boolean minified = Py.len(name) <= SHORT_NAME;
        if (method != null && !method.isEmpty() && (minified || ACCESSORS.contains(name))) return method;
        if (minified) {
            String generic = null;
            for (String a : m.assigned) {
                if (Py.len(a) <= SHORT_NAME) continue;
                if (!GENERIC_NAMES.contains(a)) return a;
                if (generic == null) generic = a;
            }
            if (export != null) return export;
            if (generic != null && name.isEmpty()) return generic;
        }
        return name.isEmpty() && moduleIds != null ? "module_" + moduleIds.get(0) : name;
    }

    // ---- 결과 ----
    /** 디컴파일러 표시용 문자열 (제어문자 이스케이프, 길이 제한) */
    private static String shortString(String v) {
        return cut(Py.unicodeEscape(v).replace('"', '\''), 40, "...");
    }

    private static JsonArray array(Object... items) {
        JsonArray a = new JsonArray();
        for (Object x : items) {
            if (x == null) a.add(JsonNull.INSTANCE);
            else if (x instanceof Number n) a.add(n);
            else if (x instanceof JsonArray j) a.add(j);
            else a.add(x.toString());
        }
        return a;
    }

    private static JsonArray array(Collection<?> items) { return array(items.toArray()); }

    /** 임포터(HermesImportDisasm)가 읽는 내용 */
    JsonObject toJson(String source) {
        JsonObject root = new JsonObject();
        root.addProperty("source", source);
        root.addProperty("hbc_version", hf.version);
        root.addProperty("language_id", "Hermes:LE:32:v" + hf.version);
        JsonArray functions = new JsonArray();
        for (Meta m : metas) {
            JsonObject f = new JsonObject();
            long top = hf.thisReg(m.func);
            f.addProperty("id", m.func.id);
            f.addProperty("name", m.func.name);
            f.addProperty("size", m.func.size);
            f.addProperty("offset", m.func.offset);
            f.addProperty("calls", m.calls);
            f.add("closures", array(m.closures));
            f.add("strings", array(m.strings));
            f.add("literals", array(m.literals));
            f.add("assigned_names", array(m.assigned));
            f.addProperty("label", m.label);
            f.addProperty("this_reg", top < 0 ? null : top);
            f.add("switches", array());
            for (JsonObject s : m.switches) f.getAsJsonArray("switches").add(s);
            JsonArray catches = new JsonArray();
            for (long[] c : m.catches) catches.add(array(m.func.offset + c[0], m.func.offset + c[1]));
            f.add("catches", catches);
            f.addProperty("noreturn_end", m.noreturnEnd < 0 ? null : m.noreturnEnd);
            functions.add(f);
        }
        root.add("functions", functions);
        JsonObject table = new JsonObject(), values = new JsonObject();
        for (int i = 0; i < hf.strings.size(); i++) {
            HbcFile.Text t = hf.layout.get(i);
            // 참조가 없는 문자열(객체·배열 리터럴 버퍼에서만 쓰이는 것 등)도 모두 정의해 둔다
            if (t.size() > 0) table.add(Integer.toString(i), array(t.start(), t.size(), t.utf16() ? 1 : 0));
            values.addProperty(Integer.toString(i), shortString(hf.strings.get(i)));
        }
        root.add("strings_table", table);
        JsonArray links = new JsonArray();
        for (Ref r : refs) {
            // 빈 문자열("")은 데이터로 정의할 수 없으므로 참조도 만들지 않는다
            if (r.kind == 's' && (r.target >= hf.layout.size() || hf.layout.get((int) r.target).size() == 0)) continue;
            links.add(array(r.from, String.valueOf(r.kind), r.target, r.operand));
        }
        root.add("refs", links);
        JsonArray vars = new JsonArray(), notes = new JsonArray(), names = new JsonArray(), mods = new JsonArray();
        varCalls.forEach((addr, to) -> vars.add(array(addr, array(to))));
        literalNotes.forEach((addr, text) -> notes.add(array(addr, text)));
        callNames.forEach((addr, text) -> names.add(array(addr, text)));
        modules.forEach((m, x) -> mods.add(array(m, x.function(), array(x.deps()), array(exports.get(m)))));
        root.add("var_calls", vars);
        root.add("literal_notes", notes);
        root.add("call_names", names);
        root.add("modules", mods);
        root.add("string_values", values);
        return root;
    }

    /** 디스어셈블 텍스트 (out.hasm). from_hbc 가 쓰는 것과 같다. */
    void writeHasm(Consumer<String> out) {
        out.accept(String.format("; Hermes bytecode v%d, %d functions, %d strings\n",
            hf.version, hf.functions.size(), hf.strings.size()));
        for (Func fn : hf.functions) {
            out.accept(String.format("\n=> [Function #%d \"%s\" of %d bytes]: %d params, frame size=%d  @ offset 0x%08x\n\n",
                fn.id, esc(fn.name, Integer.MAX_VALUE), fn.size, fn.paramCount, fn.frameSize, fn.offset));
            List<Insn> code = codes.get((long) fn.id);
            if (code == null) {
                try {
                    hf.disassemble(fn);
                } catch (HbcException e) {
                    out.accept("    ; ! " + e.getMessage() + "\n");
                }
                continue;
            }
            for (Insn ins : code) out.accept(hasmLine(fn, ins));
        }
    }

    /** 파이썬의 "%08x". 손상된 번들에서는 함수 앞을 가리키는 음수도 나온다. */
    private static String hex(long v) {
        return v < 0 ? String.format("-%07x", -v) : String.format("%08x", v);
    }

    private String hasmLine(Func fn, Insn ins) {
        Op op = ins.op;
        StringBuilder text = new StringBuilder(), notes = new StringBuilder();
        for (int i = 0; i < ins.v.length; i++) {
            long v = ins.v[i];
            String meaning = op.meanings[i];
            if ("string_id".equals(meaning) && v < hf.strings.size()) {
                notes.append("  # String: '").append(esc(hf.string(v, ""), 200)).append("' (")
                    .append(hf.isIdentifier.get((int) v) ? "Identifier" : "String").append(')');
            } else if ("function_id".equals(meaning)) {
                notes.append("  # Function: #").append(v).append(' ')
                    .append(v < metas.size() ? metas.get((int) v).func.name : "?");
            } else if (ins.isAddr(i)) {
                notes.append("  # Address: ").append(hex(ins.offset + v));
            }
            text.append(i > 0 ? ", " : "").append(meaning != null ? meaning : op.types[i]).append(": ")
                .append(op.types[i].equals("Double") ? Py.repr(Double.longBitsToDouble(v)) : Long.toString(v));
        }
        if (op.isSwitch) {
            try {
                HbcFile.Switch s = hf.switchTable(fn, ins);
                List<String> cases = new ArrayList<>();
                for (long[] c : s.cases()) cases.add(caseLabel(ins, c[0]) + " -> " + hex(c[1]));
                notes.append("  # Switch: ").append(String.join(", ", cases))
                    .append(", default -> ").append(hex(s.fallback()));
            } catch (HbcException e) {
                // 읽을 수 없는 표는 이미 경고했다
            }
        }
        Literal lit = hf.literal(ins);
        if (lit != null) notes.append("  # ").append(lit.kind()).append(": ").append(hf.literalText(lit));
        return String.format("==> %08x: <%s>: <%s>%s\n", ins.offset, op.name, text, notes);
    }

    /** 모듈 함수 fid 와 그 안에서 만든 함수들 */
    List<Long> moduleFunctions(long fid) {
        List<Long> inside = new ArrayList<>(List.of(fid));
        Set<Long> seen = new HashSet<>(inside);
        for (int i = 0; i < inside.size(); i++) {
            for (long c : metas.get(inside.get(i).intValue()).closures) if (c < metas.size() && seen.add(c)) inside.add(c);
        }
        return inside;
    }
}
