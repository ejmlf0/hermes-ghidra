package hermes;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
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
import java.util.function.Predicate;

import hermes.Flow.Module;
import hermes.HbcFile.Insn;
import hermes.HbcFile.Lit;
import hermes.HbcFile.Literal;

/** React Native 모듈을 앱 코드와 라이브러리로 나누고 modules.tsv 를 만든다. modules.py 를 옮긴 것이다. */
final class Modules {
    static final String APP = "앱 후보", GROUP = "묶음", INNER = "묶음 안쪽", LIBRARY = "라이브러리", UNREACHED = "기타";
    private static final String BABEL = "babel helper";
    private static final int MAX_STRINGS = 12, MAX_STRING_LEN = 80, MAX_EXPORTS = 20;
    private static final int MIN_GROUP = 6;             // 묶음으로 볼 최소 모듈 수
    private static final int MAX_INNER_GROUPS = 4;      // 안에 묶음이 이보다 많으면 여러 라이브러리를 쓰는 앱 코드로 본다
    /** 이 이름들을 모두 내보내면 그 라이브러리로 본다: 라이브러리, 이름들. 표는 modules.py 의 KNOWN 과 같아야 한다 */
    private static final String[][] KNOWN = {
        {"react-native", "NativeModules", "StyleSheet", "Platform"},
        {"react", "createElement", "Component", "useState"},
        {"react/jsx-runtime", "jsx", "jsxs"},
        {"axios", "isAxiosError", "CancelToken"},
        {"crypto-js", "lib", "enc", "algo"},
        {"lodash", "debounce", "throttle", "cloneDeep"},
        {"moment", "isMoment", "duration"},
        {"@react-navigation", "NavigationContainer", "useLinkTo"},
        {"@react-navigation", "createNativeStackNavigator", "NativeStackView"},
        {"@react-navigation", "createStackNavigator", "CardStyleInterpolators"},
        {"@react-navigation", "createBottomTabNavigator", "BottomTabBar"},
        {"@react-navigation", "createDrawerNavigator", "DrawerContent"},
        {"redux", "createStore", "combineReducers"},
        {"react-redux", "useSelector", "useDispatch", "connect"},
        {"@reduxjs/toolkit", "configureStore", "createSlice"},
        {"@tanstack/react-query", "QueryClient", "useQuery"},
        {"mobx", "observable", "makeObservable"},
        {"react-native-reanimated", "useSharedValue", "withTiming"},
        {"react-native-gesture-handler", "GestureHandlerRootView", "PanGestureHandler"},
        {"react-native-safe-area-context", "SafeAreaProvider", "useSafeAreaInsets"},
        {"react-native-screens", "enableScreens", "ScreenStack"},
        {"react-native-svg", "RNSVGCircle", "RNSVGPath"},
        {"react-native-device-info", "getAndroidId", "getBatteryLevel", "getApiLevel"},
        {"react-native-keychain", "canImplyAuthentication", "setGenericPassword"},
        {"react-native-mmkv", "useMMKV", "useMMKVString"},
        {"react-native-toast-message", "BaseToast", "ErrorToast"},
        {"@react-native-firebase", "SDK_VERSION", "firebase"},
        {"i18next", "createInstance", "changeLanguage"},
        {"react-i18next", "useTranslation", "initReactI18next"},
        {"formik", "Formik", "useFormik"},
        {"yup", "ValidationError", "addMethod"},
        {"zustand", "create", "createStore", "useStore"},
        {"date-fns", "format", "parseISO", "addDays"},
        {"dayjs", "isDayjs", "extend"},
        {"uuid", "v4", "validate", "NIL"},
        {"buffer", "Buffer", "SlowBuffer"},
    };

    /** 구분과 단계(시작 모듈에서 require 를 몇 번 거치는지, 닿지 않으면 null) */
    record Kind(String name, Integer depth) {
        boolean library() { return name.startsWith(LIBRARY); }
    }

    private final Analysis a;
    private final Map<Long, Module> modules;
    final Map<Long, Kind> kinds = new TreeMap<>();
    int groups;

    Modules(Analysis a) {
        this.a = a;
        modules = a.modules;
        classify();
        Map<Long, Set<Long>> found = findGroups();
        groups = found.size();
        found.forEach((g, members) -> {
            for (long m : members) {
                kinds.put(m, new Kind(m == g ? GROUP + " (" + members.size() + "개)" : INNER + " (" + g + ")",
                    kinds.get(m).depth));
            }
        });
    }

    private boolean isModule(Long m) { return m != null && modules.containsKey(m); }

    private static String libraryName(Set<String> exports, boolean babel) {
        if (babel) return BABEL;
        for (String[] lib : KNOWN) if (exports.containsAll(Arrays.asList(lib).subList(1, lib.length))) return lib[0];
        return null;
    }

    private Set<String> exports(long m) { return new HashSet<>(a.exports.getOrDefault(m, List.of())); }

    /** {모듈 id: 라이브러리 이름}. export * from 으로 모은 모듈은 가져온 모듈들의 이름도 함께 본다. */
    private Map<Long, String> knownLibraries() {
        Map<Long, String> known = new HashMap<>();
        for (long m : modules.keySet()) {
            String name = libraryName(exports(m), a.helpers.contains(m));
            if (name != null) known.put(m, name);
        }
        for (long m : new TreeSet<>(a.reexports)) {
            if (!isModule(m) || known.containsKey(m)) continue;
            Set<String> names = exports(m);
            for (Long d : modules.get(m).deps()) {
                if (isModule(d) && libraryName(exports(d), a.helpers.contains(d)) == null) names.addAll(exports(d));
            }
            String name = libraryName(names, false);
            if (name != null) known.put(m, name);
        }
        return known;
    }

    /** starts 에서 require 를 따라 닿는 모듈을 into 에 단계와 함께 넣는다 (너비 우선). */
    private void spread(List<Long> starts, Map<Long, Integer> into, Predicate<Long> stop) {
        List<Long> todo = new ArrayList<>(starts);
        for (int i = 0; i < todo.size(); i++) {
            for (Long d : modules.get(todo.get(i)).deps()) {
                if (isModule(d) && !into.containsKey(d) && !stop.test(d)) {
                    into.put(d, into.get(todo.get(i)) + 1);
                    todo.add(d);
                }
            }
        }
    }

    /** 라이브러리는 앱 코드를 가져오지 않으므로, 알아본 라이브러리에서 닿는 모듈은 모두 라이브러리로 본다. */
    private void classify() {
        Map<Long, Integer> depth = new HashMap<>();
        if (isModule(a.entry)) {
            depth.put(a.entry, 0);
            spread(List.of(a.entry), depth, m -> false);
        }
        Map<Long, String> known = knownLibraries(), owner = new HashMap<>();
        if (a.entry != null) known.remove(a.entry);
        List<Long> order = new ArrayList<>(new TreeSet<>(known.keySet()));
        order.sort(Comparator.comparingInt(m -> depth.getOrDefault(m, modules.size())));
        for (long m : order) {
            if (owner.containsKey(m)) continue;     // 안쪽 모듈에는 먼저 닿은 라이브러리 이름을 붙인다
            Map<Long, Integer> reach = new HashMap<>(Map.of(m, 0));
            spread(List.of(m), reach, d -> known.containsKey(d) || owner.containsKey(d) || d.equals(a.entry));
            for (long d : reach.keySet()) owner.put(d, known.get(m));
        }
        for (long m : modules.keySet()) {
            kinds.put(m, new Kind(owner.containsKey(m) ? LIBRARY + " (" + owner.get(m) + ")"
                : depth.containsKey(m) ? APP : UNREACHED, depth.get(m)));
        }
    }

    /** 앱 후보 가운데 라이브러리처럼 외따로 뭉친 것들. {대표 모듈: 안쪽까지의 모듈 집합} */
    private Map<Long, Set<Long>> findGroups() {
        Map<Long, Set<Long>> groups = new LinkedHashMap<>();
        if (!isModule(a.entry)) return groups;
        Set<Long> app = new HashSet<>();
        kinds.forEach((m, k) -> { if (k.name.equals(APP)) app.add(m); });
        List<Long> order = new ArrayList<>();
        Map<Long, Long> above = dominators(order);
        Map<Long, Set<Long>> inside = new HashMap<>();
        for (long m : order) inside.put(m, new HashSet<>(app.contains(m) ? Set.of(m) : Set.of()));
        for (int i = order.size() - 1; i >= 0; i--) {       // 안쪽부터
            long m = order.get(i);
            Set<Long> own = inside.remove(m);
            if (m != a.entry) inside.get(above.get(m)).addAll(own);
            if (!app.contains(m) || kinds.get(m).depth < 2 || own.size() < MIN_GROUP) continue;
            Set<Long> outer = new HashSet<>();
            for (long x : own) for (Long d : modules.get(x).deps()) if (app.contains(d) && !own.contains(d)) outer.add(d);
            List<Long> inner = groups.keySet().stream().filter(own::contains).toList();
            if (outer.size() <= Math.max(2, own.size() / 10) && inner.size() <= MAX_INNER_GROUPS) {
                inner.forEach(groups::remove);
                groups.put(m, own);
            }
        }
        return groups;
    }

    /** {모듈: 바로 위 지배 모듈}. order 에는 지배 모듈이 먼저 나오는 순서를 넣는다. 시작 모듈에서 닿는 모듈만 본다. */
    private Map<Long, Long> dominators(List<Long> order) {
        long entry = a.entry;
        Set<Long> seen = new HashSet<>(Set.of(entry));
        List<Long> path = new ArrayList<>(List.of(entry));
        List<Integer> at = new ArrayList<>(List.of(0));
        while (!path.isEmpty()) {
            int top = path.size() - 1, k = at.get(top);
            List<Long> deps = modules.get(path.get(top)).deps();
            while (k < deps.size() && (!isModule(deps.get(k)) || seen.contains(deps.get(k)))) k++;
            if (k == deps.size()) {
                order.add(path.remove(top));
                at.remove(top);
            } else {
                at.set(top, k + 1);
                seen.add(deps.get(k));
                path.add(deps.get(k));
                at.add(0);
            }
        }
        java.util.Collections.reverse(order);
        Map<Long, Integer> index = new HashMap<>();
        Map<Long, List<Long>> users = new HashMap<>();
        for (long m : order) {
            index.put(m, index.size());
            users.put(m, new ArrayList<>());
        }
        for (long m : order) for (Long d : modules.get(m).deps()) if (index.containsKey(d)) users.get(d).add(m);
        Map<Long, Long> above = new HashMap<>(Map.of(entry, entry));
        for (boolean changed = true; changed;) {
            changed = false;
            for (long m : order.subList(1, order.size())) {
                Long top = null;
                for (Long u : users.get(m)) {
                    if (!above.containsKey(u)) continue;
                    if (top == null) top = u;
                    while (!top.equals(u)) {
                        if (index.get(top) > index.get(u)) top = above.get(top);
                        else u = above.get(u);
                    }
                }
                if (!java.util.Objects.equals(above.get(m), top)) {
                    above.put(m, top);
                    changed = true;
                }
            }
        }
        return above;
    }

    // ---- modules.tsv ----
    /** 진단할 때 먼저 볼 문자열일수록 작은 값: URL, 경로, 키처럼 생긴 것, 낱말, 문장 */
    private static int rank(String s) {
        if (s.contains("://")) return 0;
        if (s.startsWith("/") && Py.len(s) > 3) return 1;
        if (s.contains(" ")) return 4;
        return Py.len(s) >= 12 && s.codePoints().anyMatch(c -> Py.digit(c) || c == '-' || c == '_') ? 2 : 3;
    }

    /** 표 한 칸. 줄과 칸을 깨는 문자를 바꾸고, 엑셀이 수식으로 읽지 않게 한다. */
    static String cell(String s) {
        StringBuilder b = new StringBuilder();
        s.codePoints().forEach(c -> {
            if (Py.printable(c)) b.appendCodePoint(c);
            else b.append(Py.unicodeEscape(new String(Character.toChars(c))));
        });
        return b.length() > 0 && "=+-@".indexOf(b.charAt(0)) >= 0 ? "'" + b : b.toString();
    }

    static String row(String... cells) {
        List<String> out = new ArrayList<>();
        for (String c : cells) out.add(cell(c));
        return String.join("\t", out) + "\n";
    }

    private static int section(String kind) {
        int i = 0;
        for (String k : List.of(APP, GROUP + " (", INNER, LIBRARY)) {
            if (kind.startsWith(k)) return i;
            i++;
        }
        return i;
    }

    void write(Consumer<String> out) {
        out.accept("\ufeff");                       // BOM 이 있어야 엑셀이 한글을 읽는다
        out.accept(row("구분", "모듈", "함수", "단계", "내보낸 이름", "네이티브 모듈", "주요 문자열", "가져오는 모듈"));
        List<Long> order = new ArrayList<>(modules.keySet());
        order.sort(Comparator.comparingInt((Long m) -> section(kinds.get(m).name))
            .thenComparingInt(m -> kinds.get(m).depth == null ? kinds.size() : kinds.get(m).depth));
        for (long m : order) {
            Module x = modules.get(m);
            Set<String> natives = new LinkedHashSet<>(), found = new LinkedHashSet<>();
            for (long f : a.moduleFunctions(x.function())) {
                natives.addAll(a.nativeUsers.getOrDefault(f, Set.of()));
                for (Insn ins : a.codes.getOrDefault(f, List.of())) {
                    for (int i = 0; i < ins.v.length; i++) if ("string_id".equals(ins.op.meanings[i])) constant(ins.v[i], found);
                    Literal lit = a.hf.literal(ins);
                    if (lit == null) continue;
                    int n = lit.keys() == null ? lit.values().size() : Math.min(lit.keys().size(), lit.values().size());
                    for (Lit v : lit.values().subList(0, n)) if (v.kind() == 's') constant((Long) v.value(), found);
                }
            }
            List<String> names = a.exports.get(m), strings = new ArrayList<>(found), deps = new ArrayList<>();
            strings.sort(Comparator.comparingInt(Modules::rank));
            for (Long d : x.deps()) deps.add(d == null ? "?" : d.toString());
            Kind kind = kinds.get(m);
            out.accept(row(kind.name, Long.toString(m), "F" + x.function(), kind.depth == null ? "" : kind.depth.toString(),
                String.join(", ", names.subList(0, Math.min(MAX_EXPORTS, names.size()))) + (names.size() > MAX_EXPORTS ? ", ..." : ""),
                String.join(", ", natives),
                String.join(", ", strings.stream().limit(MAX_STRINGS)
                    .map(s -> "'" + Analysis.cut(s, MAX_STRING_LEN, "...") + "'").toList()),
                String.join(", ", deps)));
        }
    }

    private void constant(long id, Set<String> found) {
        if (id < a.hf.strings.size() && !a.hf.isIdentifier.get((int) id) && Py.len(a.hf.string(id, "")) > 1) {
            found.add(a.hf.string(id, ""));
        }
    }
}
