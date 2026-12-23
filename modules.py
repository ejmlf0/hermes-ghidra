#!/usr/bin/env python3
"""
modules.py - React Native 모듈 목록(modules.tsv)을 만든다 (hbcconvertghidra.py 가 쓴다).

번들에는 파일 이름이 없어 어느 모듈이 앱 코드인지 바로 알 수 없다. 시작 모듈에서 require 를 따라 내려가되,
내보낸 이름으로 알아볼 수 있는 라이브러리와 그 안쪽을 빼면 앱 코드가 거의 앞쪽에 남는다.

알아보지 못한 라이브러리는 import 관계로 묶는다. 라이브러리는 대표 모듈을 거쳐야만 안쪽에 닿고, 안쪽 모듈은 바깥
모듈을 거의 가져오지 않는다. 앱의 화면 폴더는 공용 모듈을 많이 가져와 묶이지 않는다. 앱에서도 홀로 떨어진
폴더는 묶일 수 있어 라이브러리라고 하지 않고 "묶음"으로 적는다.
"""
APP, GROUP, INNER, LIBRARY, UNREACHED = "앱 후보", "묶음", "묶음 안쪽", "라이브러리", "기타"
HEADER = ("구분", "모듈", "함수", "단계", "내보낸 이름", "네이티브 모듈", "주요 문자열", "가져오는 모듈")
MAX_STRINGS = 12
MAX_STRING_LEN = 80
MAX_EXPORTS = 20
BABEL = "babel helper"
MIN_GROUP = 6                       # 묶음으로 볼 최소 모듈 수
MAX_INNER_GROUPS = 4                # 안에 묶음이 이보다 많으면 여러 라이브러리를 쓰는 앱 코드로 본다
# 이 이름들을 모두 내보내면 그 라이브러리로 본다
KNOWN = (
    ("react-native", ("NativeModules", "StyleSheet", "Platform")),
    ("react", ("createElement", "Component", "useState")),
    ("react/jsx-runtime", ("jsx", "jsxs")),
    ("axios", ("isAxiosError", "CancelToken")),
    ("crypto-js", ("lib", "enc", "algo")),
    ("lodash", ("debounce", "throttle", "cloneDeep")),
    ("moment", ("isMoment", "duration")),
    ("@react-navigation", ("NavigationContainer", "useLinkTo")),
    ("@react-navigation", ("createNativeStackNavigator", "NativeStackView")),
    ("@react-navigation", ("createStackNavigator", "CardStyleInterpolators")),
    ("@react-navigation", ("createBottomTabNavigator", "BottomTabBar")),
    ("@react-navigation", ("createDrawerNavigator", "DrawerContent")),
    ("redux", ("createStore", "combineReducers")),
    ("react-redux", ("useSelector", "useDispatch", "connect")),
    ("@reduxjs/toolkit", ("configureStore", "createSlice")),
    ("@tanstack/react-query", ("QueryClient", "useQuery")),
    ("mobx", ("observable", "makeObservable")),
    ("react-native-reanimated", ("useSharedValue", "withTiming")),
    ("react-native-gesture-handler", ("GestureHandlerRootView", "PanGestureHandler")),
    ("react-native-safe-area-context", ("SafeAreaProvider", "useSafeAreaInsets")),
    ("react-native-screens", ("enableScreens", "ScreenStack")),
    ("react-native-svg", ("RNSVGCircle", "RNSVGPath")),
    ("react-native-device-info", ("getAndroidId", "getBatteryLevel", "getApiLevel")),
    ("react-native-keychain", ("canImplyAuthentication", "setGenericPassword")),
    ("react-native-mmkv", ("useMMKV", "useMMKVString")),
    ("react-native-toast-message", ("BaseToast", "ErrorToast")),
    ("@react-native-firebase", ("SDK_VERSION", "firebase")),
    ("i18next", ("createInstance", "changeLanguage")),
    ("react-i18next", ("useTranslation", "initReactI18next")),
    ("formik", ("Formik", "useFormik")),
    ("yup", ("ValidationError", "addMethod")),
    ("zustand", ("create", "createStore", "useStore")),
    ("date-fns", ("format", "parseISO", "addDays")),
    ("dayjs", ("isDayjs", "extend")),
    ("uuid", ("v4", "validate", "NIL")),
    ("buffer", ("Buffer", "SlowBuffer")),
)


def library_name(exports, is_babel_helper):
    if is_babel_helper:
        return BABEL
    names = set(exports)
    return next((lib for lib, need in KNOWN if names.issuperset(need)), None)


def _known_libraries(modules, exports, helpers, reexports):
    """{모듈 id: 라이브러리 이름}. export * from 으로 모은 모듈은 가져온 모듈들의 이름도 함께 본다."""
    known = {m: library_name(exports.get(m, ()), m in helpers) for m in modules}
    for m in sorted(reexports):
        if m in known and not known[m]:
            names = set(exports.get(m, ()))
            for d in modules[m][1]:
                if d in modules and not library_name(exports.get(d, ()), d in helpers):
                    names.update(exports.get(d, ()))
            known[m] = library_name(names, False)
    return known


def classify(modules, exports, helpers, reexports, entry):
    """{모듈 id: (구분, 단계)}. 단계는 시작 모듈에서 require 를 몇 번 거치는지다.

    라이브러리는 앱 코드를 가져오지 않으므로, 알아본 라이브러리에서 닿는 모듈은 모두 라이브러리로 본다.
    """
    def spread(starts, into, stop):
        todo = list(starts)
        for m in todo:                          # 너비 우선
            for d in modules[m][1]:
                if d in modules and d not in into and not stop(d):
                    into[d] = into[m] + 1
                    todo.append(d)

    depth = {entry: 0} if entry in modules else {}
    spread(list(depth), depth, lambda m: False)
    known = _known_libraries(modules, exports, helpers, reexports)
    known.pop(entry, None)
    owner = {}
    for m in sorted((m for m in known if known[m]), key=lambda m: (depth.get(m, len(modules)), m)):
        if m not in owner:                      # 안쪽 모듈에는 먼저 닿은 라이브러리 이름을 붙인다
            reach = {m: 0}
            spread([m], reach, lambda d: known.get(d) or d in owner or d == entry)
            owner.update((d, known[m]) for d in reach)
    return {m: ("%s (%s)" % (LIBRARY, owner[m]) if m in owner else APP if m in depth else UNREACHED, depth.get(m))
            for m in modules}


def _dominators(modules, entry):
    """{모듈: 바로 위 지배 모듈}, 그리고 지배 모듈이 먼저 나오는 순서. entry 에서 닿는 모듈만 본다.
    a 가 b 를 지배한다 = 시작 모듈에서 b 로 가는 모든 길이 a 를 지난다."""
    order, seen, todo = [], {entry}, [(entry, iter(modules[entry][1]))]
    while todo:
        m, deps = todo[-1]
        d = next((d for d in deps if d in modules and d not in seen), None)
        if d is None:
            order.append(m)
            todo.pop()
        else:
            seen.add(d)
            todo.append((d, iter(modules[d][1])))
    order.reverse()
    index = {m: i for i, m in enumerate(order)}
    users = {m: [] for m in order}
    for m in order:
        for d in modules[m][1]:
            if d in index:
                users[d].append(m)
    above, changed = {entry: entry}, True
    while changed:
        changed = False
        for m in order[1:]:
            top = None
            for u in users[m]:
                if u in above:
                    if top is None:
                        top = u
                    while top != u:
                        if index[top] > index[u]:
                            top = above[top]
                        else:
                            u = above[u]
            if above.get(m) != top:
                above[m], changed = top, True
    return above, order


def find_groups(modules, entry, kinds):
    """앱 후보 가운데 라이브러리처럼 외따로 뭉친 것들. {대표 모듈: 안쪽까지의 모듈 집합}"""
    if entry not in modules:
        return {}
    app = {m for m, (kind, _) in kinds.items() if kind == APP}
    above, order = _dominators(modules, entry)
    inside = {m: {m} if m in app else set() for m in order}
    groups = {}
    for m in reversed(order):                   # 안쪽부터
        if m != entry:
            inside[above[m]] |= inside[m]
        own = inside.pop(m)
        if m not in app or kinds[m][1] < 2 or len(own) < MIN_GROUP:
            continue
        outer = {d for x in own for d in modules[x][1] if d in app and d not in own}
        inner = [g for g in groups if g in own]
        if len(outer) <= max(2, len(own) // 10) and len(inner) <= MAX_INNER_GROUPS:
            for g in inner:
                del groups[g]
            groups[m] = own
    return groups


def _rank(text):
    """진단할 때 먼저 볼 문자열일수록 작은 값: URL, 경로, 키처럼 생긴 것, 낱말, 문장."""
    if "://" in text:
        return 0
    if text.startswith("/") and len(text) > 3:
        return 1
    if " " in text:
        return 4
    return 2 if len(text) >= 12 and any(c.isdigit() or c in "-_" for c in text) else 3


def cell(text):
    """표 한 칸. 줄과 칸을 깨는 문자를 바꾸고, 엑셀이 수식으로 읽지 않게 한다."""
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def _short(text):
    return "'%s'" % (text if len(text) <= MAX_STRING_LEN else text[:MAX_STRING_LEN] + "...")


def module_functions(by_id, fid):
    """모듈 함수 fid 와 그 안에서 만든 함수들"""
    inside, seen = [fid], {fid}
    for f in inside:
        for c in by_id[f]["closures"]:
            if c in by_id and c not in seen:
                seen.add(c)
                inside.append(c)
    return inside


def module_kinds(xrefs):
    """({모듈 id: (구분, 단계)}, 묶음 수)"""
    kinds = classify(xrefs.modules, xrefs.exports, xrefs.helpers, xrefs.reexports, xrefs.entry)
    groups = find_groups(xrefs.modules, xrefs.entry, kinds)
    for g, members in groups.items():
        for m in members:
            kinds[m] = ("%s (%d개)" % (GROUP, len(members)) if m == g else "%s (%d)" % (INNER, g), kinds[m][1])
    return kinds, len(groups)


def write_modules(path, hf, funcs, codes, xrefs, kinds):
    """modules.tsv 를 쓴다."""
    by_id = {f["id"]: f for f in funcs}

    def section(m):
        """앱 후보, 묶음 대표, 묶음 안쪽, 라이브러리, 기타 순."""
        kind = kinds[m][0]
        return next(i for i, k in enumerate((APP, GROUP + " (", INNER, LIBRARY, UNREACHED)) if kind.startswith(k))

    def rows():
        for m, (fid, deps) in xrefs.modules.items():
            native, found = {}, {}
            for f in module_functions(by_id, fid):
                native.update((n, None) for n in xrefs.native.get(f, ()))
                for ins in codes.get(f, ()):
                    ids = [v for _, v, meaning in ins.operands if meaning == "string_id"]
                    lit = hf.literal(ins)
                    if lit:
                        items = lit[1] if lit[0] == "Array" else [v for _, v in lit[1]]
                        ids += [v for kind, v in items if kind == "s"]
                    for i in ids:
                        if i < len(hf.strings) and not hf.string_is_identifier[i] and len(hf.strings[i]) > 1:
                            found[hf.strings[i]] = None
            names = xrefs.exports.get(m, [])
            strings = sorted(found, key=_rank)[:MAX_STRINGS]
            kind, depth = kinds[m]
            yield (section(m), len(kinds) if depth is None else depth, m), (
                kind, str(m), "F%d" % fid, "" if depth is None else str(depth),
                ", ".join(names[:MAX_EXPORTS]) + (", ..." if len(names) > MAX_EXPORTS else ""),
                ", ".join(native), ", ".join(_short(s) for s in strings),
                ", ".join("?" if d is None else str(d) for d in deps))

    with open(path, "w", encoding="utf-8-sig", newline="\n") as fp:     # BOM 이 있어야 엑셀이 한글을 읽는다
        fp.write("\t".join(HEADER) + "\n")
        for _, row in sorted(rows()):
            fp.write("\t".join(cell(c) for c in row) + "\n")
