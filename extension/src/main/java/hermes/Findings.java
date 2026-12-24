package hermes;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import hermes.HbcFile.Insn;
import hermes.HbcFile.Lit;
import hermes.HbcFile.Literal;

/**
 * 진단할 때 먼저 볼 문자열과 이름(키·비밀값, URL, 경로, 루팅·후킹 탐지, 인증서 고정 후보)을 모은다.
 * findings.py 를 옮긴 것이다. 정규식과 규칙을 고치면 두 곳을 같이 고친다 (tests/test_extension.py 가 비교한다).
 */
final class Findings {
    private static final String SECRET = "키·비밀값", URL = "URL", PATH = "경로", ROOT = "루팅·후킹 탐지", PIN = "인증서 고정";
    static final List<String> CATEGORIES = List.of(SECRET, URL, PATH, ROOT, PIN);
    private static final String OUTSIDE = "모듈 밖";
    private static final int MAX_VALUE = 300, MAX_PLACES = 8;

    /** 파이썬 re 와 같은 뜻이 되도록 \w, \b, \d 를 유니코드로 바꾸고 $ 가 \n 앞에서만 맞게 한다. */
    private static Pattern re(String pattern, boolean ignoreCase) {
        String w = "\\p{L}\\p{N}_\ud835\udfd8";     // BMP 밖의 글자가 하나 있어야 lookbehind 가 그런 글자도 한 글자로 본다
        String p = pattern.replace("\\b", "(?:(?<=[" + w + "])(?![" + w + "])|(?<![" + w + "])(?=[" + w + "]))")
            .replace("\\w", "[" + w + "]").replace("\\d", "\\p{Nd}").replace("\\s", "[" + SPACE + "]")
            .replace("\\S", "[^" + SPACE + "]");
        return Pattern.compile(p, Pattern.UNIX_LINES | (ignoreCase ? Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE : 0));
    }

    private static final String SPACE = "\\x09-\\x0d\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";

    /** 모양만으로 알 수 있는 키 */
    private static final Map<String, Pattern> KEY_FORMATS = new LinkedHashMap<>();
    static {
        KEY_FORMATS.put("개인 키", re("-----BEGIN [A-Z ]*PRIVATE KEY", false));
        KEY_FORMATS.put("공개 키", re("-----BEGIN [A-Z ]*PUBLIC KEY", false));
        KEY_FORMATS.put("Google API 키", re("AIza[\\w-]{35}", false));
        KEY_FORMATS.put("Firebase 서버 키", re("AAAA[\\w-]{7}:APA91[\\w-]{20,}", false));
        KEY_FORMATS.put("AWS 액세스 키", re("\\b(AKIA|ASIA)[A-Z0-9]{16}\\b", false));
        KEY_FORMATS.put("JWT", re("\\beyJ[\\w-]{8,}\\.eyJ[\\w-]{8,}\\.", false));
        KEY_FORMATS.put("Stripe 키", re("\\b[srp]k_(live|test)_\\w{16,}", false));
        KEY_FORMATS.put("GitHub 토큰", re("\\b(gh[pousr]_\\w{36}|github_pat_\\w{20,})", false));
        KEY_FORMATS.put("Slack 토큰", re("\\bxox[abprs]-[\\w-]{10,}", false));
        KEY_FORMATS.put("인증 헤더", re("^(Basic|Bearer) [\\w+/=.-]{8,}$", false));
    }
    private static final Pattern KEY_NAME = re("(api|app|access|private|public|secret|encrypt(ion)?|decrypt(ion)?|crypto|cipher|aes|des|rs"
        + "a|hmac|sign(ing)?|auth|license|master|client|server|map)[-_ ]?key$|secret|passw(or)?d|pass"
        + "phrase|(^|[-_])pwd$|token$|credential|^authorization$|(^|[-_])(iv|salt)$|(?-i:[a-z0-9](Iv|IV|Salt)$)", true);
    private static final Pattern HASH_NAME = re("hash|integrity|checksum|digest|sha[-_]?(1|256|384|512)|md5|^uid$", true);
    private static final Pattern HEX_KEY = re("([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{48}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})", true);
    private static final Pattern RANDOM = re("[A-Za-z0-9+/_-]{24,}={0,2}", false);
    private static final Pattern ALPHABET = re("abcdef|ghijkl|mnopqr|012345", true);
    /** 번들에 넣은 그림, 글꼴, 압축 파일의 Base64 첫머리 */
    private static final Pattern FILE_DATA = re("iVBORw0KGgo|/9j/|R0lGOD|UklGR|d09GM|AAEAAAA|T1RUTw|PHN2Zy|PD94bWw|JVBERi0|AGFzbQ|H4sI", false);
    private static final Pattern WORD = re("[A-Z]?[a-z]{3,}", false);
    private static final int MAX_KEY = 4096;                    // 이보다 긴 값은 키가 아니라 파일로 본다
    private static final String ASSET = "__packager_asset";     // Metro 가 그림을 등록하는 객체의 속성
    private static final Pattern ADDRESS = re("[a-z][a-z0-9+.-]*://[^\\s/]\\S*", true);
    private static final Pattern IP = re("(\\d{1,3}\\.){3}\\d{1,3}(:\\d+)?(/\\S*)?", false);
    private static final Pattern API_PATH = re("/(?=.*[A-Za-z])[\\w.~{}:@%$/-]{3,}(\\?\\S*)?", false);
    private static final Pattern ROOT_VALUE = re("(^|/)(s?bin|xbin|local|failsafe|data)/(su|busybox|magisk|frida-server)$|^/(usr/)?s?bin/(ss"
        + "hd|bash)$|/Applications/(Cydia|Sileo|Zebra|blackra1n|FakeCarrier|Icy|IntelliScreen|MxTube|"
        + "RockApp|SBSettings|WinterBoard)\\.app|MobileSubstrate|^(/private)?/(var/lib/(apt|cydia|dpkg"
        + ")|etc/apt)\\b|/(private/)?var/(stash|jb)\\b|^(cydia|sileo|zbra|undecimus|filza|activator)://"
        + "|com\\.(noshufou\\.android\\.su|thirdparty\\.superuser|topjohnwu|koushikdutta\\.superuser|kingr"
        + "oot|saurik|devadvance)|eu\\.chainfire|supersu|superuser\\.apk|\\btest-keys\\b|^ro\\.(debuggable"
        + "|secure)$|/data/local/tmp|/proc/self/(maps|status)", true);
    private static final Pattern ROOT_NAME = re("jail_?-?(br(o|ea)k|monkey)|(^|is|[-_])_?rooted|root_?-?(check|detect|beer|access|status)|m"
        + "agisk|superuser|cydia|(?<![fl])frida(?!y)|(?<![a-z])xposed|(is|detect|check)_?(emulator|simulator|h"
        + "ook|debugge[rd]|tamper)|hook_?-?detect|trust_?fall|free_?rasp|can_?mock_?location", true);
    private static final Pattern PIN_VALUE = re("^sha(1|256)/[A-Za-z0-9+/]{27,43}=?$|-----BEGIN CERTIFICATE|^[\\w./-]+\\.(cer|crt|der|p12|pfx"
        + ")$", false);
    private static final Pattern PIN_NAME = re("(ssl|certs?|certificates?|pk|public_?key|key|tls)_?-?pin(s|ned|ner|ning)?(?![a-z])|pinn(ed"
        + "|ing)_?-?(cert|domain|key|host)|public_?key_?hash|trust_?kit", true);
    private static final String NAMESPACE = "http://www.w3.org/";

    private record Hit(String category, String clue) { }
    private record Use(long string, String name, boolean onlyName) { }
    private record At(int section, String kind, Long module) { }
    private record Key(String category, String value) { }
    private static final class Found {
        final Set<String> clues = new LinkedHashSet<>();
        final Map<Long, At> at = new TreeMap<>();
    }

    /** 찾은 값 하나 */
    record Finding(String kind, String category, String value, String clue, List<Long> functions, List<Long> modules) {
        boolean library() { return kind.startsWith(Modules.LIBRARY); }
    }

    private final Analysis a;
    private final Modules modules;
    final List<Finding> rows;

    Findings(Analysis a, Modules modules) {
        this.a = a;
        this.modules = modules;
        rows = collect();
    }

    private static double entropy(String s) {
        double sum = 0;
        for (int c : s.chars().distinct().toArray()) {
            double p = (double) s.chars().filter(x -> x == c).count() / s.length();
            sum -= p * (Math.log(p) / Math.log(2));
        }
        return sum;
    }

    /** 낱말로 된 이름은 같은 종류의 글자가 이어지고, 무작위 값은 대문자·소문자·숫자가 계속 바뀐다. */
    private static boolean isRandom(String s) {
        if (HEX_KEY.matcher(s).matches()) return s.toLowerCase(Locale.ROOT).chars().distinct().count() >= 8;
        if (Py.len(s) > MAX_KEY || !RANDOM.matcher(s).matches() || FILE_DATA.matcher(s).lookingAt()
            || ALPHABET.matcher(s).find() || entropy(s) < 4) return false;
        String kinds = s.replaceAll("=+$", "").replaceAll("[0-9]", "0").replaceAll("[A-Z]", "A").replaceAll("[a-z]", "a")
            .replaceAll("[^0Aa]", "-");
        if (kinds.indexOf('0') < 0 || kinds.indexOf('A') < 0 || kinds.indexOf('a') < 0) return false;
        if (WORD.matcher(s).results().mapToInt(m -> m.end() - m.start()).sum() >= 0.6 * s.length()) return false;   // 대부분이 낱말이다
        String[] words = s.split("[-_/]", -1);
        long plain = Arrays.stream(words).filter(w -> w.matches("[A-Za-z]?[a-z]*|[0-9]+")).count();
        if (words.length > 2 && plain * 2 > words.length) return false;
        int turns = 0;
        for (int i = 1; i < kinds.length(); i++) if (kinds.charAt(i) != kinds.charAt(i - 1)) turns++;
        return turns >= 0.4 * (kinds.length() - 1);
    }

    private static boolean isIp(String s) {
        if (!IP.matcher(s).matches()) return false;
        String[] n = s.split("[.:/]", -1);
        for (int i = 0; i < 4; i++) {
            if (n[i].codePoints().reduce(0, (sum, c) -> sum * 10 + Character.digit(c, 10)) >= 256) return false;
        }
        return true;
    }

    /** 키 이름이 붙었지만 화면 문구, 설정 이름, 자리 표시로 보이는 값인가. 숫자가 있으면 키일 수 있어 남긴다. */
    private static boolean isLabel(String s, String name) {
        if (s.codePoints().anyMatch(Py::digit)) return false;
        if (name.contains(".") || s.codePoints().anyMatch(c -> c > 126)) return true;   // 'login.password': '비밀번호' 같은 번역 표
        if (s.startsWith("<") || s.chars().distinct().count() == 1) return true;        // <eos>, ******
        String value = letters(s), key = letters(name);
        return key.contains(value) || value.contains(key) && (s.contains(".") || s.contains("/"));  // API_KEY: 'api-key'
    }

    private static String letters(String s) { return s.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", ""); }

    /**
     * 문자열 상수 하나를 (분류, 단서) 로. 해당 없으면 null. name 은 그 문자열을 담는 속성 이름(모르면 null).
     * 라이브러리에는 password: 'password' 같은 값이 많아 app 이 아니면 키처럼 생긴 값만 고른다.
     */
    private static Hit matchValue(String s, String name, boolean app) {
        String clue = name == null ? "" : name;
        if (PIN_VALUE.matcher(s).find()) return new Hit(PIN, "값의 모양");
        for (Map.Entry<String, Pattern> e : KEY_FORMATS.entrySet()) {
            if (e.getValue().matcher(s).find()) return new Hit(SECRET, e.getKey());
        }
        if (ROOT_VALUE.matcher(s).find()) return new Hit(ROOT, "값의 모양");
        if (ADDRESS.matcher(s).matches()) return s.startsWith(NAMESPACE) ? null : new Hit(URL, clue);
        if (isIp(s)) return new Hit(URL, clue);
        if (!clue.isEmpty() && KEY_NAME.matcher(name).find() && !s.contains(" ") && !isLabel(s, name)) {
            int n = Py.len(s);
            if (n >= 8 && s.codePoints().anyMatch(Py::digit) || app && n >= 4) return new Hit(SECRET, "속성 " + name);
        }
        if (API_PATH.matcher(s).matches() && !s.contains("//")) return new Hit(PATH, clue);
        if (isRandom(s) && !(!clue.isEmpty() && HASH_NAME.matcher(name).find())) {
            return new Hit(SECRET, "무작위처럼 보이는 값" + (clue.isEmpty() ? "" : " (속성 " + name + ")"));
        }
        return Py.len(s) <= 60 && !s.contains(" ") ? matchName(s) : null;
    }

    /** 속성, 함수 이름 하나를 (분류, 단서) 로. 해당 없으면 null. */
    private static Hit matchName(String name) {
        if (ROOT_NAME.matcher(name).find()) return new Hit(ROOT, "이름");
        if (PIN_NAME.matcher(name).find()) return new Hit(PIN, "이름");
        return null;
    }

    /** 속성 이름으로 쓴 문자열 하나를 (분류, 단서) 로. {'https://...': 설정} 처럼 주소가 이름일 수 있다. */
    private static Hit matchKey(String s) {
        return ADDRESS.matcher(s).matches() && !s.startsWith(NAMESPACE) ? new Hit(URL, "") : matchName(s);
    }

    /** 함수 하나가 쓰는 문자열: 문자열 번호, 그것을 담는 속성 이름 또는 null, 이름으로만 쓰는지 */
    private Set<Use> usedStrings(List<Insn> code) {
        Set<Use> out = new LinkedHashSet<>();
        Map<Long, Long> held = new HashMap<>();     // 레지스터 -> 방금 넣은 문자열 상수
        String items = null;                        // 배열에 든 문자열의 속성 이름. 그림을 등록하는 함수에서는 파일 해시다
        for (Insn ins : code) {
            Op op = ins.op;
            Literal lit = a.hf.literal(ins);
            if (lit != null) {
                int n = lit.keys() == null ? lit.values().size() : Math.min(lit.keys().size(), lit.values().size());
                for (int i = 0; i < n; i++) {
                    Lit key = lit.keys() == null ? null : lit.keys().get(i), v = lit.values().get(i);
                    boolean named = key != null && key.kind() == 's';
                    String name = named ? a.hf.string((Long) key.value(), "") : items;
                    if (named) out.add(new Use((Long) key.value(), null, true));
                    if (named && name.equals(ASSET)) items = "hash";
                    if (v.kind() == 's') out.add(new Use((Long) v.value(), name, false));
                }
            }
            if (op.name.startsWith("LoadConstString") && op.stringId >= 0 && op.regs.length > 0) {
                held.put(ins.reg(0), ins.v[op.stringId]);
                out.add(new Use(ins.v[op.stringId], null, false));
                continue;
            }
            for (int i = 0; i < ins.v.length; i++) {
                if ("string_id".equals(op.meanings[i])) out.add(new Use(ins.v[i], null, true));
            }
            if (op.stringId >= 0 && op.regs.length > 1 && op.name.contains("Put")) {
                Long s = held.get(ins.reg(1));
                if (s != null) out.add(new Use(s, a.hf.string(ins.v[op.stringId], ""), false));
            } else if (op.name.startsWith("J")) {
                held.clear();                       // 다른 길로 온 값과 섞이지 않게 한다
            } else if (op.regs.length > 0) {
                held.remove(ins.reg(0));
            }
        }
        return out;
    }

    private static int section(String kind) {
        int i = 0;
        for (String k : List.of(Modules.APP, "", OUTSIDE, Modules.GROUP + " (", Modules.INNER, Modules.LIBRARY)) {
            if (kind.equals(k) || !k.isEmpty() && kind.startsWith(k)) return i;
            i++;
        }
        return i;
    }

    /** async 함수가 나뉜 조각(login_generator, login_body)이고, 이름이 같은 겉 함수나 본문이 따로 나오는가. */
    private static boolean isAsyncPart(String label, Set<String> labels) {
        int cut = label.lastIndexOf('_');
        if (cut < 0) return false;
        String name = label.substring(0, cut), part = label.substring(cut + 1);
        return part.equals("body") && labels.contains(name)
            || part.equals("generator") && (labels.contains(name) || labels.contains(name + "_body"));
    }

    /**
     * 라이브러리로 알아본 코드는 뒤에, 같은 분류에서는 앱 코드부터.
     * 앱의 독립된 폴더도 "묶음"이 될 수 있어서, 묶음은 앱 코드와 함께 앞에 둔다.
     */
    private List<Finding> collect() {
        Map<Long, Long> moduleOf = new HashMap<>();
        a.modules.forEach((m, x) -> { for (long f : a.moduleFunctions(x.function())) moduleOf.put(f, m); });
        Map<Key, Found> found = new LinkedHashMap<>();
        Set<String> labels = new HashSet<>();
        for (Analysis.Meta f : a.metas) labels.add(f.label);
        for (Analysis.Meta f : a.metas) {
            long fid = f.func.id;
            Long m = moduleOf.get(fid);
            boolean app = m == null || modules.kinds.get(m).name().equals(Modules.APP);
            String kind = m != null ? modules.kinds.get(m).name() : a.modules.isEmpty() ? "" : OUTSIDE;
            At at = new At(section(kind), kind, m);
            if (!isAsyncPart(f.label, labels)) add(found, matchName(f.label), f.label, fid, at);
            for (Use u : usedStrings(a.codes.getOrDefault(fid, List.of()))) {
                String s = a.hf.string(u.string, "");
                add(found, u.onlyName ? matchKey(s) : matchValue(s, u.name, app), s, fid, at);
            }
        }
        record Sorted(boolean library, int category, int section, long function, Finding row) { }
        List<Sorted> out = new ArrayList<>();
        found.forEach((key, x) -> {
            List<Long> fids = new ArrayList<>(x.at.keySet());
            fids.sort(java.util.Comparator.comparingInt(f -> x.at.get(f).section));
            List<String> clues = new ArrayList<>();
            for (String c : x.clues) {
                if (x.clues.stream().noneMatch(o -> !o.equals(c) && (c.equals("이름") || o.startsWith(c)))) clues.add(c);
            }
            Set<Long> mods = new LinkedHashSet<>();
            for (long f : fids) if (x.at.get(f).module != null) mods.add(x.at.get(f).module);
            At first = x.at.get(fids.get(0));
            Finding row = new Finding(first.kind, key.category, key.value, String.join(", ", clues), fids, new ArrayList<>(mods));
            out.add(new Sorted(row.library(), CATEGORIES.indexOf(key.category), first.section, fids.get(0), row));
        });
        out.sort(java.util.Comparator.comparing(Sorted::library).thenComparingInt(Sorted::category)
            .thenComparingInt(Sorted::section).thenComparingLong(Sorted::function));
        return out.stream().map(Sorted::row).toList();
    }

    private static void add(Map<Key, Found> found, Hit hit, String value, long fid, At at) {
        if (hit == null) return;
        Found x = found.computeIfAbsent(new Key(hit.category, value), k -> new Found());
        if (!hit.clue.isEmpty()) x.clues.add(hit.clue);
        x.at.putIfAbsent(fid, at);
    }

    private static String some(List<String> items) {
        return String.join(", ", items.subList(0, Math.min(MAX_PLACES, items.size())))
            + (items.size() > MAX_PLACES ? " 외 " + (items.size() - MAX_PLACES) + "개" : "");
    }

    void write(Consumer<String> out) {
        out.accept("\ufeff");
        out.accept(Modules.row("구분", "분류", "값", "단서", "함수", "모듈"));
        for (Finding x : rows) {
            out.accept(Modules.row(x.kind, x.category, Analysis.cut(x.value, MAX_VALUE, "..."), x.clue,
                some(x.functions.stream().map(f -> {
                    String label = a.metas.get(f.intValue()).label;
                    return "F" + f + (label.isEmpty() ? "" : "_" + label);
                }).toList()), some(x.modules.stream().map(String::valueOf).toList())));
        }
    }

    /** 라이브러리로 알아본 코드를 뺀 분류별 수 */
    Map<String, Integer> counts() {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (String c : CATEGORIES) out.put(c, 0);
        for (Finding x : rows) if (!x.library()) out.merge(x.category, 1, Integer::sum);
        return out;
    }
}
