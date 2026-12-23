package hermes;

/** 파이썬 변환기와 글자 하나까지 같은 결과를 내기 위한 문자열 처리. 길이와 자르기는 코드 포인트 기준이다. */
final class Py {
    private Py() { }

    private static boolean plain(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (Character.isSurrogate(s.charAt(i))) return false;
        }
        return true;
    }

    static int len(String s) { return s.codePointCount(0, s.length()); }

    /** s[:n] */
    static String head(String s, int n) {
        return s.length() <= n || len(s) <= n ? s : s.substring(0, s.offsetByCodePoints(0, n));
    }

    /** s[-n:] */
    static String tail(String s, int n) {
        int len = len(s);
        return len <= n ? s : s.substring(s.offsetByCodePoints(0, len - n));
    }

    /** 코드 포인트 순서 비교 */
    static int compare(String a, String b) {
        if (plain(a) && plain(b)) return a.compareTo(b);
        int[] x = a.codePoints().toArray(), y = b.codePoints().toArray();
        for (int i = 0; i < Math.min(x.length, y.length); i++) {
            if (x[i] != y[i]) return Integer.compare(x[i], y[i]);
        }
        return Integer.compare(x.length, y.length);
    }

    /** str.isprintable */
    static boolean printable(int c) {
        if (c == ' ') return true;
        switch (Character.getType(c)) {
            case Character.CONTROL: case Character.FORMAT: case Character.SURROGATE: case Character.PRIVATE_USE:
            case Character.UNASSIGNED: case Character.LINE_SEPARATOR: case Character.PARAGRAPH_SEPARATOR:
            case Character.SPACE_SEPARATOR:
                return false;
            default:
                return true;
        }
    }

    /** str.isdigit (글자 하나) */
    static boolean digit(int c) {
        return Character.getType(c) == Character.DECIMAL_DIGIT_NUMBER
            || c == 0xb2 || c == 0xb3 || c == 0xb9 || c == 0x2070 || c >= 0x2074 && c <= 0x2079 || c >= 0x2080 && c <= 0x2089;
    }

    private static void escape(StringBuilder b, int c) {
        switch (c) {
            case '\n': b.append("\\n"); break;
            case '\r': b.append("\\r"); break;
            case '\t': b.append("\\t"); break;
            case '\\': b.append("\\\\"); break;
            default:
                b.append(c < 0x100 ? String.format("\\x%02x", c) : c < 0x10000 ? String.format("\\u%04x", c)
                    : String.format("\\U%08x", c));
        }
    }

    /** repr(str) */
    static String repr(String s) {
        char q = s.indexOf('\'') >= 0 && s.indexOf('"') < 0 ? '"' : '\'';
        StringBuilder b = new StringBuilder().append(q);
        s.codePoints().forEach(c -> {
            if (c == q) b.append('\\').append(q);
            else if (c == '\\' || !printable(c)) escape(b, c);
            else b.appendCodePoint(c);
        });
        return b.append(q).toString();
    }

    /** s.encode("unicode_escape") */
    static String unicodeEscape(String s) {
        StringBuilder b = new StringBuilder();
        s.codePoints().forEach(c -> {
            if (c >= 0x20 && c < 0x7f && c != '\\') b.append((char) c);
            else escape(b, c);
        });
        return b.toString();
    }

    /** repr(float) */
    static String repr(double d) {
        if (Double.isNaN(d)) return "nan";
        if (Double.isInfinite(d)) return d > 0 ? "inf" : "-inf";
        if (d == 0) return 1 / d < 0 ? "-0.0" : "0.0";
        java.math.BigDecimal n = new java.math.BigDecimal(Double.toString(Math.abs(d))).stripTrailingZeros();
        if (n.precision() == 2) {       // 자바는 두 자리까지만 줄인다 (4.9E-324, 파이썬은 5e-324)
            java.math.BigDecimal one = n.round(new java.math.MathContext(1));
            if (one.doubleValue() == Math.abs(d)) n = one.stripTrailingZeros();
        }
        String digits = n.unscaledValue().toString();
        int exp = digits.length() - n.scale() - 1;          // 과학 표기의 지수
        String out;
        if (exp < -4 || exp >= 16) {
            out = digits.charAt(0) + (digits.length() > 1 ? "." + digits.substring(1) : "")
                + (exp < 0 ? "e-" : "e+") + (Math.abs(exp) < 10 ? "0" : "") + Math.abs(exp);
        } else {
            out = n.toPlainString();
            if (out.indexOf('.') < 0) out += ".0";
        }
        return d < 0 ? "-" + out : out;
    }

    /** 짝 없는 서로게이트를 \\ud800 처럼 쓴다 (errors="backslashreplace") */
    static String backslashReplace(String s) {
        if (plain(s)) return s;
        StringBuilder b = new StringBuilder();
        s.codePoints().forEach(c -> {
            if (c >= 0xd800 && c < 0xe000) escape(b, c);
            else b.appendCodePoint(c);
        });
        return b.toString();
    }
}
