package hermes;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

/**
 * 변환기(xref.py, flow.py)가 값과 노드로 쓰는 파이썬 튜플. 정수는 모두 Long 으로 맞춰 담는다.
 * 정렬은 파이썬 repr 문자열 순서를 그대로 따른다. 그래야 변환기와 결과가 같다.
 */
final class Tup {
    private final Object[] items;
    private final int hash;
    private String repr;

    private Tup(Object[] items) {
        this.items = items;
        this.hash = Arrays.hashCode(items);
    }

    static Tup of(Object... items) {
        for (int i = 0; i < items.length; i++) {
            if (items[i] instanceof Integer n) items[i] = n.longValue();
        }
        return new Tup(items);
    }

    Object at(int i) { return items[i]; }
    long num(int i) { return (Long) items[i]; }
    String str(int i) { return (String) items[i]; }
    Tup tup(int i) { return (Tup) items[i]; }
    /** 첫 항목이 종류를 나타내는 튜플의 종류. */
    String kind() { return (String) items[0]; }
    boolean is(String kind) { return kind.equals(items[0]); }
    int size() { return items.length; }

    @Override
    public boolean equals(Object o) {
        return this == o || o instanceof Tup t && hash == t.hash && Arrays.equals(items, t.items);
    }

    @Override
    public int hashCode() { return hash; }

    @Override
    public String toString() {
        if (repr == null) {
            StringBuilder b = new StringBuilder("(");
            for (int i = 0; i < items.length; i++) {
                if (i > 0) b.append(", ");
                Object x = items[i];
                b.append(x == null ? "None" : x instanceof String s ? Py.repr(s)
                    : x instanceof Double d ? Py.repr(d) : x instanceof Boolean t ? (t ? "True" : "False") : x.toString());
            }
            repr = b.append(items.length == 1 ? ",)" : ")").toString();
        }
        return repr;
    }

    /** 값 집합을 늘 같은 순서로. */
    static Collection<Tup> ordered(Collection<Tup> vals) {
        if (vals.size() < 2) return vals;
        List<Tup> out = new ArrayList<>(vals);
        out.sort((a, b) -> Py.compare(a.toString(), b.toString()));
        return out;
    }
}
