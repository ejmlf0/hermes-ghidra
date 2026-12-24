package hermes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 함수들의 사실을 이어 환경 슬롯에 담긴 값을 찾는다. xref.py 의 Resolver 를 옮긴 것이다.
 * 환경은 (만든 함수 id, 명령 오프셋)으로 구분한다.
 */
final class Resolver {
    private record Source(long function, Set<Tup> envs) { }

    private final Map<Long, Facts> facts;
    private final Map<Long, List<Source>> creators = new HashMap<>();
    /** (환경, 슬롯) -> {(저장한 함수 id, 값)} */
    Map<Tup, Set<Tup>> slots = new HashMap<>();
    private final Map<Object, Set<Tup>> up = new HashMap<>();
    private final Set<Tup> active = new HashSet<>();

    Resolver(Map<Long, Facts> facts) {
        this.facts = facts;
        facts.forEach((fid, f) -> {
            for (Facts.Created c : f.created) {
                creators.computeIfAbsent(c.function(), k -> new ArrayList<>()).add(new Source(fid, c.envs()));
            }
        });
        int size = -1;
        while (size != slots.size()) {      // 슬롯에서 꺼낸 함수의 환경(GetClosureEnvironment)은 슬롯을 채워야 풀린다
            size = slots.size();
            up.clear();
            Map<Tup, Set<Tup>> found = new HashMap<>();
            facts.forEach((fid, f) -> {
                for (Facts.SlotStore s : f.slotStores) {
                    for (Tup site : env(fid, s.env())) {
                        Set<Tup> at = found.computeIfAbsent(Tup.of(site, s.slot()), k -> new HashSet<>());
                        for (Tup v : s.vals()) at.add(Tup.of(fid, v));
                    }
                }
            });
            slots = found;
        }
        up.clear();
    }

    /** 환경 값 -> 환경들의 집합 */
    Set<Tup> env(long fid, Tup value) {
        Object base = value.at(1);
        Set<Tup> now;
        if (base == null) {
            now = closureEnv(fid);
        } else if (base instanceof Tup b) {
            Tup key = Tup.of(fid, b);
            if (!active.add(key)) return Set.of();          // 순환
            now = new HashSet<>();
            if (b.is("v")) {                                // 슬롯에 담긴 환경
                Set<Tup> stored = new HashSet<>();
                for (Tup site : env(fid, b.tup(1).tup(1))) {
                    for (Tup x : slots.getOrDefault(Tup.of(site, b.tup(1).at(2)), Set.of())) if (x.tup(1).is("e")) stored.add(x);
                }
                for (Tup x : Tup.ordered(stored)) now.addAll(env(x.num(0), x.tup(1)));
            } else {
                for (Tup v : values(fid, Set.of(b))) if (v.is("f")) now.addAll(closureEnv(v.num(1)));
            }
            active.remove(key);
        } else {
            now = Set.of(Tup.of(fid, base));
        }
        for (long i = value.num(2); i > 0 && !now.isEmpty(); i--) {
            Set<Tup> parents = new HashSet<>();
            for (Tup site : now) parents.addAll(parent(site));
            now = parents;
        }
        return now;
    }

    /** key 의 환경 집합. 순환이 있으면 빈 집합으로 끊는다. */
    private Set<Tup> memo(Object key, List<Source> sources) {
        Set<Tup> known = up.get(key);
        if (known != null) return known;
        up.put(key, Set.of());
        Set<Tup> out = new HashSet<>();
        for (Source s : sources) for (Tup e : Tup.ordered(s.envs)) out.addAll(env(s.function, e));
        up.put(key, out);
        return out;
    }

    private Set<Tup> closureEnv(long fid) { return memo(fid, creators.getOrDefault(fid, List.of())); }

    private Set<Tup> parent(Tup site) {
        return memo(site, List.of(new Source(site.num(0), facts.get(site.num(0)).envs.getOrDefault(site.num(1), Set.of()))));
    }

    /** 값 집합에서 환경 읽기를 풀어 ("f", …)·("g", …) 만 남긴다. */
    Set<Tup> values(long fid, Set<Tup> vals) {
        Set<Tup> out = new HashSet<>(), seen = new HashSet<>();
        List<Tup> todo = new ArrayList<>();
        for (Tup v : vals) todo.add(Tup.of(fid, v));
        while (!todo.isEmpty()) {
            Tup x = todo.remove(todo.size() - 1), v = x.tup(1);
            if (v.is("f") || v.is("g")) {
                out.add(v);
            } else if (v.is("l")) {
                for (Tup site : env(x.num(0), v.tup(1))) {
                    Tup key = Tup.of(site, v.at(2));
                    if (seen.add(key)) todo.addAll(slots.getOrDefault(key, Set.of()));
                }
            }
        }
        return out;
    }
}
