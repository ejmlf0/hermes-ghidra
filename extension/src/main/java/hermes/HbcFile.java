package hermes;

import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Hermes 바이트코드(HBC) 파서·디스어셈블러. hbc.py 를 자바로 옮긴 것이다.
 * 파일 구조는 facebook/hermes(MIT)의 BytecodeFileFormat.h / SerializedLiteralParser.h 를 따른다.
 */
final class HbcFile {
    static final byte[] MAGIC = {(byte) 0xc6, 0x1f, (byte) 0xbc, 0x03, (byte) 0xc1, 0x03, 0x19, 0x1f};
    private static final String BAD = "(손상되었거나 지원하지 않는 형식)";

    static final class Func {
        int id;
        long offset, size, paramCount, frameSize, nameId, infoOffset = -1;
        int flags;
        String name = "";
    }

    /** offset: 함수 시작 기준. v: 오퍼랜드 값 (Double 은 비트 그대로) */
    static final class Insn {
        final int offset;
        final Op op;
        final long[] v;

        Insn(int offset, Op op, long[] v) {
            this.offset = offset;
            this.op = op;
            this.v = v;
        }

        int size() { return op.size + 1; }
        long reg(int i) { return v[op.regs[i]]; }
        boolean isAddr(int i) { return op.types[i].startsWith("Addr"); }
    }

    /** 직렬화된 리터럴 하나. kind: s 문자열 id(Long), n 수(Long 또는 Double), u undefined, z null, b 참거짓 */
    record Lit(char kind, Object value) { }

    /** 객체(keys 있음) 또는 배열 리터럴 */
    record Literal(List<Lit> keys, List<Lit> values) {
        String kind() { return keys == null ? "Array" : "Object"; }
    }

    record Handler(long start, long end, long target) { }

    record Switch(long fallback, List<long[]> cases) { }

    record Text(long start, long size, boolean utf16) { }

    final byte[] data;
    final int version;
    final List<Func> functions = new ArrayList<>();
    final List<String> strings = new ArrayList<>();
    final List<Text> layout = new ArrayList<>();
    final List<Boolean> isIdentifier = new ArrayList<>();
    private final ByteBuffer buf;
    private final Op[] opcodes;
    private final Map<String, Long> header = new HashMap<>(), segments = new HashMap<>();
    private int smallHeader;

    /** 매직이 맞으면 HBC 버전, 아니면 -1 */
    static int versionOf(byte[] head) {
        if (head.length < 12) return -1;
        for (int i = 0; i < MAGIC.length; i++) if (head[i] != MAGIC[i]) return -1;
        return ByteBuffer.wrap(head).order(ByteOrder.LITTLE_ENDIAN).getInt(8);
    }

    HbcFile(byte[] data) throws IOException {
        this.data = data;
        buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        if (data.length < 8 || versionOf(java.util.Arrays.copyOf(data, 12)) == -1) {
            throw new HbcException("Hermes 바이트코드가 아닙니다 (매직 불일치)");
        }
        if (data.length < 128) throw new HbcException("파일이 헤더(128바이트)보다 짧습니다 (잘린 파일)");
        version = buf.getInt(8);
        opcodes = Op.load(version);
        if (opcodes == null) throw new HbcException("v" + version + " opcode 표가 없습니다");
        try {
            parseHeader();
            parseLayout();
            parseFunctions();
            parseStrings();
        } catch (IndexOutOfBoundsException | BufferUnderflowException | IllegalArgumentException e) {
            throw new HbcException("헤더나 테이블이 파일 범위를 벗어남 " + BAD);
        }
    }

    // ---- 기본 읽기 ----
    private int at(long off) {
        if (off < 0 || off >= data.length) throw new IndexOutOfBoundsException();
        return (int) off;
    }

    private long u32(long off) { return buf.getInt(at(off)) & 0xffffffffL; }
    private int u8(long off) { return data[at(off)] & 0xff; }
    private long count(String name) { return header.get(name); }

    // ---- 헤더 ----
    private void parseHeader() {
        int v = version;
        List<String> names = new ArrayList<>(v < 56     // 문자열 종류 표(stringKinds)가 없던 형식
            ? List.of("fileLength", "globalCodeIndex", "functionCount", "stringCount", "overflowStringCount",
                "identifierCount", "stringStorageSize")
            : List.of("fileLength", "globalCodeIndex", "functionCount", "stringKindCount", "identifierCount",
                "stringCount", "overflowStringCount", "stringStorageSize"));
        if (v >= 87) names.addAll(List.of("bigIntCount", "bigIntStorageSize"));
        names.addAll(List.of("regExpCount", "regExpStorageSize"));
        names.addAll(v < 97 ? List.of("arrayBufferSize", "objKeyBufferSize", "objValueBufferSize")
            : List.of("literalValueBufferSize", "objKeyBufferSize", "objShapeTableCount"));
        header.put("stringKindCount", 0L);
        for (int i = 0; i < names.size(); i++) header.put(names.get(i), u32(32 + i * 4));
    }

    private long pos;

    private void take(String name, long size) {
        pos += -pos & 3;
        segments.put(name, pos);
        pos += size;
    }

    /** 각 세그먼트의 파일 오프셋. 헤더는 128바이트, 이후 세그먼트는 4바이트 정렬. */
    private void parseLayout() throws HbcException {
        pos = 128;
        smallHeader = version >= 97 ? 12 : 16;
        take("functions", count("functionCount") * smallHeader);
        if (version < 56) {
            take("smallStrings", count("stringCount") * 4);
            take("overflowStrings", count("overflowStringCount") * 8);
            take("identifierHashes", count("identifierCount") * 4);
        } else {
            take("stringKinds", count("stringKindCount") * 4);
            take("identifierHashes", count("identifierCount") * 4);
            take("smallStrings", count("stringCount") * 4);
            take("overflowStrings", count("overflowStringCount") * 8);
        }
        take("stringStorage", count("stringStorageSize"));
        if (version < 97) {
            take("arrayBuffer", count("arrayBufferSize"));
            take("objKeyBuffer", count("objKeyBufferSize"));
            take("objValueBuffer", count("objValueBufferSize"));
        } else {
            take("literalValueBuffer", count("literalValueBufferSize"));
            take("objKeyBuffer", count("objKeyBufferSize"));
            take("objShapeTable", count("objShapeTableCount") * 8);
        }
        if (segments.get("stringStorage") + count("stringStorageSize") > data.length) {
            throw new HbcException("세그먼트가 파일 범위를 벗어남 " + BAD);
        }
    }

    // ---- 함수 헤더 ----
    private void parseFunctions() {
        long base = segments.get("functions");
        for (int i = 0; i < count("functionCount"); i++) {
            long off = base + (long) i * smallHeader;
            Func f = new Func();
            f.id = i;
            long w0 = u32(off), w1 = u32(off + 4);
            f.offset = w0 & 0x1FFFFFF;
            long large = -1;
            if (version <= 96) {
                long w2 = u32(off + 8);
                f.flags = u8(off + 15);
                f.paramCount = w0 >> 25;
                f.size = w1 & 0x7FFF;
                f.nameId = w1 >> 15;
                f.frameSize = w2 >> 25;
                f.infoOffset = w2 & 0x1FFFFFF;
                if ((f.flags & 0x20) != 0) large = f.infoOffset << 16 | f.offset;
            } else {
                f.flags = u8(off + 11);
                f.frameSize = u8(off + 8);
                if (version == 97) {
                    f.paramCount = w0 >> 25;
                    f.size = w1 & 0x7FFF;
                    f.nameId = w1 >> 15;
                    if ((f.flags & 0x20) != 0) large = f.nameId << 16 | f.offset & 0xFFFF;
                } else {
                    f.paramCount = w0 >> 25 & 0x1F;
                    f.size = w1 & 0x3FFF;
                    f.nameId = w1 >> 14 & 0xFF;
                    if ((f.flags & 0x20) != 0) large = f.nameId << 24 | f.offset & 0xFFFFFF;
                }
            }
            if (large >= 0) largeHeader(f, large);
            functions.add(f);
        }
    }

    private void largeHeader(Func f, long off) {
        // v98 부터: Offset, ParamCount, LoopDepth, BytecodeSize, FunctionName, NumberRegCount, NonPtrRegCount, FrameSize
        int size = version >= 98 ? 3 : 2, frame = version >= 98 ? 7 : version == 97 ? 4 : 5;
        long flagOff = off + (version <= 96 ? 30 : version == 97 ? 22 : version == 98 ? 36 : 35);
        f.offset = u32(off);
        f.paramCount = u32(off + 4);
        f.size = u32(off + size * 4);
        f.nameId = u32(off + size * 4 + 4);
        f.frameSize = u32(off + frame * 4);
        f.infoOffset = flagOff + 1;             // 예외 표는 큰 헤더 바로 뒤 (4바이트 정렬)
        f.flags = u8(flagOff);
    }

    /** 예외 처리 표. 함수 시작 기준 상대 오프셋이고, 안쪽 try 가 먼저 나온다. */
    List<Handler> handlers(Func f) throws HbcException {
        List<Handler> out = new ArrayList<>();
        if ((f.flags & 0x08) == 0 || f.infoOffset < 0) return out;
        long p = f.infoOffset + (-f.infoOffset & 3);
        try {
            long n = u32(p);
            if (n > f.size) throw new HbcException("함수 #" + f.id + ": 예외 처리 표가 손상됨");
            for (int i = 0; i < n; i++) {
                out.add(new Handler(u32(p + 4 + i * 12), u32(p + 8 + i * 12), u32(p + 12 + i * 12)));
            }
        } catch (IndexOutOfBoundsException e) {
            throw new HbcException("함수 #" + f.id + ": 예외 처리 표가 파일 범위를 벗어남");
        }
        return out;
    }

    /** switch 점프 테이블. 대상은 함수 시작 기준. StringSwitchImm 의 case 값은 string_id, 나머지는 정수. */
    Switch switchTable(Func f, Insn ins) throws HbcException {
        long[] v = ins.v;
        boolean text = ins.op.name.equals("StringSwitchImm");
        long rel = text ? v[2] : v[1], fallback = text ? v[3] : v[2], n = text ? v[4] : v[4] - v[3] + 1;
        long p = f.offset + ins.offset + rel;
        p += -p & 3;
        int step = text ? 8 : 4;
        if (n < 0 || p + n * step > data.length) {
            throw new HbcException(String.format("함수 #%d +0x%x: switch 표가 파일 범위를 벗어남", f.id, ins.offset));
        }
        List<long[]> cases = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            long q = p + (long) i * step;
            cases.add(text ? new long[] {u32(q), ins.offset + (long) (int) u32(q + 4)}
                : new long[] {v[3] + i, ins.offset + (long) (int) u32(q)});
        }
        return new Switch(ins.offset + fallback, cases);
    }

    // ---- 레지스터 사용과 제어 흐름 ----
    /** 이 함수가 호출할 때 this 를 넣는 레지스터 번호. 프레임이 작아 호출할 수 없으면 -1. */
    long thisReg(Func f) {
        long r = f.frameSize - (version < 97 ? 7 : 8);
        return r >= 0 ? r : -1;
    }

    /** {읽는 레지스터, 쓰는 레지스터} */
    private List<Set<Long>> effects(Func f, Insn ins) {
        Op op = ins.op;
        Set<Integer> reads = new HashSet<>(), writes = new HashSet<>();
        for (int i : op.regs) reads.add(i);
        if (op.hasDst) {
            writes.add(0);
            if (!op.readsDst) reads.remove(0);
        }
        for (int[] x : op.extra) {
            writes.add(x[0]);
            if (x[1] == 0) reads.remove(x[0]);
        }
        Set<Long> r = new HashSet<>(), w = new HashSet<>();
        for (int i : reads) r.add(ins.v[i]);
        for (int i : writes) w.add(ins.v[i]);
        long top = thisReg(f);
        if (op.frameCall != null && top >= 0) {
            long n = Math.min(ins.v[op.frameCall], top + 1);
            for (long k = op.name.startsWith("CallBuiltin") ? 1 : 0; k < n; k++) r.add(top - k);
        } else if (op.name.equals("CallWithNewTargetLong") && top >= 0) {
            for (long k = 0; k <= top; k++) r.add(k);       // 인자 개수가 레지스터에 있어 모두 읽는다고 본다
        }
        return List.of(r, w);
    }

    static Map<Long, Integer> index(List<Insn> code) {
        Map<Long, Integer> at = new HashMap<>();
        for (int i = 0; i < code.size(); i++) at.put((long) code.get(i).offset, i);
        return at;
    }

    /**
     * 디컴파일러에 catch 로 가는 흐름을 넣을 지점 {명령 오프셋, 핸들러 오프셋}.
     * 핸들러가 받는 레지스터 값이 달라지는 곳(그 try 에 처음 들어온 곳, 핸들러가 읽는 레지스터를 쓴 직후)에만 넣는다.
     */
    List<long[]> catchPoints(Func f, List<Insn> code) throws HbcException {
        List<long[]> points = new ArrayList<>();
        List<Handler> table = handlers(f);
        if (table.isEmpty() || code.isEmpty()) return points;
        Map<Long, Integer> index = index(code);
        int n = code.size();
        long[] active = new long[n];
        List<List<Set<Long>>> effects = new ArrayList<>();
        List<int[]> succ = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Insn ins = code.get(i);
            active[i] = -1;
            for (Handler h : table) {
                if (h.start <= ins.offset && ins.offset < h.end && index.containsKey(h.target)) {
                    active[i] = h.target;
                    break;
                }
            }
            effects.add(effects(f, ins));
            List<Long> out = new ArrayList<>();
            if (!ins.op.end) out.add((long) ins.offset + ins.size());
            out.addAll(branches(f, ins));
            if (active[i] >= 0) out.add(active[i]);
            succ.add(out.stream().filter(index::containsKey).mapToInt(index::get).toArray());
        }
        List<Set<Long>> live = new ArrayList<>();           // 명령 직전에 살아 있는 레지스터
        for (int i = 0; i < n; i++) live.add(new HashSet<>());
        for (boolean changed = true; changed;) {
            changed = false;
            for (int i = n - 1; i >= 0; i--) {
                Set<Long> now = new HashSet<>();
                for (int j : succ.get(i)) now.addAll(live.get(j));
                now.removeAll(effects.get(i).get(1));
                now.addAll(effects.get(i).get(0));
                if (active[i] >= 0) now.addAll(live.get(index.get(active[i])));     // 쓰기 전에 빠져나갈 수 있다
                if (!now.equals(live.get(i))) {
                    live.set(i, now);
                    changed = true;
                }
            }
        }
        long prev = -1;
        for (int i = 0; i < n; i++) {
            long t = active[i];
            if (t >= 0 && (t != prev
                    || !java.util.Collections.disjoint(effects.get(i - 1).get(1), live.get(index.get(t))))) {
                points.add(new long[] {code.get(i).offset, t});
            }
            prev = t;
        }
        return points;
    }

    /** 분기 대상들 (함수 시작 기준). switch 는 기본 대상이 먼저 나온다. */
    List<Long> branches(Func f, Insn ins) throws HbcException {
        List<Long> out = new ArrayList<>();
        if (ins.op.isSwitch) {
            Switch s = switchTable(f, ins);
            out.add(s.fallback);
            for (long[] c : s.cases) out.add(c[1]);
        } else {
            addAddresses(ins, out);
        }
        return out;
    }

    static void addAddresses(Insn ins, List<Long> out) {
        for (int i = 0; i < ins.v.length; i++) if (ins.isAddr(i)) out.add(ins.offset + ins.v[i]);
    }

    // ---- 문자열 ----
    private void parseStrings() throws HbcException {
        long small = segments.get("smallStrings"), overflow = segments.get("overflowStrings"),
            base = segments.get("stringStorage");
        for (int i = 0; i < count("stringCount"); i++) {
            long e = u32(small + i * 4L), off, len = e >> 24;
            boolean utf16 = (e & 1) != 0;
            if (version >= 56) {
                off = e >> 1 & 0x7FFFFF;
            } else {
                off = e >> 2 & 0x3FFFFF;
                isIdentifier.add((e & 2) != 0);
            }
            if (len == 0xFF) {
                long at = overflow + off * 8;
                off = u32(at);
                len = u32(at + 4);
            }
            long size = len * (utf16 ? 2 : 1), start = base + off;
            int from = (int) Math.min(start, data.length), to = (int) Math.min(start + size, data.length);
            strings.add(utf16 ? utf16(from, to) : new String(data, from, to - from, StandardCharsets.ISO_8859_1));
            layout.add(new Text(start, size, utf16));
        }
        if (version >= 56) {
            // string kind (런 길이 인코딩): 상위 비트 = 종류(0 이면 String, 아니면 Identifier), 나머지 = 개수
            int bits = version <= 70 ? 30 : 31;             // v70 까지는 종류가 2비트 (Predefined 포함)
            long kinds = segments.get("stringKinds");
            for (int i = 0; i < count("stringKindCount"); i++) {
                long e = u32(kinds + i * 4L), n = e & (1L << bits) - 1;
                if (isIdentifier.size() + n > strings.size()) {
                    throw new HbcException("문자열 종류 표가 문자열 개수와 맞지 않음 " + BAD);
                }
                for (long k = 0; k < n; k++) isIdentifier.add(e >> bits != 0);
            }
            while (isIdentifier.size() < strings.size()) isIdentifier.add(false);
        }
        for (Func f : functions) f.name = string(f.nameId, "");
    }

    /** 짝 없는 서로게이트도 그대로 둔다 (String 디코더는 바꿔 버린다) */
    private String utf16(int from, int to) {
        char[] c = new char[(to - from) / 2];
        for (int i = 0; i < c.length; i++) c[i] = buf.getChar(from + i * 2);
        return new String(c);
    }

    String string(long id, String missing) {
        return id >= 0 && id < strings.size() ? strings.get((int) id) : missing;
    }

    // ---- 디스어셈블 ----
    List<Insn> disassemble(Func f) throws HbcException {
        long end = f.offset + f.size;
        if (end > data.length) throw new HbcException("함수 #" + f.id + ": 코드가 파일 범위를 벗어남");
        List<Insn> out = new ArrayList<>();
        for (int p = (int) f.offset; p < end;) {
            int opcode = data[p] & 0xff, at = (int) (p - f.offset);
            if (opcode >= opcodes.length) {
                throw new HbcException(String.format("함수 #%d +0x%x: 알 수 없는 opcode 0x%02x", f.id, at, opcode));
            }
            Op op = opcodes[opcode];
            p++;
            if (p + op.size > end) {
                throw new HbcException(String.format("함수 #%d +0x%x: 명령이 함수 끝을 넘어감", f.id, at));
            }
            long[] v = new long[op.types.length];
            for (int i = 0; i < v.length; i++) {
                String t = op.types[i];
                switch (t) {
                    case "Reg8": case "UInt8": v[i] = data[p] & 0xff; break;
                    case "Addr8": v[i] = data[p]; break;
                    case "UInt16": v[i] = buf.getShort(p) & 0xffff; break;
                    case "Addr32": case "Imm32": v[i] = buf.getInt(p); break;
                    case "Double": v[i] = buf.getLong(p); break;
                    default: v[i] = buf.getInt(p) & 0xffffffffL;
                }
                p += Op.width(t);
            }
            out.add(new Insn(at, op, v));
        }
        return out;
    }

    // ---- 리터럴 버퍼 ----
    private List<Lit> literals(String segment, long offset, long count) {
        long p = segments.get(segment) + offset;
        List<Lit> out = new ArrayList<>();
        while (count > 0) {
            int tag = u8(p++), kind = tag & 0x70;
            long n = tag & 0x0F;
            if ((tag & 0x80) != 0) n = n << 8 | u8(p++);
            n = Math.min(n, count);
            count -= n;
            for (long i = 0; i < n; i++) {
                switch (kind) {
                    case 0x50: out.add(new Lit('s', (long) (buf.getShort(at(p)) & 0xffff))); p += 2; break;
                    case 0x40: out.add(new Lit('s', u32(p))); p += 4; break;
                    case 0x60:                              // v97 까지 ByteString, v98 부터 Undefined
                        out.add(version <= 97 ? new Lit('s', (long) u8(p++)) : new Lit('u', null));
                        break;
                    case 0x30: out.add(new Lit('n', buf.getDouble(at(p)))); p += 8; break;
                    case 0x70: out.add(new Lit('n', (long) buf.getInt(at(p)))); p += 4; break;
                    case 0x00: out.add(new Lit('z', null)); break;
                    default: out.add(new Lit('b', kind == 0x10));
                }
            }
        }
        return out;
    }

    /** NewObjectWithBuffer / NewArrayWithBuffer 의 리터럴. 해당 없거나 읽을 수 없으면 null. */
    Literal literal(Insn ins) {
        String name = ins.op.name;
        boolean array = name.startsWith("NewArrayWithBuffer");
        if (!array && !name.startsWith("NewObjectWithBuffer")) return null;
        long[] v = ins.v;
        try {
            if (array) return new Literal(null, literals(version < 97 ? "arrayBuffer" : "literalValueBuffer", v[3], v[2]));
            if (version < 97) {
                return new Literal(literals("objKeyBuffer", v[3], v[2]), literals("objValueBuffer", v[4], v[2]));
            }
            // NewObjectWithBufferAndParent 는 그 앞에 부모 레지스터가 더 있다
            long shape = segments.get("objShapeTable") + v[v.length - 2] * 8, n = u32(shape + 4);
            return new Literal(literals("objKeyBuffer", u32(shape), n), literals("literalValueBuffer", v[v.length - 1], n));
        } catch (IndexOutOfBoundsException | BufferUnderflowException e) {
            return null;
        }
    }

    private String literalText(Lit x) {
        switch (x.kind) {
            case 's':
                return "'" + string((Long) x.value, "?").replace("\\", "\\\\").replace("'", "\\'")
                    .replace("\n", "\\n").replace("\r", "\\r") + "'";
            case 'n':
                if (x.value instanceof Double d) {
                    return d == Math.rint(d) && Math.abs(d) < 1e15 ? Long.toString(d.longValue()) : Py.repr(d);
                }
                return x.value.toString();
            case 'u': return "undefined";
            case 'z': return "null";
            default: return x.value.toString();
        }
    }

    String literalText(Literal lit) {
        StringBuilder b = new StringBuilder(lit.keys == null ? "[" : "{");
        int n = lit.keys == null ? lit.values.size() : Math.min(lit.keys.size(), lit.values.size());
        for (int i = 0; i < n; i++) {
            if (i > 0) b.append(", ");
            if (lit.keys != null) b.append(literalText(lit.keys.get(i))).append(": ");
            b.append(literalText(lit.values.get(i)));
        }
        return b.append(lit.keys == null ? "]" : "}").toString();
    }

    /** 객체 리터럴의 속성들 {이름(String) 또는 이름이 아닌 키(Tup): 값} */
    Map<Object, Lit> fields(Literal lit) {
        Map<Object, Lit> out = new LinkedHashMap<>();
        if (lit == null) return out;
        for (int i = 0; i < Math.min(lit.keys.size(), lit.values.size()); i++) {
            Lit k = lit.keys.get(i);
            Object key = k.kind == 's' && (Long) k.value < strings.size() ? string((Long) k.value, "")
                : Tup.of(String.valueOf(k.kind), k.value instanceof Double d && d == Math.rint(d)
                    && Math.abs(d) < 1e15 ? (Object) d.longValue() : k.value);
            out.put(key, lit.values.get(i));
        }
        return out;
    }
}
