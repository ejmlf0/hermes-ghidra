package hermes;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/** opcode 하나의 형식과 성질. 표는 processor/hermes_opcodes.json 이고, 성질을 나누는 이름은 hbc.py, xref.py 와 같다. */
final class Op {
    static final String[] NO_DST = {"Put", "J", "Ret", "StoreTo", "StoreNP", "Store8", "Store16", "Store32", "DefineOwn",
        "SwitchImm", "UIntSwitchImm", "StringSwitchImm", "IteratorClose", "CacheNewObject",
        "AddOwnPrivateBySym", "FastArrayStore", "FastArrayPush", "FastArrayAppend"};
    static final Set<String> NO_DST_EXACT = Set.of("Throw", "ThrowIfUndefinedInst", "ThrowIfThisInitialized");
    /** 목적지 말고도 결과를 쓰는 오퍼랜드: {번호, 이전 값도 읽는지} */
    static final Map<String, int[][]> EXTRA_WRITES = Map.of(
        "ResumeGenerator", new int[][] {{1, 0}},
        "IteratorBegin", new int[][] {{1, 1}}, "IteratorNext", new int[][] {{1, 1}},
        "GetPNameList", new int[][] {{2, 0}, {3, 0}}, "GetNextPName", new int[][] {{3, 1}},
        "CreateBaseClass", new int[][] {{1, 0}}, "CreateBaseClassLongIndex", new int[][] {{1, 0}},
        "CreateDerivedClass", new int[][] {{1, 0}}, "CreateDerivedClassLongIndex", new int[][] {{1, 0}});
    static final int[][] NO_EXTRA = {};
    /** 인자를 프레임 끝 레지스터로 넘기는 호출 -> 인자 개수 오퍼랜드 번호 */
    static final Map<String, Integer> FRAME_CALLS = Map.of("Call", 2, "CallLong", 2, "Construct", 2, "ConstructLong", 2,
        "CallBuiltin", 2, "CallBuiltinLong", 2, "CallDirect", 1, "CallDirectLongIndex", 1, "CallWithNewTarget", 3);
    static final Set<String> SWITCH_OPS = Set.of("SwitchImm", "UIntSwitchImm", "StringSwitchImm");
    static final Set<String> END_OPS = Set.of("Ret", "Throw", "Unreachable", "Jmp", "JmpLong",
        "SwitchImm", "UIntSwitchImm", "StringSwitchImm");
    static final String[] CLOSURE_OPS = {"CreateClosure", "CreateGeneratorClosure", "CreateAsyncClosure",
        "CreateGenerator", "CreateBaseClass", "CreateDerivedClass"};

    /** 레지스터 값 추적(Xref)에서 하는 일 */
    enum Act {
        NONE, MOV, CLOSURE, STRING, NUMBER, DOUBLE, GLOBAL, PARAM, PROP_LOAD, INDEX_LOAD, NEW_OBJECT, NEW_ARRAY, CALL,
        ENV_LOAD, NEW_ENV, ENV_OUTER, ENV_PARENT, ENV_OF_CLOSURE, ENV_STORE, PROP_STORE, SLOT_STORE, VAL_STORE,
        ELEMENT_STORE, GETTER_STORE, RET, THIS, COERCE_THIS, SELECT_THIS, MAKE_THIS, CONSTRUCT, NEW_TARGET, NEW_WITH_PARENT
    }

    final String name;
    final String[] types, meanings;
    final int size;                 // opcode 를 뺀 길이
    final int[] regs;               // 레지스터 오퍼랜드의 번호들
    final int stringId, functionId; // 첫 string_id, function_id 오퍼랜드. 없으면 -1
    final boolean closure, classOp, derivedClass, generator, call, anyCall, end, isSwitch, hasDst, readsDst, topLevelEnv, byVal;
    final int[][] extra;
    final Integer frameCall;
    final Act act;

    Op(String name, String[] types, String[] meanings) {
        this.name = name;
        this.types = types;
        this.meanings = meanings;
        int n = 0, r = 0, sid = -1, fid = -1;
        int[] rs = new int[types.length];
        for (int i = 0; i < types.length; i++) {
            n += width(types[i]);
            if (types[i].startsWith("Reg")) rs[r++] = i;
            if (sid < 0 && "string_id".equals(meanings[i])) sid = i;
            if (fid < 0 && "function_id".equals(meanings[i])) fid = i;
        }
        size = n;
        regs = java.util.Arrays.copyOf(rs, r);
        stringId = sid;
        functionId = fid;
        closure = starts(CLOSURE_OPS);
        classOp = starts("CreateBaseClass", "CreateDerivedClass");
        derivedClass = starts("CreateDerivedClass");
        generator = is("CreateGenerator", "CreateGeneratorLongIndex");
        anyCall = starts("Call", "Construct");
        call = anyCall && !starts("CallDirect", "CallBuiltin", "CallRequire");
        end = END_OPS.contains(name);
        isSwitch = SWITCH_OPS.contains(name);
        hasDst = types.length > 0 && types[0].startsWith("Reg") && !NO_DST_EXACT.contains(name) && !starts(NO_DST);
        readsDst = name.startsWith("ReifyArguments");
        extra = EXTRA_WRITES.getOrDefault(name, NO_EXTRA);
        frameCall = FRAME_CALLS.get(name);
        topLevelEnv = name.equals("CreateTopLevelEnvironment");
        byVal = name.equals("GetByVal");
        act = act();
    }

    private Act act() {
        if (is("Mov", "MovLong")) return Act.MOV;
        if (closure) return Act.CLOSURE;
        if (starts("LoadConstString")) return Act.STRING;
        if (is("LoadConstUInt8", "LoadConstInt", "LoadConstZero")) return Act.NUMBER;
        if (is("LoadConstDouble")) return Act.DOUBLE;
        if (is("GetGlobalObject")) return Act.GLOBAL;
        if (is("LoadParam", "LoadParamLong")) return Act.PARAM;
        if (starts("GetById", "TryGetById")) return Act.PROP_LOAD;
        if (is("GetByVal", "GetByIndex")) return Act.INDEX_LOAD;
        if (is("LoadThisNS")) return Act.THIS;
        if (is("CoerceThisNS")) return Act.COERCE_THIS;
        if (is("CreateThis", "CreateThisForNew", "CreateThisForSuper")) return Act.MAKE_THIS;
        if (is("SelectObject")) return Act.SELECT_THIS;
        if (is("GetNewTarget")) return Act.NEW_TARGET;
        if (is("NewObjectWithParent")) return Act.NEW_WITH_PARENT;
        if (starts("NewObject")) return Act.NEW_OBJECT;
        if (starts("NewArray")) return Act.NEW_ARRAY;
        if (is("Construct", "ConstructLong")) return Act.CONSTRUCT;
        if (call) return Act.CALL;
        if (starts("LoadFromEnvironment")) return Act.ENV_LOAD;
        if (is("CreateEnvironment", "CreateInnerEnvironment", "CreateFunctionEnvironment", "CreateTopLevelEnvironment")) {
            return Act.NEW_ENV;
        }
        if (is("GetParentEnvironment") || is("GetEnvironment") && regs.length == 1) return Act.ENV_OUTER;
        if (is("GetEnvironment")) return Act.ENV_PARENT;
        if (is("GetClosureEnvironment")) return Act.ENV_OF_CLOSURE;
        if (starts("StoreToEnvironment")) return Act.ENV_STORE;
        if (starts("PutById", "TryPutById", "PutNewOwnById", "PutNewOwnNEById", "PutOwnById", "DefineOwnById")) {
            return Act.PROP_STORE;
        }
        if (starts("PutOwnBySlotIdx")) return Act.SLOT_STORE;
        if (starts("PutByVal", "PutOwnByVal", "DefineOwnByVal") && regs.length >= 3) return Act.VAL_STORE;
        if (starts("PutOwnByIndex", "DefineOwnByIndex", "DefineOwnInDenseArray")) return Act.ELEMENT_STORE;
        if (is("PutOwnGetterSetterByVal", "DefineOwnGetterSetterByVal")) return Act.GETTER_STORE;
        if (is("Ret")) return Act.RET;
        return Act.NONE;
    }

    boolean starts(String... prefixes) {
        for (String p : prefixes) if (name.startsWith(p)) return true;
        return false;
    }

    private boolean is(String... names) {
        for (String n : names) if (name.equals(n)) return true;
        return false;
    }

    static int width(String type) {
        switch (type) {
            case "Reg8": case "UInt8": case "Addr8": return 1;
            case "UInt16": return 2;
            case "Double": return 8;
            default: return 4;
        }
    }

    // ---- 표 ----
    private static Map<Integer, JsonArray> table;

    private static synchronized Map<Integer, JsonArray> table() throws IOException {
        if (table == null) {
            Map<Integer, JsonArray> t = new TreeMap<>();
            try (InputStream in = Op.class.getResourceAsStream("hermes_opcodes.json")) {
                if (in == null) throw new IOException("opcode 표(hermes_opcodes.json)가 확장에 없습니다");
                JsonObject versions = JsonParser.parseReader(new InputStreamReader(in, StandardCharsets.UTF_8))
                    .getAsJsonObject().getAsJsonObject("versions");
                for (String v : versions.keySet()) {
                    t.put(Integer.parseInt(v), versions.getAsJsonObject(v).getAsJsonArray("opcodes"));
                }
            }
            table = t;
        }
        return table;
    }

    static Set<Integer> versions() throws IOException { return table().keySet(); }

    /** 그 버전의 opcode 들. 표가 없는 버전이면 null. */
    static Op[] load(int version) throws IOException {
        JsonArray rows = table().get(version);
        if (rows == null) return null;
        Op[] out = new Op[rows.size()];
        for (int i = 0; i < out.length; i++) {
            JsonArray e = rows.get(i).getAsJsonArray();
            String[] types = strings(e.get(1).getAsJsonArray());
            out[i] = new Op(e.get(0).getAsString(), types,
                e.size() > 2 ? strings(e.get(2).getAsJsonArray()) : new String[types.length]);
        }
        return out;
    }

    private static String[] strings(JsonArray a) {
        String[] out = new String[a.size()];
        for (int i = 0; i < out.length; i++) {
            JsonElement x = a.get(i);
            out[i] = x.isJsonNull() ? null : x.getAsString();
        }
        return out;
    }
}
