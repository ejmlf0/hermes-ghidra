// Hermes 번들 메타(hermes_ghidra.json)를 읽어 함수 시작점마다 디스어셈블하고,
// 함수 생성·라벨·주석(크기/호출 수/클로저/문자열/객체·배열 리터럴)·북마크를 붙이고,
// 문자열 데이터를 정의한 뒤 상호참조(문자열 READ, 클로저 DATA, 호출 COMPUTED_CALL)를 만든다.
//
// 선행: hermes_image.bin 을 Raw Binary, Language Hermes:LE:32:vNN, Base 0x0 으로 임포트 후 CodeBrowser 로 연다.
// 실행: Script Manager > HermesImportDisasm.java > hermes_ghidra.json 선택
//       (headless: -postScript HermesImportDisasm.java <json 경로> [force])
//       번들과 다른 버전의 Language 로 임포트했으면 멈춘다. force 를 주면 그대로 진행한다.
//@category Hermes

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.UnicodeDataType;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.ProgramContext;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class HermesImportDisasm extends GhidraScript {
    private static final int MAX_SHARED = 20;     // 함수 주석에 적는 "같은 코드" 줄 수

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            println("[!] CodeBrowser 에서 프로그램을 먼저 여세요.");
            return;
        }
        String[] args = getScriptArgs();
        File jf = args.length > 0 ? new File(args[0]) : askFile("hermes_ghidra.json 선택", "Open");
        JsonObject root = JsonParser.parseString(
            new String(Files.readAllBytes(jf.toPath()), StandardCharsets.UTF_8)).getAsJsonObject();

        String lang = currentProgram.getLanguageID().getIdAsString();
        if (root.has("language_id") && !lang.equals(root.get("language_id").getAsString())) {
            // 버전마다 opcode 번호가 달라 전체가 엉뚱하게 해석된다
            String msg = "프로그램 언어(" + lang + ")와 번들 버전(" + root.get("language_id").getAsString() + ")이 다릅니다.";
            boolean force = args.length > 1 && args[1].equals("force");
            if (!force && (isRunningHeadless() || !askYesNo("Hermes 버전이 다름",
                    msg + "\n명령어가 엉뚱하게 해석됩니다. 그래도 진행할까요?"))) {
                throw new IllegalStateException(msg + " 맞는 Language 로 다시 임포트하세요.");
            }
            println("[!] 경고: " + msg);
        }
        annotate(root);
    }

    /** currentProgram 에 root(hermes_ghidra.json 의 내용)를 적용한다. Ghidra 확장의 로더도 이 메서드를 쓴다. */
    void annotate(JsonObject root) throws Exception {
        JsonArray funcs = root.getAsJsonArray("functions");
        Address base = currentProgram.getMemory().getMinAddress();
        long span = currentProgram.getMemory().getMaxAddress().getOffset() - base.getOffset();
        Map<Long, String> nameById = new HashMap<>();
        for (JsonElement e : funcs) {
            JsonObject f = e.getAsJsonObject();
            nameById.put(f.get("id").getAsLong(), name(f));
        }
        println("[*] functions: " + funcs.size());

        // React Native 모듈: 함수 id -> "module 663  requires: 1, 11"
        Map<Long, String> modules = new HashMap<>();
        if (root.has("modules")) {
            for (JsonElement e : root.getAsJsonArray("modules")) {
                JsonArray m = e.getAsJsonArray(), deps = m.get(2).getAsJsonArray();
                StringBuilder t = new StringBuilder("\nmodule ").append(m.get(0).getAsLong());
                for (int k = 0; k < Math.min(30, deps.size()); k++) {
                    t.append(k == 0 ? "  requires: " : ", ")
                     .append(deps.get(k).isJsonNull() ? "?" : deps.get(k).getAsString());
                }
                if (deps.size() > 30) t.append(", ...");
                if (m.size() > 3 && m.get(3).getAsJsonArray().size() > 0) {
                    JsonArray names = m.get(3).getAsJsonArray();
                    t.append("\nexports: ");
                    for (int k = 0; k < Math.min(20, names.size()); k++) {
                        t.append(k == 0 ? "" : ", ").append(names.get(k).getAsString());
                    }
                    if (names.size() > 20) t.append(", ...");
                }
                modules.merge(m.get(1).getAsLong(), t.toString(), String::concat);
            }
        }

        // 0) 프로세서가 쓰는 컨텍스트: 호출 인자 레지스터 위치, catch 블록 주소 (디스어셈블 전에 넣어야 한다)
        if (!setContexts(funcs, base, span)) {
            println("[!] 경고: 프로세서 모듈이 예전 버전입니다. gen_hermes_sleigh.py 로 다시 만들어 설치하세요. "
                + "(호출 인자·switch·catch 가 디컴파일 결과에서 빠집니다)");
        }

        // 1) 함수 시작점마다 디스어셈블
        int ok = 0, fail = 0, i = 0;
        for (JsonElement e : funcs) {
            monitor.checkCancelled();
            JsonObject f = e.getAsJsonObject();
            long off = f.get("offset").getAsLong();
            if (off < 0 || off > span) { fail++; continue; }
            Address a = base.add(off);
            long size = f.get("size").getAsLong();
            AddressSet body = size > 0 ? new AddressSet(a, a.add(size - 1)) : null;
            DisassembleCommand cmd = new DisassembleCommand(a, body, true);
            if (cmd.applyTo(currentProgram, monitor)) ok++; else fail++;
            disassembleBranches(f, base, span, body);
            if (++i % 5000 == 0) println("  ... disasm " + i);
        }
        println("[+] 디스어셈블: 성공=" + ok + " 실패=" + fail);
        println("[+] 분기: switch=" + switches + " catch=" + catches);

        // 2) 함수·라벨·주석·북마크
        int n = 0, same = 0;
        Map<Long, List<String>> sharedBy = new HashMap<>();   // 주소 -> 같은 코드를 쓰는 나머지 함수
        for (JsonElement e : funcs) {
            monitor.checkCancelled();
            JsonObject f = e.getAsJsonObject();
            long off = f.get("offset").getAsLong();
            if (off < 0 || off > span) continue;
            long id = f.get("id").getAsLong();
            String nm = name(f);
            Address a = base.add(off);
            String label = "F" + id + "_" + sanitize(nm);
            List<String> shared = sharedBy.putIfAbsent(off, new ArrayList<>());
            if (shared != null) {
                // Hermes 는 내용이 같은 함수의 바이트코드를 하나로 합친다. 첫 함수 이름을 유지하고 나머지는 덧붙인다.
                createLabel(a, label, false, SourceType.USER_DEFINED);
                shared.add("same code: #" + id + " " + nm);
                same++;
                continue;
            }
            try {
                Function fn = getFunctionAt(a);
                if (fn == null) fn = createFunction(a, label);
                if (fn != null) fn.setName(label, SourceType.USER_DEFINED);
                else createLabel(a, label, true, SourceType.USER_DEFINED);
            } catch (Exception ex) {
                try { createLabel(a, label, true, SourceType.USER_DEFINED); } catch (Exception ignored) { }
            }

            JsonArray clos = f.getAsJsonArray("closures");
            JsonArray strs = f.getAsJsonArray("strings");
            StringBuilder plate = new StringBuilder();
            plate.append("Hermes #").append(id).append("  ").append(nm).append("\n")
                 .append("size=").append(f.get("size").getAsLong()).append("B  calls=")
                 .append(f.get("calls").getAsLong()).append("  closures=").append(clos.size());
            String original = f.has("name") ? f.get("name").getAsString() : "";
            if (!original.isEmpty() && !original.equals(nm)) plate.append("\nname in bundle: ").append(original);
            if (modules.containsKey(id)) plate.append(modules.get(id));
            if (strs.size() > 0) {
                plate.append("\nstrings: ");
                for (int k = 0; k < Math.min(8, strs.size()); k++) {
                    if (k > 0) plate.append(", ");
                    plate.append('"').append(strs.get(k).getAsString()).append('"');
                }
            }
            if (f.has("assigned_names") && f.getAsJsonArray("assigned_names").size() > 0) {
                plate.append("\nassigned as: ");
                JsonArray an = f.getAsJsonArray("assigned_names");
                for (int k = 0; k < an.size(); k++) {
                    if (k > 0) plate.append(", ");
                    plate.append('.').append(an.get(k).getAsString());
                }
            }
            JsonArray lits = f.has("literals") ? f.getAsJsonArray("literals") : new JsonArray();
            for (int k = 0; k < lits.size(); k++) {
                String lit = lits.get(k).getAsString();
                plate.append("\nliteral: ").append(lit.length() > 120 ? lit.substring(0, 120) + "..." : lit);
            }
            setPlateComment(a, plate.toString().replace("*/", "* /"));     // 디컴파일 결과의 주석이 끊기지 않게

            if (clos.size() > 0) {
                StringBuilder eol = new StringBuilder("-> closures: ");
                for (int k = 0; k < Math.min(20, clos.size()); k++) {
                    long c = clos.get(k).getAsLong();
                    if (k > 0) eol.append(", ");
                    eol.append('#').append(c).append(':').append(nameById.getOrDefault(c, "anon_" + c));
                }
                setEOLComment(a, eol.toString());
            }
            currentProgram.getBookmarkManager().setBookmark(a, "Hermes", String.valueOf(id),
                nm + " (" + f.get("size").getAsLong() + "B)");
            n++;
        }
        // 주석을 고칠 때마다 Ghidra 가 앞뒤 내용을 줄 단위로 견주므로, 천 개 넘게 합쳐진 함수에서 느려지지 않게 한 번에 쓴다
        for (Map.Entry<Long, List<String>> e : sharedBy.entrySet()) {
            monitor.checkCancelled();
            List<String> lines = e.getValue();
            if (lines.isEmpty()) continue;
            Address a = base.add(e.getKey());
            String old = getPlateComment(a);
            String more = lines.size() > MAX_SHARED ? "\nsame code: ... 외 " + (lines.size() - MAX_SHARED) + "개 (라벨에 있음)" : "";
            setPlateComment(a, (old == null ? "" : old + "\n")
                + String.join("\n", lines.subList(0, Math.min(MAX_SHARED, lines.size()))).replace("*/", "* /") + more);
        }
        println("[+] 함수 인덱싱=" + n + (same > 0 ? " (같은 코드를 공유하는 함수 " + same + "개는 라벨로 추가)" : ""));

        // 3) 문자열 데이터 정의
        Map<Long, Address> strAddr = new HashMap<>();
        Map<Long, String> strEquate = new HashMap<>();
        if (root.has("string_values")) {
            for (Map.Entry<String, JsonElement> e : root.getAsJsonObject("string_values").entrySet()) {
                strEquate.put(Long.parseLong(e.getKey()), e.getValue().getAsString());
            }
        }
        int sOk = 0, sFail = 0;
        if (root.has("strings_table")) {
            // 긴 문자열부터 정의: Hermes 는 문자열 저장소에서 겹치는 부분 문자열을 공유하므로,
            // 긴 문자열 안에 든 짧은 문자열은 그 자리에 정의할 수 없다. 따로 만든 블록에 옮겨 정의한다.
            List<Map.Entry<String, JsonElement>> entries =
                new ArrayList<>(root.getAsJsonObject("strings_table").entrySet());
            entries.sort((x, y) -> Integer.compare(y.getValue().getAsJsonArray().get(1).getAsInt(),
                                                   x.getValue().getAsJsonArray().get(1).getAsInt()));
            List<SharedString> inside = new ArrayList<>();
            for (Map.Entry<String, JsonElement> e : entries) {
                monitor.checkCancelled();
                JsonArray v = e.getValue().getAsJsonArray();
                long off = v.get(0).getAsLong();
                int size = v.get(1).getAsInt();
                boolean utf16 = v.get(2).getAsInt() != 0;
                if (off < 0 || off + size - 1 > span || size <= 0) { sFail++; continue; }
                Address a = base.add(off);
                strAddr.put(Long.parseLong(e.getKey()), a);
                DataType dt = utf16 ? UnicodeDataType.dataType : StringDataType.dataType;
                Data first = getDataContaining(a), last = getDataContaining(a.add(size - 1));
                if (first != null && first.isDefined() || last != null && last.isDefined()) {
                    if (first == null || !first.getAddress().equals(a) || first.getLength() != size) {
                        inside.add(new SharedString(Long.parseLong(e.getKey()), a, size, dt));
                    }
                    continue;
                }
                try {
                    DataUtilities.createData(currentProgram, a, dt, size,
                        DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
                    sOk++;
                } catch (Exception ex) {
                    if (sFail < 3) println("  ! 문자열 정의 실패 @" + a + ": " + ex.getMessage());
                    sFail++;
                }
            }
            int copied = defineShared(inside, strAddr, base.add(((span >> 12) + 1) << 12));
            println("[+] 문자열 데이터: 정의=" + sOk + " 공유(다른 문자열 안, " + SHARED_BLOCK + " 블록에 정의)=" + copied
                + " 실패=" + (sFail + inside.size() - copied));
        }

        // 4) 상호참조
        int rs = 0, rf = 0, rc = 0, rfail = 0;
        if (root.has("refs")) {
            ReferenceManager rm = currentProgram.getReferenceManager();

            Map<Long, Address> funcAddr = new HashMap<>();
            for (JsonElement e : funcs) {
                JsonObject f = e.getAsJsonObject();
                long off = f.get("offset").getAsLong();
                if (off >= 0 && off <= span) funcAddr.put(f.get("id").getAsLong(), base.add(off));
            }
            int i2 = 0;
            for (JsonElement e : root.getAsJsonArray("refs")) {
                monitor.checkCancelled();
                JsonArray r = e.getAsJsonArray();
                long fromOff = r.get(0).getAsLong();
                String kind = r.get(1).getAsString();
                long target = r.get(2).getAsLong();
                int opIndex = r.get(3).getAsInt();
                if (fromOff < 0 || fromOff > span) { rfail++; continue; }
                Address from = base.add(fromOff);
                if (getInstructionAt(from) == null) { rfail++; continue; }
                Address to;
                RefType type;
                if (kind.equals("s")) { to = strAddr.get(target); type = RefType.READ; }
                else if (kind.equals("f")) { to = funcAddr.get(target); type = RefType.DATA; }
                else { to = funcAddr.get(target); type = RefType.COMPUTED_CALL; }
                if (to == null) { rfail++; continue; }
                try {
                    rm.addMemoryReference(from, to, type, SourceType.USER_DEFINED, opIndex);
                    if (kind.equals("s")) rs++; else if (kind.equals("f")) rf++; else rc++;
                } catch (Exception ex) { rfail++; }
                if (++i2 % 100000 == 0) println("  ... refs " + i2);
            }
        }
        println("[+] 상호참조: 문자열=" + rs + " 클로저=" + rf + " 호출=" + rc + " 실패=" + rfail);

        // 5) 디컴파일러용 이름 공간: strs:<string_id>, fnid:<function_id> 에 라벨
        int ns = idSpaceLabels("strs", strEquate, "s_");
        Map<Long, String> fl = new HashMap<>();
        for (JsonElement e : funcs) {
            JsonObject f = e.getAsJsonObject();
            fl.put(f.get("id").getAsLong(), "F" + f.get("id").getAsLong() + "_" + sanitize(name(f)));
        }
        int nf = idSpaceLabels("fnid", fl, "fn_");
        println("[+] 디컴파일러 이름: 문자열=" + ns + " 함수=" + nf);

        // 6) 디컴파일 결과에도 보이는 주석: 리터럴 내용, 변수·속성·모듈을 따라가 찾은 호출의 대상
        int lits = 0, vars = 0;
        if (root.has("literal_notes")) {
            for (JsonElement e : root.getAsJsonArray("literal_notes")) {
                monitor.checkCancelled();
                JsonArray v = e.getAsJsonArray();
                if (note(base, span, v.get(0).getAsLong(), v.get(1).getAsString())) lits++;
            }
        }
        if (root.has("var_calls")) {
            for (JsonElement e : root.getAsJsonArray("var_calls")) {
                monitor.checkCancelled();
                JsonArray v = e.getAsJsonArray();
                List<String> to = new ArrayList<>();
                for (JsonElement t : v.get(1).getAsJsonArray()) to.add(fl.get(t.getAsLong()));
                if (note(base, span, v.get(0).getAsLong(), "-> " + String.join(" | ", to))) vars++;
            }
        }
        int named = 0;
        if (root.has("call_names")) {
            for (JsonElement e : root.getAsJsonArray("call_names")) {
                monitor.checkCancelled();
                JsonArray v = e.getAsJsonArray();
                if (note(base, span, v.get(0).getAsLong(), v.get(1).getAsString())) named++;
            }
        }
        println("[+] 디컴파일러 주석: 리터럴=" + lits + " 따라가 찾은 호출=" + vars + " 호출 이름=" + named);
        println("[+] 완료.");
    }

    private static final String SHARED_BLOCK = "shared_strings";
    private static final long MAX_SHARED_BYTES = 64 << 20;      // 일부러 겹쳐 만든 번들에서 메모리를 다 쓰지 않게 한다

    private record SharedString(long id, Address at, int size, DataType type) { }

    /**
     * 다른 문자열 안에 든 문자열을 파일 뒤의 블록에 복사해 정의한다. Defined Strings 에 나오고 참조도 그 문자열에 모인다.
     * strAddr 를 새 주소로 바꾸고, 원래 자리로 가는 참조를 단다. 반환: 정의한 수
     */
    private int defineShared(List<SharedString> strings, Map<Long, Address> strAddr, Address start) throws Exception {
        List<SharedString> fit = new ArrayList<>();
        long total = 0;
        strings.sort(Comparator.comparingInt(SharedString::size).thenComparingLong(SharedString::id));
        for (SharedString s : strings) {
            if (total + s.size + 1 > MAX_SHARED_BYTES) break;
            total += s.size + (s.size & 1);                     // UTF-16 은 짝수 주소에 둔다
            fit.add(s);
        }
        if (fit.isEmpty()) return 0;
        fit.sort(Comparator.comparingLong(SharedString::id));
        byte[] bytes = new byte[(int) total];
        int pos = 0;
        for (SharedString s : fit) {
            currentProgram.getMemory().getBytes(s.at, bytes, pos, s.size);
            pos += s.size + (s.size & 1);
        }
        MemoryBlock block = currentProgram.getMemory().createInitializedBlock(SHARED_BLOCK, start,
            new ByteArrayInputStream(bytes), total, monitor, false);
        block.setPermissions(true, false, false);
        block.setComment("다른 문자열과 저장 공간을 함께 쓰는 문자열의 사본. 번들 파일에는 없는 영역");
        ReferenceManager rm = currentProgram.getReferenceManager();
        int n = 0;
        pos = 0;
        for (SharedString s : fit) {
            monitor.checkCancelled();
            Address a = start.add(pos);
            pos += s.size + (s.size & 1);
            DataUtilities.createData(currentProgram, a, s.type, s.size, DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
            rm.addMemoryReference(a, s.at, RefType.DATA, SourceType.USER_DEFINED, CodeUnit.MNEMONIC);
            strAddr.put(s.id, a);
            n++;
        }
        return n;
    }

    private int switches = 0, catches = 0;

    /** 컨텍스트 레지스터를 채운다. 프로세서에 그 레지스터가 없으면(예전 모듈) false. */
    private boolean setContexts(JsonArray funcs, Address base, long span) throws Exception {
        Register hasframe = currentProgram.getRegister("hasframe"), top = currentProgram.getRegister("top");
        Register intry = currentProgram.getRegister("intry"), catchto = currentProgram.getRegister("catchto");
        Register last = currentProgram.getRegister("last");
        if (hasframe == null || top == null || intry == null || catchto == null || last == null) return false;
        ProgramContext ctx = currentProgram.getProgramContext();
        for (JsonElement e : funcs) {
            monitor.checkCancelled();
            JsonObject f = e.getAsJsonObject();
            long off = f.get("offset").getAsLong(), size = f.get("size").getAsLong();
            if (off < 0 || size <= 0 || off + size - 1 > span) continue;
            Address a = base.add(off);
            if (f.has("this_reg") && !f.get("this_reg").isJsonNull()) {
                Address end = a.add(size - 1);
                ctx.setValue(hasframe, a, end, BigInteger.ONE);
                ctx.setValue(top, a, end, BigInteger.valueOf(f.get("this_reg").getAsLong()));
            }
            if (f.has("noreturn_end") && !f.get("noreturn_end").isJsonNull()) {
                Address at = base.add(f.get("noreturn_end").getAsLong());
                ctx.setValue(last, at, at, BigInteger.ONE);
            }
            if (!f.has("catches")) continue;
            for (JsonElement c : f.getAsJsonArray("catches")) {
                Address at = base.add(c.getAsJsonArray().get(0).getAsLong());
                Address to = base.add(c.getAsJsonArray().get(1).getAsLong());
                ctx.setValue(catchto, at, at, BigInteger.valueOf(to.getOffset()));
                ctx.setValue(intry, at, at, BigInteger.ONE);
            }
        }
        return true;
    }

    /** 점프 테이블의 case 와 catch 블록을 디스어셈블하고, switch 참조와 주석을 단다. */
    private void disassembleBranches(JsonObject f, Address base, long span, AddressSetView body) throws Exception {
        List<Address> starts = new ArrayList<>();
        ReferenceManager rm = currentProgram.getReferenceManager();
        if (f.has("catches")) {
            Map<Long, Boolean> seen = new HashMap<>();
            for (JsonElement c : f.getAsJsonArray("catches")) {
                long t = c.getAsJsonArray().get(1).getAsLong();
                if (t < 0 || t > span || seen.put(t, true) != null) continue;
                starts.add(base.add(t));
                addPreComment(base.add(t), "catch");
                catches++;
            }
        }
        if (f.has("switches")) {
            for (JsonElement e : f.getAsJsonArray("switches")) {
                JsonObject sw = e.getAsJsonObject();
                Address from = base.add(sw.get("addr").getAsLong());
                boolean str = sw.get("string").getAsBoolean();
                for (JsonElement c : sw.getAsJsonArray("cases")) {
                    long t = c.getAsJsonArray().get(1).getAsLong();
                    if (t < 0 || t > span) continue;
                    Address to = base.add(t);
                    starts.add(to);
                    rm.addMemoryReference(from, to, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED, CodeUnit.MNEMONIC);
                    if (str) addPreComment(to, "case " + c.getAsJsonArray().get(0).getAsString());
                }
                switches++;
            }
        }
        for (Address s : starts) {
            if (getInstructionAt(s) == null) new DisassembleCommand(s, body, true).applyTo(currentProgram, monitor);
        }
    }

    private boolean note(Address base, long span, long off, String text) {
        if (off < 0 || off > span || getInstructionAt(base.add(off)) == null) return false;
        addPreComment(base.add(off), text);
        return true;
    }

    private void addPreComment(Address a, String text) {
        String old = getPreComment(a);
        if (old == null) setPreComment(a, text);
        else if (!(", " + old + ", ").contains(", " + text + ", ")) setPreComment(a, old + ", " + text);
    }

    /** id 공간(strs/fnid)에 블록을 만들고 id 주소마다 이름 라벨을 붙인다. 공간이 없는 구버전 프로세서면 0. */
    private int idSpaceLabels(String spaceName, Map<Long, String> names, String prefix) throws Exception {
        AddressSpace sp = currentProgram.getAddressFactory().getAddressSpace(spaceName);
        if (sp == null || names.isEmpty()) return 0;
        long max = 0;
        for (long k : names.keySet()) max = Math.max(max, k);
        Memory mem = currentProgram.getMemory();
        if (mem.getBlock(sp.getAddress(0)) == null) {
            mem.createUninitializedBlock(spaceName, sp.getAddress(0), max + 1, false);
        }
        int n = 0;
        for (Map.Entry<Long, String> e : names.entrySet()) {
            monitor.checkCancelled();
            String label = prefix + labelText(e.getValue());
            try {
                createLabel(sp.getAddress(e.getKey()), label, true, SourceType.USER_DEFINED);
                n++;
            } catch (Exception ex) {
                try { createLabel(sp.getAddress(e.getKey()), prefix + "id_" + e.getKey(), true, SourceType.USER_DEFINED); n++; }
                catch (Exception ignored) { }
            }
        }
        return n;
    }

    private static String labelText(String s) {
        if (s.isEmpty()) return "empty";
        if (!s.matches(".*[A-Za-z0-9].*")) {
            // 기호만 있는 문자열("=", "&")은 디컴파일러에서 구분되도록 16진수로 ("=" -> x3d)
            StringBuilder h = new StringBuilder("x");
            for (byte b : s.getBytes(java.nio.charset.StandardCharsets.UTF_8)) h.append(String.format("%02x", b & 0xff));
            return h.length() > 40 ? h.substring(0, 40) : h.toString();
        }
        String r = s.replaceAll("[\\s\\p{Cntrl}]", "_");
        return r.length() > 60 ? r.substring(0, 60) : r;
    }

    /** 화면에 보일 이름. 변환기가 고른 이름(label)이 있으면 그것을 쓴다. */
    private static String name(JsonObject f) {
        String s = f.has("label") ? f.get("label").getAsString() : "";
        if (s.isEmpty() && f.has("name")) s = f.get("name").getAsString();
        if (s.isEmpty() && f.has("assigned_names") && f.getAsJsonArray("assigned_names").size() > 0) {
            s = f.getAsJsonArray("assigned_names").get(0).getAsString();
        }
        return s.isEmpty() ? "anon_" + f.get("id").getAsLong() : s;
    }

    private static String sanitize(String s) {
        String r = s.replaceAll("[^A-Za-z0-9_$]", "_");
        return r.length() > 60 ? r.substring(0, 60) : r;
    }
}
