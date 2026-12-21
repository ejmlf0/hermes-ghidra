// Hermes 번들 메타(hermes_ghidra.json)를 읽어 함수 시작점마다 디스어셈블하고,
// 함수 생성·라벨·주석(크기/호출 수/클로저/문자열/객체·배열 리터럴)·북마크를 붙이고,
// 문자열 데이터를 정의한 뒤 상호참조(문자열 READ, 클로저 DATA, 호출 COMPUTED_CALL)를 만든다.
//
// 선행: hermes_image.bin 을 Raw Binary, Language Hermes:LE:32:vNN, Base 0x0 으로 임포트 후 CodeBrowser 로 연다.
// 실행: Script Manager > HermesImportDisasm.java > hermes_ghidra.json 선택
//       (headless: -postScript HermesImportDisasm.java <json 경로>)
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
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;

public class HermesImportDisasm extends GhidraScript {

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
        JsonArray funcs = root.getAsJsonArray("functions");

        String lang = currentProgram.getLanguageID().getIdAsString();
        if (root.has("language_id") && !lang.equals(root.get("language_id").getAsString())) {
            println("[!] 경고: 프로그램 언어(" + lang + ")와 번들 버전(" +
                root.get("language_id").getAsString() + ")이 다릅니다.");
        }

        Address base = currentProgram.getMemory().getMinAddress();
        long span = currentProgram.getMemory().getMaxAddress().getOffset() - base.getOffset();
        Map<Long, String> nameById = new HashMap<>();
        for (JsonElement e : funcs) {
            JsonObject f = e.getAsJsonObject();
            nameById.put(f.get("id").getAsLong(), name(f));
        }
        println("[*] functions: " + funcs.size());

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
            if (++i % 5000 == 0) println("  ... disasm " + i);
        }
        println("[+] 디스어셈블: 성공=" + ok + " 실패=" + fail);

        // 2) 함수·라벨·주석·북마크
        int n = 0;
        for (JsonElement e : funcs) {
            monitor.checkCancelled();
            JsonObject f = e.getAsJsonObject();
            long off = f.get("offset").getAsLong();
            if (off < 0 || off > span) continue;
            long id = f.get("id").getAsLong();
            String nm = name(f);
            Address a = base.add(off);
            String label = "F" + id + "_" + sanitize(nm);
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
            setPlateComment(a, plate.toString());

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
        println("[+] 함수 인덱싱=" + n);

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
            // 짧은 문자열이 긴 문자열 안에 들어가 있으면 그 안쪽 주소를 가리키는 참조만 만든다.
            java.util.List<Map.Entry<String, JsonElement>> entries =
                new java.util.ArrayList<>(root.getAsJsonObject("strings_table").entrySet());
            entries.sort((x, y) -> Integer.compare(y.getValue().getAsJsonArray().get(1).getAsInt(),
                                                   x.getValue().getAsJsonArray().get(1).getAsInt()));
            int shared = 0;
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
                if (getDataContaining(a) != null && getDataContaining(a).isDefined()
                        || getDataContaining(a.add(size - 1)) != null && getDataContaining(a.add(size - 1)).isDefined()) {
                    shared++;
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
            println("[+] 문자열 데이터: 정의=" + sOk + " 공유(다른 문자열 안)=" + shared + " 실패=" + sFail);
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
        println("[+] 완료.");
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

    private static String name(JsonObject f) {
        String s = f.has("name") ? f.get("name").getAsString() : "";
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
