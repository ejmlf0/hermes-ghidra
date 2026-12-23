// 모든 함수의 Ghidra 디컴파일러 결과를 텍스트 파일 하나로 저장한다.
// HermesImportDisasm.java 실행 후에 쓴다. 실패한 함수가 있으면 <저장할 파일>.failed.tsv 에 따로 적는다.
//
// 실행: Script Manager > HermesExportDecomp.java > 저장할 파일 선택
//       (headless: -postScript HermesExportDecomp.java <출력 파일> [함수당 제한 시간(초), 기본 60])
//@category Hermes
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class HermesExportDecomp extends GhidraScript {
    private static final int PROGRESS = 1000;

    @Override
    public void run() throws Exception {
        int total = currentProgram.getFunctionManager().getFunctionCount();
        if (total == 0) {       // headless 에서는 임포터가 멈춰도 이 스크립트가 이어서 실행된다
            printerr("[-] 함수가 없어 저장하지 않습니다. HermesImportDisasm.java 를 먼저 실행하세요.");
            return;
        }
        String[] args = getScriptArgs();
        File out;
        int timeout = 60;
        if (args.length > 0) {
            out = new File(args[0]);
            if (args.length > 1) timeout = Integer.parseInt(args[1]);
        } else {
            out = askFile("디컴파일 결과를 저장할 파일", "저장");
        }

        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        if (!d.openProgram(currentProgram)) {
            printerr("[-] 디컴파일러 초기화 실패: " + d.getLastMessage());
            return;
        }

        monitor.initialize(total);
        int ok = 0, timeouts = 0;
        long started = System.currentTimeMillis();
        List<String> failed = new ArrayList<>();
        try (PrintWriter w = new PrintWriter(out, StandardCharsets.UTF_8)) {
            w.println("// Ghidra decompiler output (hermes-ghidra) - " + currentProgram.getName());
            w.println("// Hermes 연산은 함수 호출 형태로 표시됩니다 (예: GetById(obj, s_name), Call2(f, this, a)).");
            w.println();
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                monitor.setMessage(f.getName());
                DecompileResults r = d.decompileFunction(f, timeout, monitor);
                if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                    w.println(r.getDecompiledFunction().getC());
                    ok++;
                } else {
                    if (monitor.isCancelled()) break;
                    boolean slow = r != null && r.isTimedOut();
                    String why = slow ? "시간 초과(" + timeout + "초)"
                        : r == null || r.getErrorMessage() == null ? "?" : r.getErrorMessage().trim().replaceAll("\\s+", " ");
                    w.println("// " + f.getName() + " @ " + f.getEntryPoint() + ": 디컴파일 실패 - " + why);
                    w.println();
                    failed.add(f.getEntryPoint() + "\t" + f.getName() + "\t" + f.getBody().getNumAddresses() + "\t" + why);
                    if (slow) timeouts++;
                }
                monitor.incrementProgress(1);
                int done = ok + failed.size();
                if (done % PROGRESS == 0) {
                    println("  ... " + done + "/" + total + " (실패 " + failed.size() + ", "
                        + (System.currentTimeMillis() - started) / 1000 + "초)");
                }
            }
        } finally {
            d.dispose();
        }
        File list = new File(out.getPath() + ".failed.tsv");
        if (failed.isEmpty()) {
            list.delete();      // 지난번 실행의 목록이 남아 있으면 헷갈린다
        } else {
            try (PrintWriter w = new PrintWriter(list, StandardCharsets.UTF_8)) {
                w.println("주소\t함수\t크기\t이유");
                failed.forEach(w::println);
            }
            println("[!] 디컴파일하지 못한 함수 " + failed.size() + "개 (시간 초과 " + timeouts + "개): " + list.getAbsolutePath());
        }
        if (monitor.isCancelled()) {
            println("[!] 중간에 취소해 " + total + "개 중 " + (ok + failed.size()) + "개만 저장했습니다.");
        }
        println("[+] 디컴파일 결과 저장: " + out.getAbsolutePath() + " (성공 " + ok + ", 실패 " + failed.size() + ")");
    }
}
