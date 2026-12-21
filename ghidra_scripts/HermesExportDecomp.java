// 모든 함수의 Ghidra 디컴파일러 결과를 텍스트 파일 하나로 저장한다.
// HermesImportDisasm.java 실행 후에 쓴다.
//
// 실행: Script Manager > HermesExportDecomp.java > 저장할 파일 선택
//       (headless: -postScript HermesExportDecomp.java <출력 파일> [함수당 제한 시간(초), 기본 60])
//@category Hermes
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class HermesExportDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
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

        int total = currentProgram.getFunctionManager().getFunctionCount();
        monitor.initialize(total);
        int ok = 0, bad = 0;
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
                    w.println("// " + f.getName() + " @ " + f.getEntryPoint() + ": 디컴파일 실패 - "
                        + (r == null ? "?" : r.getErrorMessage()));
                    w.println();
                    bad++;
                }
                monitor.incrementProgress(1);
            }
        } finally {
            d.dispose();
        }
        println("[+] 디컴파일 결과 저장: " + out.getAbsolutePath() + " (성공 " + ok + ", 실패 " + bad + ")");
    }
}
