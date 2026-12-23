// 지금 열린 Hermes 번들로 findings.tsv, modules.tsv, out.hasm 을 만든다. 파이썬 변환기가 만드는 것과 같다.
//
// 실행: Script Manager > HermesExportReports.java > 저장할 폴더 선택
//       (headless: -postScript HermesExportReports.java <폴더>)
//@category Hermes
import java.io.File;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.FileBytes;

import hermes.Reports;

public class HermesExportReports extends GhidraScript {
    @Override
    public void run() throws Exception {
        List<FileBytes> files = currentProgram == null ? List.of() : currentProgram.getMemory().getAllFileBytes();
        if (files.isEmpty()) {
            printerr("[-] Hermes 번들을 먼저 여세요.");
            return;
        }
        String[] args = getScriptArgs();
        File folder = args.length > 0 ? new File(args[0]) : askDirectory("보고서를 저장할 폴더", "저장");
        byte[] bundle = new byte[(int) files.get(0).getSize()];
        files.get(0).getOriginalBytes(0, bundle);
        for (String line : Reports.write(bundle, folder, step -> monitor.setMessage(step))) println("[+] " + line);
        println("[+] 저장: " + folder.getAbsolutePath());
    }
}
