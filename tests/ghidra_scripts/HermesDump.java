// 테스트용: 프로그램에 들어 있는 것을 모두 텍스트로 저장한다. 로더와 임포터 스크립트의 결과를 비교할 때 쓴다.
// 인자: <출력 폴더> [<변환 결과 폴더>]  두 번째를 주면 그 안의 <파일 이름>/hermes_ghidra.json 으로 임포터부터 돌린다.
//@category Hermes
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class HermesDump extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String name = currentProgram.getDomainFile().getName();
        if (args.length > 1) {
            runScript("HermesImportDisasm.java", new String[] {new File(args[1], name + "/hermes_ghidra.json").getPath()});
        }
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        try (PrintWriter w = new PrintWriter(new File(args[0], name + ".txt"), StandardCharsets.UTF_8)) {
            w.println("language " + currentProgram.getLanguageID());
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) w.println("block " + b.getStart() + " " + b.getEnd() + " " + b.getName());
            for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
                w.println("symbol " + s.getAddress() + " " + s.getName() + " " + s.getSymbolType() + " " + s.isPrimary() + " " + s.getSource());
            }
            for (CodeUnit u : currentProgram.getListing().getCodeUnits(true)) {
                boolean defined = u instanceof Instruction || u instanceof Data x && x.isDefined();
                StringBuilder notes = new StringBuilder();
                for (int t = 0; t < 5; t++) if (u.getComment(t) != null) notes.append(" /").append(t).append(' ').append(u.getComment(t));
                for (Reference r : u.getReferencesFrom()) {
                    notes.append(" ->").append(r.getToAddress()).append(' ').append(r.getReferenceType()).append(' ')
                        .append(r.getOperandIndex()).append(' ').append(r.getSource());
                }
                if (defined || notes.length() > 0) w.println("unit " + u.getMinAddress() + " " + u.getLength() + " " + u + notes);
            }
            for (var it = currentProgram.getBookmarkManager().getBookmarksIterator(); it.hasNext();) {
                Bookmark b = it.next();
                if (!b.getTypeString().equals("Hermes Findings")) {     // 로더만 붙인다
                    w.println("bookmark " + b.getAddress() + " " + b.getTypeString() + " " + b.getCategory() + " " + b.getComment());
                }
            }
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                Address a = f.getEntryPoint();
                w.println("function " + a + " " + f.getName() + " " + f.getBody());
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                w.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "failed " + r.getErrorMessage());
            }
            w.println("end");
        } finally {
            d.dispose();
        }
    }
}
