// 테스트용: 프로그램을 처음 열 때 Ghidra 가 자동 분석을 할지 묻는 상태인지 출력한다.
//@category Hermes
import ghidra.app.script.GhidraScript;
import ghidra.program.util.GhidraProgramUtilities;

public class HermesAskToAnalyze extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("ask to analyze: " + GhidraProgramUtilities.shouldAskToAnalyze(currentProgram));
    }
}
