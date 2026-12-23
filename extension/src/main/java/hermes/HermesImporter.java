package hermes;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraState;
import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** HermesLoader 의 실제 내용. 로더 API 는 Ghidra 11 과 12 가 달라 껍데기만 따로 둔다. */
final class HermesImporter {
    static final String NAME = "React Native Hermes Bytecode";
    private static final String FINDINGS = "Hermes Findings";

    private HermesImporter() { }

    /** 분석 스레드에서 취소를 알리는 예외 */
    private static final class Cancelled extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    static Collection<LoadSpec> loadSpecs(Loader loader, ByteProvider provider) throws IOException {
        if (provider.length() < 128) return List.of();
        int version = HbcFile.versionOf(provider.readBytes(0, 12));
        if (version == -1) return List.of();
        if (!Op.versions().contains(version)) {
            Msg.warn(HermesImporter.class, "Hermes 번들이지만 HBC v" + version + " 은 지원하지 않습니다: " + provider.getName());
            return List.of();
        }
        return List.of(new LoadSpec(loader, 0, new LanguageCompilerSpecPair("Hermes:LE:32:v" + version, "default"), true));
    }

    static void load(Program program, ByteProvider provider, MessageLog log, TaskMonitor monitor)
            throws IOException, CancelledException {
        HbcFile hf = new HbcFile(provider.readBytes(0, provider.length()));
        Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0);
        try {
            MemoryBlock block = MemoryBlockUtils.createInitializedBlock(program, false, "ram", base,
                MemoryBlockUtils.createFileBytes(program, provider, monitor), 0, provider.length(),
                "Hermes bundle", null, true, false, true, log);
            if (block == null) throw new IOException("메모리 블록을 만들지 못했습니다");
        } catch (AddressOverflowException e) {
            throw new IOException(e);
        }

        monitor.setIndeterminate(true);
        Analysis a;
        try {
            a = Analysis.of(hf, step -> {
                if (monitor.isCancelled()) throw new Cancelled();
                monitor.setMessage("Hermes: " + step);
            });
        } catch (Cancelled e) {
            throw new CancelledException();
        }
        a.warnings.forEach(w -> log.appendMsg("[!] " + w));

        turnOffAnalyzers(program);
        monitor.setMessage("Hermes: 함수, 주석, 상호참조 만들기");
        HermesImportDisasm script = new HermesImportDisasm() {
            @Override
            public void println(String message) { log.appendMsg(message); }
        };
        script.set(new GhidraState(null, null, program, null, null, null), monitor, null);
        try {
            script.annotate(a.toJson(provider.getName()));
        } catch (CancelledException | IOException | RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException(e);
        }
        markFindings(program, base, a, log);
        program.getOptions(Program.PROGRAM_INFO).setString("Hermes Bytecode Version", "v" + hf.version);
    }

    /** 먼저 볼 것(키, URL, 루팅 탐지 등)을 쓰는 함수에 북마크를 단다. 라이브러리로 알아본 코드는 뺀다. */
    private static void markFindings(Program program, Address base, Analysis a, MessageLog log) {
        Findings findings = new Findings(a, new Modules(a));
        Map<Address, Map<String, List<String>>> marks = new LinkedHashMap<>();
        for (Findings.Finding x : findings.rows) {
            if (x.library()) continue;
            for (long f : x.functions()) {
                Address at = base.add(a.metas.get((int) f).func.offset);
                marks.computeIfAbsent(at, k -> new LinkedHashMap<>()).computeIfAbsent(x.category(), k -> new ArrayList<>())
                    .add(Modules.cell(Analysis.cut(x.value(), 200, "...")));
            }
        }
        BookmarkManager manager = program.getBookmarkManager();
        marks.forEach((at, categories) -> categories.forEach((category, values) -> {
            if (program.getMemory().contains(at)) manager.setBookmark(at, FINDINGS, category, String.join(", ", values));
        }));
        List<String> counts = new ArrayList<>();
        findings.counts().forEach((c, n) -> counts.add(c + " " + n));
        log.appendMsg("[+] 먼저 볼 것: " + String.join(", ", counts) + " (Bookmarks 창의 " + FINDINGS + ")");
    }

    /**
     * 분석기를 모두 꺼 둔다. 함수와 참조는 로더가 만들고, 기본 분석기는 헤더와 문자열 표를 주소 표나 코드로 잘못 본다.
     * 함수를 만들 때마다 켜져 있는 분석기가 예약되므로 그 전에 꺼야 한다. 필요하면 Analysis 창에서 켤 수 있다.
     */
    private static void turnOffAnalyzers(Program program) {
        AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
        Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
        for (String name : options.getOptionNames()) {
            if (name.indexOf('.') < 0 && options.getType(name) == OptionType.BOOLEAN_TYPE) options.setBoolean(name, false);
        }
        manager.initializeOptions();
    }

    /** 처음 열 때 자동 분석을 할지 묻지 않게 한다. */
    static void skipAnalysisPrompt(Program program) {
        int id = program.startTransaction("Hermes");
        try {
            GhidraProgramUtilities.markProgramNotToAskToAnalyze(program);
        } finally {
            program.endTransaction(id, true);
        }
    }
}
