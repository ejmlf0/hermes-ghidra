package hermes;

import java.io.IOException;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.LoaderTier;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Hermes 번들(index.android.bundle, main.jsbundle)을 바로 여는 로더 (Ghidra 11 API) */
public class HermesLoader extends AbstractProgramWrapperLoader {
    @Override
    public String getName() { return HermesImporter.NAME; }

    @Override
    public LoaderTier getTier() { return LoaderTier.SPECIALIZED_TARGET_LOADER; }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        return HermesImporter.loadSpecs(this, provider);
    }

    @Override
    protected void load(ByteProvider provider, LoadSpec loadSpec, List<Option> options, Program program,
            TaskMonitor monitor, MessageLog log) throws CancelledException, IOException {
        HermesImporter.load(program, provider, log, monitor);
    }

    // 11.4 에서 LoadSpec 인자가 늘었다. 어느 11.x 로 빌드해도 되도록 둘 다 두고, 한쪽은 재정의가 아니므로 @Override 를 붙이지 않는다.
    protected void postLoadProgramFixups(List<Loaded<Program>> loaded, Project project, List<Option> options,
            MessageLog log, TaskMonitor monitor) throws CancelledException, IOException {
        for (Loaded<Program> x : loaded) HermesImporter.skipAnalysisPrompt(x.getDomainObject());
    }

    protected void postLoadProgramFixups(List<Loaded<Program>> loaded, Project project, LoadSpec loadSpec,
            List<Option> options, MessageLog log, TaskMonitor monitor) throws CancelledException, IOException {
        postLoadProgramFixups(loaded, project, options, log, monitor);
    }
}
