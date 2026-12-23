package hermes;

import java.io.IOException;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.LoaderTier;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;

/** Hermes 번들(index.android.bundle, main.jsbundle)을 바로 여는 로더 (Ghidra 12 API) */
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
    protected void load(Program program, ImporterSettings settings) throws CancelledException, IOException {
        HermesImporter.load(program, settings.provider(), settings.log(), settings.monitor());
    }

    @Override
    protected void postLoadProgramFixups(List<Loaded<Program>> loaded, ImporterSettings settings) throws IOException {
        for (Loaded<Program> x : loaded) x.apply(HermesImporter::skipAnalysisPrompt);
    }
}
