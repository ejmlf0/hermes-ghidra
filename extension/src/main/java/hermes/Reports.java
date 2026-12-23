package hermes;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.stream.JsonWriter;

/** 변환기(hbcconvertghidra.py)가 만드는 findings.tsv, modules.tsv, out.hasm 을 파이썬 없이 만든다. */
public final class Reports {
    private Reports() { }

    /** 번들을 분석해 보고서를 folder 에 쓴다. 반환: 만든 파일과 개수를 설명하는 줄들 */
    public static List<String> write(byte[] bundle, File folder, Consumer<String> progress) throws IOException {
        return write(Analysis.of(new HbcFile(bundle), progress::accept), folder.toPath());
    }

    private static List<String> write(Analysis a, Path folder) throws IOException {
        Files.createDirectories(folder);
        Modules modules = new Modules(a);
        Findings findings = new Findings(a, modules);
        List<String> out = new ArrayList<>();
        text(folder.resolve("findings.tsv"), findings::write);
        List<String> counts = new ArrayList<>();
        findings.counts().forEach((c, n) -> counts.add(c + " " + n));
        out.add("findings.tsv: " + String.join(", ", counts) + " (라이브러리 "
            + findings.rows.stream().filter(Findings.Finding::library).count() + "줄은 뒤쪽)");
        Path list = folder.resolve("modules.tsv");
        if (a.modules.isEmpty()) {
            Files.deleteIfExists(list);         // 같은 폴더에 다시 만들 때 예전 목록을 남기지 않는다
        } else {
            text(list, modules::write);
            out.add("modules.tsv: 모듈 " + a.modules.size() + "개 (앱 후보 "
                + modules.kinds.values().stream().filter(k -> k.name().equals(Modules.APP)).count() + "개, 묶음 " + modules.groups + "개)");
        }
        text(folder.resolve("out.hasm"), a::writeHasm);
        out.add("out.hasm: 함수 " + a.metas.size() + "개의 디스어셈블");
        return out;
    }

    private static void text(Path file, Consumer<Consumer<String>> body) throws IOException {
        try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            body.accept(s -> {
                try {
                    w.write(Py.backslashReplace(s));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
    }

    /** 테스트용: java hermes.Reports 번들 폴더 [번들 폴더 ...]  Ghidra 없이 보고서와 hermes_ghidra.json 을 만든다. */
    public static void main(String[] args) throws IOException {
        Gson gson = new GsonBuilder().serializeNulls().disableHtmlEscaping().create();
        for (int i = 0; i + 1 < args.length; i += 2) {
            Path in = Path.of(args[i]), folder = Path.of(args[i + 1]);
            try {
                Analysis a = Analysis.of(new HbcFile(Files.readAllBytes(in)), step -> { });
                a.warnings.forEach(System.err::println);
                write(a, folder);
                try (BufferedWriter w = Files.newBufferedWriter(folder.resolve("hermes_ghidra.json"), StandardCharsets.US_ASCII);
                        JsonWriter json = gson.newJsonWriter(new AsciiJson(w))) {
                    gson.toJson(a.toJson(in.getFileName().toString()), json);
                }
            } catch (HbcException e) {
                System.err.println("[!] " + in + ": " + e.getMessage());
            }
        }
    }

    /** 짝 없는 서로게이트가 깨지지 않게 ASCII 가 아닌 글자를 JSON 의 네 자리 16진수 표기로 쓴다. */
    private static final class AsciiJson extends java.io.FilterWriter {
        AsciiJson(Writer out) { super(out); }

        @Override
        public void write(int c) throws IOException {
            if (c < 0x7f) out.write(c);
            else out.write(String.format("\\u%04x", c));
        }

        @Override
        public void write(char[] c, int off, int len) throws IOException {
            for (int i = off; i < off + len; i++) write(c[i]);
        }

        @Override
        public void write(String s, int off, int len) throws IOException {
            for (int i = off; i < off + len; i++) write(s.charAt(i));
        }
    }
}
