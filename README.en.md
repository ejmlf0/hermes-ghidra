# hermes-ghidra

**English** | [한국어](README.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)
![Ghidra 11.2–12.2](https://img.shields.io/badge/Ghidra-11.2%E2%80%9312.2-red.svg)
![HBC v51–v99](https://img.shields.io/badge/HBC-v51%E2%80%93v99-informational.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

A toolchain for analyzing React Native **Hermes bytecode (HBC)** in Ghidra.

![Analyzing isJailbroken](docs/images/02b_listing_isJailbroken_literal.png)

- **Ghidra extension**: opens a bundle directly, with no conversion step, even from inside an APK. The processor and the analysis below are all included.
- **Hermes SLEIGH processor**: disassembles opcodes into real instructions and defines p-code semantics for every opcode, so the **Ghidra decompiler** works. Supports HBC v51–v99.
- **Converter**: parses the bundle itself (built-in disassembler `hbc.py`) and produces a Ghidra image, function metadata and a full disassembly listing. No external dependencies.
- **Ghidra importer script**: creates functions and adds names, size/call counts, closure relations, strings, object/array literal comments and bookmarks.
- **Decompile export**: saves pseudo-code for every function into one file.
- **Cross-references**: defines string data and creates string, closure and call references, so Ghidra's XREFs, References To, Function Call Trees and Function Call Graph all work. Calls to functions held in an outer function's variables are resolved too.

> Tool messages and most guides under `docs/` are in Korean. This page and the [walkthrough](docs/WALKTHROUGH.en.md) cover everything needed to get started in English.

## Documentation

| Document | Contents |
|---|---|
| [Walkthrough](docs/WALKTHROUGH.en.md) | Open an APK, find the request signing key and rules, and check them against a real request |
| [Example](docs/EXAMPLE.md) (Korean) | End-to-end analysis of the demo app, with screenshots |
| [Usage guide](docs/USAGE.md) (Korean) | Setup, bundle extraction, conversion, Ghidra analysis, tips, headless mode |
| [Troubleshooting](docs/TROUBLESHOOTING.md) (Korean) | Common errors and fixes |
| [Changelog](CHANGELOG.md) (Korean) | |

## Quick start

### Open directly with the extension (recommended)

1. Download the zip for the **same version** of Ghidra from [Releases](https://github.com/ejmlf0/hermes-ghidra/releases). There is one for the last patch of each release line since 11.2; it also works on the other patches of that line (12.1.4 zip on 12.1.2: choose `Install Anyway`). Or build it: `gradle -p extension -PGHIDRA_INSTALL_DIR=<GHIDRA_HOME>` (needs Gradle, the JDK your Ghidra requires and Python 3; the result is in `extension/dist`).
2. In the Ghidra project window choose **File → Install Extensions** → `+` → the zip, then restart Ghidra.
3. Open `index.android.bundle` with **File → Import File**. The format is detected as `React Native Hermes Bytecode`; just press OK.

![Bundle opened with the extension](docs/images/15_extension_findings.png)

To see likely keys, URLs and root detection first, open **Window → Bookmarks** and filter by `Findings`. `HermesExportReports.java` in the Script Manager saves `findings.tsv`, `modules.tsv` and `out.hasm`.

### Open with the converter

Use this when you cannot install extensions, or want the report files without Ghidra. Only the Python 3.8+ standard library is used. Nothing to install.

```bash
# 1. Check the bundle's HBC version
python hbc.py index.android.bundle
#    HBC 버전 : v96                      (HBC version)
#    Ghidra   : Hermes:LE:32:v96          (language ID to pick on import)
#    프로세서 : cd processor && python gen_hermes_sleigh.py -v 96 --ghidra <GHIDRA_HOME>

# 2. Generate the processor module for that version (several: -v 89,96, all: --all)
cd processor && python gen_hermes_sleigh.py -v 96 --ghidra <GHIDRA_HOME> && cd ..
#    -> copy processor/Hermes to <GHIDRA_HOME>/Ghidra/Processors/Hermes and restart Ghidra

# 3. Convert the bundle
python hbcconvertghidra.py index.android.bundle
#    -> index.android.bundle.ghidra/ contains hermes_image.bin (file to import),
#       hermes_ghidra.json (importer input) and out.hasm (full disassembly).
#       findings.tsv lists likely keys, URLs, root detection and certificate pinning with the functions using them.
#       For React Native apps, modules.tsv lists the modules, likely app code first

# 4. Ghidra
#    Import hermes_image.bin as Raw Binary / Hermes:LE:32:v96 / Base 0x0 (answer No to auto-analysis)
#    In CodeBrowser's Script Manager run HermesImportDisasm.java -> select hermes_ghidra.json
#    Open Window > Decompile to read pseudo-code
```

## Screenshots

![Decompiler](docs/images/12_decompiler_onSubmit.png)

Listing (center) and the Ghidra decompiler (right). Decompiler output for the same function (excerpt):

```c
undefined8 F9_onSubmit(void)
{
  ...
  uVar2 = LoadParam(2);
  uVar4 = LoadThisNS();
  uVar6 = GetGlobalObject();
  uVar3 = GetById(uVar6,s_validatePin);
  uVar8 = undefined();
                    /* validatePin */
  uVar3 = Call2(uVar3,uVar8,uVar2);
  uVar5 = String(s_OK);
  cVar1 = StrictEqual(uVar3,uVar5);
  if (cVar1 != '\0') {
    uVar3 = GetById(uVar4,s_api);
    uVar7 = GetById(uVar6,s_request);
    uVar6 = NewObject();
    uVar5 = LoadParam(1);
    PutNewOwnById(uVar6,uVar5,s_userId);
    PutNewOwnById(uVar6,uVar2,s_pin);
    uVar5 = String(s_POST);
    uVar2 = String(s__auth_login);
                    /* request */
    uVar2 = Call4(uVar7,uVar8,uVar5,uVar2,uVar6);
                    /* this.api */
    uVar2 = Call2(uVar3,uVar4,uVar2);
    return uVar2;
  }
  uVar2 = GetById(uVar4,s_failCount);
  uVar2 = Inc(uVar2);
  PutById(uVar4,uVar2,s_failCount);
  ...
```

The flow reads directly: `{userId, pin}` is sent to `/auth/login` only when `validatePin(pin) === "OK"`; otherwise `failCount` is incremented.
Hermes operations appear as calls named after the opcode, string and function operands as `s_<name>` / `fn_F<id>_<name>`, and branches are recovered as `if`.
Only the variable declarations and the tail are elided with `...`; the rest is verbatim. Full output: [`examples/output/decompiled.c`](examples/output/decompiled.c).

| | |
|---|---|
| ![Jailbreak check loop](docs/images/13_decompiler_isJailbroken.png) | ![Function Graph](docs/images/04_function_graph.png) |
| `while` loop over jailbreak-detection paths | Function Graph of the same function |
| ![Hard-coded config](docs/images/02c_listing_global_literal.png) | ![Cross-references](docs/images/08_xrefs_onSubmit.png) |
| API key hard-coded in a global object literal | String and call references (`offset s_/auth/login`, `=>F2_request`, function-header XREFs) |
| ![Function Call Trees](docs/images/10_call_trees.png) | ![Function Call Graph](docs/images/11_call_graph.png) |
| Call relations in Function Call Trees | Function Call Graph |

The app shown is a dummy built from [`examples/demo_app.js`](examples/demo_app.js). Outputs from the same bundle are in [`examples/output/`](examples/output/).

## Layout

```
hbcconvertghidra.py                     bundle -> Ghidra package converter
xref.py                                 cross-reference analysis (tracks registers and closure variables)
flow.py                                 follows functions through object properties and React Native modules (used by xref.py)
members.py                              finds the class behind this.method() and the names of async functions (used by xref.py)
modules.py                              writes the React Native module list (modules.tsv)
findings.py                             writes likely keys, URLs, root detection and pinning (findings.tsv)
hbc.py                                  HBC parser/disassembler (run alone to check a bundle's version)
extension/                              Ghidra extension that opens bundles directly (loader, Java port of the analysis)
ghidra_scripts/HermesImportDisasm.java  Ghidra importer (disassembly + functions/comments/bookmarks/xrefs)
ghidra_scripts/HermesExportDecomp.java  saves decompiler output for all functions to a file
processor/gen_hermes_sleigh.py          Hermes processor module generator (instructions + p-code)
processor/hermes_opcodes.json           per-version opcode tables (extracted from Hermes sources, MIT)
tools/extract_opcodes.py                extracts/adds opcode tables from Hermes sources
examples/demo_app.js                    demo app (dummy)
examples/sample.js                      minimal test dummy
examples/output/                        demo_app outputs (json, hasm, decompiled code)
tests/                                  regression tests and dummy test bundles
docs/                                   example, usage guide, troubleshooting, screenshots
```

## Requirements

- For the converter: Python 3.8+ (no extra packages). The extension does not need Python
- Ghidra 11.2 or later with the JDK it requires (21 up to 12.1, 25 for 12.2). Tested on 11.2.1, 11.3.2, 11.4.3, 12.0.4, 12.1.4, 12.2
- On macOS, Ghidra 12.1.4 and 12.2 ship without the native decompiler. Build it once with the Apple command line tools (`xcode-select --install`) and an internet connection: `cd <GHIDRA_HOME>/support/gradle && ./gradlew buildNatives`, then restart Ghidra

## How it works and limitations

- Operands are defined as size-specific tokens, so multi-byte values such as UInt32 and string IDs display correctly. Only `Reg8` is shown as `r0..r255`.
- **p-code (decompiler)**
  - Registers are 8-byte values. JS operations (`GetById`, `Add`, `Call2`, …) are user-defined p-code ops named after the opcode, which is why the output reads `GetById(obj, s_name)`.
  - Destination registers are assigned; constants are passed as arguments. Meaningless operands such as the cache index of `*ById` are dropped.
  - Conditional branches become `if` via a comparison (`JLess` → `Less(a,b)`, `JmpFalse` → `truthy(x)`); `Ret` returns a value.
  - String and function IDs point into dedicated address spaces (`strs`, `fnid`) that the importer labels, so the decompiler shows `s_validatePin`, `fn_F9_onSubmit`.
  - `switch` (the `SwitchImm` family) is recovered from the bundle's jump tables. For string switches (v97+), each case target carries a `case 'value'` comment.
  - Calls that pass arguments in registers at the end of the frame (`Call`, `Construct`, `CallBuiltin`, …) list them too: `Call(f, this, a, b, …)`. Beyond 12 arguments (including `this`) a decompiler limit applies, and the output is `Call_MoreArgs(f, count, first 12)`. `CallWithNewTargetLong` shows only the argument count.
  - `try`/`catch` is an approximation. To keep `catch` blocks in the output, an `if (Exception()) goto catch` edge is added at the start of the `try` and wherever a value changes inside it. `Exception()` is not a real call; `Catch()` is the caught value.
  - Generators continue past `yield` through a `SaveGenerator()` branch. From v97 on they appear as code comparing a state number.
  - The importer (`HermesImportDisasm.java`) supplies this information. Without it, `catch` blocks and frame arguments do not appear.
  - Object and array literals get a comment with their contents right above `NewObjectWithBuffer(…)` (up to 1,000 characters; the full text is in `out.hasm`).
  - Variables of outer functions appear as `LoadFromEnvironment(env, slot)`. Calls resolved through variables, object properties or modules carry a `/* -> F12_name */` comment. When there is no function to link, the callee is named instead, as in `/* NativeModules.FileCheck.exists */`; an unknown prefix is written `?.push`. Values other than functions are not tracked.
  - JS value types are not tracked. The goal is not to recover JavaScript syntax but to read control flow and data use quickly inside Ghidra.
- Cross-references are computed by the converter from the disassembly and registered by the importer. String and closure references are exact; calls other than `CallDirect` are inferred.

<details>
<summary>Cross-reference kinds</summary>

- **Strings (READ)**: `string_id` operand → the actual string data in string storage. Exact.
- **Closures (DATA)**: `function_id` of `CreateClosure`-family opcodes → the created function. Exact.
- **Calls (COMPUTED_CALL)**: `CallDirect` is exact. For `Call*`/`Construct*`, the converter follows branches and `try`/`catch` to find the functions the callee register can hold.
  - Functions held in local or outer variables: every function stored in the variable is linked. A variable that holds several functions gives several targets; above 8, no link is made.
  - Object properties and modules: for objects created in the bundle and the `exports` of React Native modules (registered with `__d`), the stored functions are followed and linked. `require(deps[k])` is linked to that module's function.
  - `this.method()`: the class or object behind `this` is found and its method is linked. Methods of parent classes and overrides in subclasses are included as candidates. `this` in arrow functions, `bind(this)` and `this.name = function` are followed too. Methods of an object made with `new X()` are found in X and its parents, also when the object is kept in a variable, a module or `this.name`. If the constructor returns another object, the methods of that object are candidates too. Classes created by repeated calls to one function are not told apart. Only functions found in the bundle are linked, so the one actually called can be missing when an unknown function is also stored under the same name or the parent class is not found.
  - Property calls on an unknown object (`obj.foo()`): inferred by name. Names come from function names, `obj.foo = …` assignments and class methods, and a link is made only when there are at most 3 candidates, so it can point to a different function of the same name. Functions read from engine built-ins such as `Math.max` are not linked.
  - Callbacks passed as parameters are followed only from calls made inside the function that created the callee. Callbacks passed from other functions or to global functions are missed, so the targets shown for a callback call may not be all of them. Callbacks received any other way, functions read from arrays and native modules are not linked.
  - Function names: a function with no name, or a minified one of at most two characters, is shown under the property, export or class method name it was stored as. The name found in the bundle stays in the comment above the function.
  - Async functions: `async function login()` compiles to three functions. The outer one is shown as `login`, the one with the actual code as `login_body` and the one in between as `login_generator`. When the original name is unknown they are `async_body` or `generator_body`.
- String references inside object/array literal buffers and calls to built-ins (`print`, `JSON.stringify`, …) are not created.

</details>

- Supported versions are the 31 HBC versions listed below, between v51 and v99, including every version found at a Hermes release tag. No runnable compiler was found for v51, so it follows the Hermes sources only. New versions are added from Hermes sources with `tools/extract_opcodes.py`; the converter and the processor share the same table.

<details>
<summary>All supported HBC versions (31)</summary>

v51, 58, 59, 60, 61, 62, 68, 69, 70, 71, 72, 73, 74, 76, 80, 81, 82, 83, 84, 85, 86, 87, 89, 90, 92, 94, 95, 96, 97, 98, 99

</details>

## Verification

- On a bundle of react-dom, lodash and others (v96, v98, v99; 59k–81k instructions): 0 missing or misnamed instructions and 0 decompilation failures.
- Share of calls linked to a target function:

  | Bundle | 1.6.0 | now | without `require` calls |
  |---|---|---|---|
  | React Native 0.76 app (with axios, react-navigation; 6,282 functions), v96 | 32% | 63% | 48% |
  | same app, v99 | 26% | 58% | 43% |
  | react-dom, lodash and others, v96 | 74% | 76% | 76% |
  | same bundle, v99 | 51% | 52% | 52% |

- The JS of that React Native app (v96) was run in Node.js and compared with the functions actually called. Of the calls resolved through variables, properties and modules, 3,618 of 3,619 were right; of those inferred by name, 653 of 661 (99%). All 1,884 `require` calls led to the right module. Calls that never ran could not be compared.
- After 1.13.0 added `this.method()` links, the comparison was repeated on a newly built app with the same setup (6,417 functions, v96). Of the 3,214 calls resolved through variables, properties, modules and `this`, 3,211 were right, 1 led to a different function, and 2 were missing some of the functions actually called. Of the 364 `this.method()` calls made directly in a function, 283 are linked without guessing (0 before). With methods of objects made with `new X()` linked as well, 3,288 of the 3,291 calls resolved in the same app were right, with no new mistakes.
- Of the 707 modules in the same app, `modules.tsv` marks exactly the 5 hand-written ones as likely app code (`앱 후보`). In another app built mostly from libraries that are not listed (1,991 modules) it leaves 132 candidates and 9 groups (`묶음`), with all 59 hand-written modules among the candidates.
- Libraries are recognized by exported names and by the import graph. Small ones (5 modules or fewer) stay among the candidates, and an app folder isolated from the rest of the code can become a group. These numbers come from test apps written for this purpose.
- 15 bundles taken from the release APKs of 7 open-source apps (LNReader, PocketPal, Zeus, BlueWallet, Mattermost, Bluesky, Joplin; v76–v99, 3.5–38.5 MB, 19,000–69,000 functions) all converted with no disassembly failures. Checked against the source of 6 of them, `findings.tsv` had 152 of the 153 URLs in the bundles (the other is an XML namespace, left out on purpose) and 247 of 248 API paths. Closed-source commercial apps have not been measured.
- [Regression tests](tests/README.md) check that `switch`, `try`/`catch`, calls with many arguments, `delete` and generators come out right in the decompiler. Zero failures does not mean every detail is exact, so check important findings against `out.hasm`.

<details>
<summary>Details</summary>

- The extension's analysis gives the same results as the Python converter on the 85 test bundles, 4 React Native 0.76 app bundles, 4 of the open-source app bundles above and 90 damaged bundles (1.13.0; 1.12.1 was checked on all 15). Programs opened by the extension from the test bundles match those built by the importer (Ghidra 11.2.1, 11.3.2, 11.4.3, 12.0.4, 12.1.4, 12.2).
- slaspecs for all 31 versions pass the sleigh compilers of Ghidra 11.3.2 and 12.1.4.
- The regression tests decompile bundles of 11 versions (v59–v99) in both Ghidra versions and check the contents.
- `examples/demo_app.js` and `examples/sample.js`, compiled with hermesc (hermes-compiler 0.17.0, HBC v96), checked in the GUI and headless:
  - 0 disassembly failures at function entry points
  - re-running Ghidra auto-analysis after the importer produces no errors
- Bundles built by 7 different Hermes compilers (v76, 83, 84, 89, 96, 98, 99):
  - functions, instructions and operands from `hbc.py` match hermes-dec 100% (hermes-dec used for cross-checking only)
  - every function decompiles in the Ghidra decompiler (0 failures)
- A synthetic bundle with 8,801 functions (328k instructions): successful decompilation of every function on v76, 89, 98 and 99 (measured with 1.4.3). Converting the React Native app bundle (6,282 functions) takes about 7 seconds; a bundle with that app repeated 6 times (37,337 functions) takes about a minute and 1.4 GB of memory. The open-source app bundles above took 24–140 seconds and 0.8–3.4 GB
- A 130 KB function and large literal buffers (overflow header format) parse and decompile
- Opcode tables were extracted from `BytecodeList.def` at Hermes release tags; the 27 versions other than v60, 71, 74 and 94 also match hermes-dec's tables in names, numbers and operands

</details>

## Related tools

Several Hermes analysis tools already exist. This one targets "in Ghidra, across many HBC versions, lightweight".

| Tool | Form | Notes |
|---|---|---|
| [hermes-dec](https://github.com/P1sec/hermes-dec) | CLI (Python) | Disassembly and pseudo-JS decompilation. Not used here; `--hermes-dec-js` can optionally produce its `out.js` alongside |
| [hbctool](https://github.com/bongtrop/hbctool) | CLI (Python) | Disassembly/reassembly (patching). Limited version support |
| [hermes_rs](https://crates.io/crates/hermes_rs) | Rust library | Disassembly/assembly, for scripting |
| [hermes-decomp](https://github.com/SymbioticSec/hermes-decomp) | CLI | Decompiler that recovers structured JavaScript (HBC 40–99) |
| BN-Hermes ([thesis](https://www.politesi.polimi.it/handle/10589/206456)) | Binary Ninja plugin | 2023 Politecnico di Milano master's thesis. Lifting and decompilation. No public repository found |
| HermesLoader (paper) | Ghidra extension | SURE '26 paper. Lifts all v96 opcodes to P-code for the Ghidra decompiler and xrefs. No public repository found |

**How this differs**

- **Versions**: processors (with p-code) for 31 versions from v51 to v99, generated from opcode tables extracted from Hermes sources. HermesLoader targets v96.
- **Setup**: install one extension zip and open bundles directly. Without the extension, the standard-library Python scripts and a folder copy are enough.
- **Assessment-oriented annotations and xrefs**: per-function strings, object/array literals and closure relations, plus string, closure and (partly inferred) call references.
- **Limitation**: decompiler output shows Hermes operations as calls. If you need code close to the original JavaScript, a dedicated decompiler such as hermes-decomp is a better fit.

## License

[MIT](LICENSE). Free for commercial use, modification and redistribution as long as the copyright and license notice are kept.

- The opcode tables (`processor/hermes_opcodes.json`) are extracted from [facebook/hermes](https://github.com/facebook/hermes) (MIT) sources.
- HBC file-format handling (`hbc.py`) was written from scratch based on the published structure definitions in Hermes (MIT) sources. No code from [hermes-dec](https://github.com/P1sec/hermes-dec) (AGPL-3.0) is used or included.
- See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.

## Notice

Use only for authorized security assessments and research. Do not commit target bundles or outputs (`*.ghidra/`, `findings.tsv`, `out.hasm`, `decompiled.c`, `out.js`) to a repository.
These patterns are already in [`.gitignore`](.gitignore), so they are excluded by default when you work in a clone of this repository (only the demo outputs in `examples/output/` are exempt). Check the `.gitignore` of any fork or other repository you move them to.
