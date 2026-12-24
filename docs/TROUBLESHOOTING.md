# 문제 해결

## Ghidra 확장

### Format에 `React Native Hermes Bytecode`가 없음
- 확장을 설치한 뒤 Ghidra를 다시 시작했는지, **File → Install Extensions** 목록에 `HermesGhidra`가 체크돼 있는지 확인하세요.
- 평문 JS이거나 지원하지 않는 HBC 버전이면 나오지 않습니다. 지원하지 않는 버전이면 로그에 버전 번호가 남습니다.
- 앞에 다른 헤더가 붙은 파일은 알아보지 못합니다. 첫 8바이트가 `c61fbc03c103191f`여야 합니다.

### 설치할 때 버전이 다르다고 나옴
Ghidra는 확장을 만들 때 쓴 버전과 자기 버전이 조금이라도 다르면 경고합니다.
- 앞 두 자리가 같으면(12.1.4용을 12.1.2에) `Install Anyway`로 설치해도 됩니다. 11.2, 11.3, 11.4, 12.0, 12.1에 그 계열의 마지막 버전용을 설치해 테스트했습니다.
- 앞 두 자리가 다르면(12.1.4용을 12.2에) 취소하고 맞는 zip을 받거나 [직접 만드세요](USAGE.md#확장-직접-만들기).

### 로그에 `Language Hermes:LE:32:vNN previously defined`
예전에 복사한 `<GHIDRA_HOME>/Ghidra/Processors/Hermes`가 함께 있습니다. 그 폴더를 지우고 Ghidra를 다시 시작하세요.

## 변환기 (hbcconvertghidra.py)

### `Hermes 바이트코드가 아닙니다 (매직 불일치)`
평문 JS 번들이거나, 앞에 다른 헤더가 붙은 파일입니다.
`xxd 파일 | head -1`로 첫 8바이트가 `c61fbc03c103191f`인지 확인하세요.
평문 JS라면 변환 없이 바로 읽으면 됩니다.

### `이 툴체인의 프로세서 표에 vNN 가 없습니다` / `vNN opcode 표가 없습니다`
`tools/extract_opcodes.py`로 Hermes 소스에서 그 버전의 opcode 표를 추가하세요([사용 가이드 8장](USAGE.md#8-업데이트삭제)).
변환기와 프로세서가 같은 표를 쓰므로 표만 추가하면 둘 다 동작합니다.

### `세그먼트가 파일 범위를 벗어남` / `알 수 없는 opcode 0x..`
- 번들이 잘렸거나 손상됐을 수 있습니다. 원본 크기와 비교하세요.
- 파일은 온전한데 나온다면 그 버전의 파일 헤더나 함수 헤더 구조가 `hbc.py`가 아는 것과 다른 경우입니다.
  버전과 함께 이슈로 알려 주세요. 앞부분에 다른 헤더가 붙은 래핑 형식(일부 OTA 업데이트 번들)도 이렇게 실패할 수 있습니다.

### Windows에서 `UnicodeEncodeError: 'cp949' codec ...`
변환기는 파일을 모두 UTF-8로 쓰므로 보통 생기지 않습니다. 콘솔 출력에서 생기면:
```bat
set PYTHONUTF8=1
python hbcconvertghidra.py index.android.bundle
```

### `문자열 테이블을 읽지 못해 문자열 상호참조는 건너뜁니다`
변환기가 HBC 파일의 문자열 테이블을 직접 읽다가 실패한 경우입니다. 파일이 잘렸거나, 아직 확인하지 않은 새 버전의 헤더 구조일 수 있습니다.
클로저·호출 상호참조는 이 경우에도 만들어집니다. 재현되는 번들이 있으면 버전과 함께 이슈로 알려 주세요.

### 호출 참조(`=>함수`)가 기대보다 적음
다음 경우는 연결되지 않습니다.
- 매개변수로 받은 콜백, 배열에서 꺼낸 함수(`GetByVal`)
- 같은 이름의 함수·메서드가 4개 이상이라 후보를 좁히지 못한 경우
- 내장 함수(`print`, `JSON.stringify`)나 네이티브 모듈 호출
이럴 때는 바로 앞의 `GetById` 오퍼랜드에 연결된 속성 이름 문자열로 따라가세요.

### `--hermes-dec-js` 를 줬는데 out.js 가 없음
[hermes-dec](https://github.com/P1sec/hermes-dec)는 선택 사항이라 따로 설치해야 합니다(`pipx install hermes-dec`).
설치되지 않았으면 경고만 내고 나머지 변환은 그대로 끝냅니다. 의사 코드는 Ghidra 디컴파일러로도 볼 수 있습니다.

## 프로세서 모듈

### Import 대화상자에 `Hermes`가 안 보임
- 폴더 위치가 `<GHIDRA_HOME>/Ghidra/Processors/Hermes/data/languages/Hermes.ldefs`인지 확인하세요.
  `Processors/Hermes/Hermes/...`처럼 한 단계 더 들어가 있으면 인식하지 못합니다.
- Ghidra를 완전히 종료한 뒤 다시 시작하세요.

### `sleigh 컴파일러를 찾지 못했습니다`
`--ghidra`에는 `ghidra_11.x_PUBLIC` 폴더(그 안에 `support`, `Ghidra` 폴더가 있는 곳)를 넘겨야 합니다.

### macOS에서 `[!] sleigh vNN` 만 나오고 오류 메시지가 없음
브라우저로 받은 Ghidra zip을 풀면 실행 파일에 격리 속성(`com.apple.quarantine`)이 붙어, 네이티브 `sleigh`가 출력 없이 SIGKILL(신호 9)로 죽습니다.
생성기는 이 경우 원인을 안내하고 다음 후보(`mac_x86_64/sleigh` → `support/sleigh`, Java 컴파일러)로 자동 재시도합니다.
네이티브 실행 파일을 쓰려면 격리 속성을 지우세요. Ghidra 디컴파일러(`decompile`)도 같은 이유로 실행되지 않으니 함께 해결됩니다.
```bash
xattr -dr com.apple.quarantine <GHIDRA_HOME>
```

### 언어를 고를 때 `.sla` 컴파일 오류
생성 후 파일을 손으로 고쳤거나 Ghidra 버전이 다를 수 있습니다.
`gen_hermes_sleigh.py ... --ghidra <GHIDRA_HOME>`로 다시 생성해 오류 메시지를 확인하세요.

## Ghidra 임포트·임포터

### Listing이 `??`만 보이고 명령어가 없음
- 언어를 `Hermes:LE:32:vNN`이 아니라 다른 것(예: x86)으로 임포트했을 수 있습니다.
  프로그램을 지우고 다시 임포트하세요.
- 자동 분석만 돌리고 임포터를 실행하지 않았을 수 있습니다. Raw Binary에는 시작점 정보가 없으므로
  `HermesImportDisasm.java`를 실행해야 함수마다 디스어셈블됩니다.
- 특정 위치만 보고 싶으면 그 주소에서 키보드 `D`를 누르세요.

### 임포터 결과 `성공=1` 처럼 거의 안 됨 / 뒤쪽 함수가 전부 실패
Raw Binary 임포트 때 **Length가 기본값(예: 0x10000)으로 잘린** 경우입니다.
Options에서 Length를 파일 크기 전체로 하고 다시 임포트하세요.
파일 크기(16진수)는 `python -c "import os;print(hex(os.path.getsize('hermes_image.bin')))"`로 확인할 수 있습니다.

### `프로그램을 먼저 여세요` / `currentProgram is null`
Project 창의 Script Manager에서 실행한 경우입니다. 파일을 **CodeBrowser**로 연 다음
CodeBrowser의 Window → Script Manager에서 실행하세요.

### `프로그램 언어(...)와 번들 버전(...)이 다릅니다`
예를 들어 v96 번들을 v95 언어로 임포트한 경우입니다. 버전마다 opcode 번호가 달라
명령어가 엉뚱하게 해석되므로 맞는 버전으로 다시 임포트하세요. GUI에서는 진행할지 묻고, headless에서는 멈춥니다.
그래도 진행하려면 headless에서 json 경로 뒤에 `force`를 붙이세요.

### Script Manager에 `HermesImportDisasm`이 안 보임
Script Manager 툴바의 Manage Script Directories 아이콘 → (Ghidra 11) Bundle Manager의 초록 `+`로
`ghidra_scripts` 폴더(또는 산출물 폴더)를 추가하세요. `~/ghidra_scripts` 폴더에 복사하는 방법도 있지만,
Ghidra를 켠 뒤에 그 폴더를 새로 만들었다면 Ghidra를 다시 시작해야 보입니다.

### Listing에서 `GetByIdS...`처럼 명령어 이름이 잘림 / Plate 주석이 잘림
Listing 툴바의 **Edit the Listing fields**로 필드 머리글을 열고,
`Instruction/Data` 탭의 Mnemonic 칸, `Plate` 탭의 Plate Comment 칸을 끌어서 넓히세요.

### `프로세서 모듈이 예전 버전입니다` 경고 / `switch`·`catch`·호출 인자가 안 나옴
1.5.0 이전에 만든 프로세서 모듈이 설치돼 있습니다. 최신 `gen_hermes_sleigh.py`로 다시 만들어 복사하고 Ghidra를 재시작한 뒤,
번들도 다시 변환해 **임포트부터 다시** 하세요. `hermes_ghidra.json`도 새 변환기로 만든 것이어야 합니다.

### headless에서 `Path element starting with '.' is not permitted`
Ghidra 12는 `./ghidra_proj` 같은 프로젝트 경로를 거부합니다. `"$PWD/ghidra_proj"`처럼 절대 경로를 쓰세요.

### 디컴파일러 창이 의미 없는 코드를 보여줌 / 문자열이 `L'@'`처럼 나옴
저장소를 업데이트한 뒤 프로세서 모듈을 다시 만들지 않았거나, 예전 임포터로 만든 프로그램일 때 생깁니다.
최신 `gen_hermes_sleigh.py`로 모듈을 다시 생성해 덮어쓰고 Ghidra를 재시작한 뒤, **임포트부터 다시** 하세요
(임포터가 `strs`/`fnid` 공간에 이름을 붙여야 `s_이름`, `fn_F9_...`로 보입니다).

### 디컴파일 결과에 `GetById(...)`, `Call2(...)` 같은 함수가 가득함
정상입니다. Hermes 연산은 opcode 이름 그대로의 연산으로 나옵니다. 자주 보는 것:
- `GetById(obj, s_name)` = `obj.name`, `PutById(obj, value, s_name)` = `obj.name = value`
- `Call2(f, this, a)` = `f.call(this, a)`, `Construct*` = `new`
- `LoadParam(n)` = n번째 인자(0은 `this`), `GetGlobalObject()` = 전역 객체
- `truthy(x)` = 조건 분기의 참/거짓 판정, `undefined()` = `undefined` 상수
- `CreateClosure(env, fn_F9_onSubmit)` = 함수 #9를 클로저로 생성
- `Call(f, this, a, …)` = 인자가 많은 호출, `Call_MoreArgs(f, 개수, …)` = 앞의 12개만 표시한 호출
- `if (Exception() != 0)` = `try` 안에서 예외가 나는 경우의 분기 표시(실제 호출 아님), `Catch()` = 잡힌 예외 값

### 디컴파일 중 `Decompiler process died` / 시간 초과
매우 큰 함수(수십 KB 이상)에서 생길 수 있습니다. Edit → Tool Options → Decompiler에서
**Decompiler Timeout**과 **Max Payload**를 늘리세요. `HermesExportDecomp.java`는 headless 두 번째 인자로 함수당 제한 시간(초)을 받습니다.
실패한 함수의 주소, 크기, 이유는 `<저장한 파일>.failed.tsv`에 모입니다.

### macOS의 Ghidra 12.1.4, 12.2에서 디컴파일이 모두 실패함
이 두 버전의 Ghidra 배포본에는 macOS용 디컴파일러가 없습니다(11.2.1, 11.3.2, 11.4.3, 12.0.4에는 있음). Ghidra에 든 도구로 한 번 빌드하면 됩니다. 확장은 다시 설치하지 않아도 됩니다.

1. Apple 명령줄 도구를 설치합니다. 이미 있으면 있다고 나옵니다.
   ```bash
   xcode-select --install
   ```
2. Ghidra를 끄고 빌드합니다. JDK 21(12.2는 25)이 필요하고, 처음에는 Gradle을 내려받으므로 인터넷에 연결돼 있어야 합니다.
   ```bash
   cd <GHIDRA_HOME>/support/gradle
   ./gradlew buildNatives
   ```
3. `BUILD SUCCESSFUL`이 나오면 Ghidra를 다시 켜고 **Window → Decompile**을 엽니다.

Ghidra 12.1.4와 Apple Silicon 맥(macOS 26)에서 이렇게 빌드해 디컴파일되는 것을 확인했습니다. 디컴파일러가 들어 있는 버전인데 실패하면 [격리 속성](#macos에서--sleigh-vnn-만-나오고-오류-메시지가-없음)을 확인하세요.
빌드하지 않아도 Listing, 문자열, 상호참조, `Findings` 북마크는 쓸 수 있습니다.

## JDK

### Ghidra가 JDK 경로를 묻거나 실행이 안 됨
JDK 21이 필요합니다(JRE 불가). `JAVA_HOME`이 JDK 21 폴더를 가리키게 하거나,
처음 실행 때 나오는 경로 입력창에 JDK 21 폴더를 넣으세요.
