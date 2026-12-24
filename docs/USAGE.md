# 사용 가이드

React Native 앱의 Hermes 번들을 Ghidra에서 분석하기까지의 전체 절차입니다.
확장을 쓰면 바로 아래 [0장](#0-확장으로-바로-열기)만으로 끝나고, 변환기를 쓰면 1장부터 순서대로 따라 하면 됩니다.

- [0. 확장으로 바로 열기](#0-확장으로-바로-열기)
- [1. 준비](#1-준비)
- [2. 프로세서 모듈 설치](#2-프로세서-모듈-설치)
- [3. 앱에서 번들 꺼내기](#3-앱에서-번들-꺼내기)
- [4. 번들 변환](#4-번들-변환)
- [5. Ghidra에서 분석](#5-ghidra에서-분석)
- [6. 분석 요령](#6-분석-요령)
- [7. headless 일괄 처리](#7-headless-일괄-처리)
- [8. 업데이트·삭제](#8-업데이트삭제)

문제가 생기면 [TROUBLESHOOTING.md](TROUBLESHOOTING.md)를 보세요.

---

## 0. 확장으로 바로 열기

파이썬 없이 Ghidra만으로 번들을 엽니다. 1, 2, 4장과 5-1, 5-2장을 대신합니다.

### 설치

1. [Releases](https://github.com/ejmlf0/hermes-ghidra/releases)에서 쓰는 Ghidra와 **같은 버전**의 `ghidra_<버전>_PUBLIC_..._HermesGhidra.zip`을 받습니다. 압축은 풀지 않습니다. 같은 버전이 없으면 앞 두 자리가 같은 것(Ghidra 12.1.2면 12.1.4용)을 받고, 설치할 때 나오는 버전 경고에서 `Install Anyway`를 누릅니다.
2. Ghidra 프로젝트 창에서 **File → Install Extensions** → 초록 `+` → zip 선택 → OK
3. Ghidra를 다시 시작합니다.

macOS에서 Ghidra 12.1.4나 12.2를 쓰면 디컴파일러를 [한 번 빌드](TROUBLESHOOTING.md#macos의-ghidra-1214-122에서-디컴파일이-모두-실패함)해야 합니다. 배포본에 들어 있지 않습니다.

전에 `<GHIDRA_HOME>/Ghidra/Processors/Hermes`를 복사해 두었다면 지우세요. 그대로 두어도 열리지만, 예전 버전이 남아 있으면 그쪽 정의가 쓰일 수 있고 로그에 `previously defined` 오류가 나옵니다.

### 열기

1. **File → Import File** → `index.android.bundle`(iOS는 `main.jsbundle`)
2. Format이 `React Native Hermes Bytecode`, Language가 번들 버전에 맞게 잡혀 있으면 OK

![확장 임포트 창](images/14_extension_import.png)

APK에서 꺼내지 않아도 됩니다. **File → Open File System**으로 APK를 열고 `assets/index.android.bundle`에서 우클릭 → **Import**를 고르세요. iOS IPA는 복호화한 것이어야 합니다.

함수 6,538개짜리 React Native 앱 번들이 12초쯤, 배포된 큰 앱(번들 19~38.5MB)이 3~5분 걸렸습니다. 바로 [5-3장](#5-3-결과-확인)의 상태가 되며, 임포터 스크립트를 돌릴 필요가 없습니다. 자동 분석은 결과에 엉뚱한 것을 더하므로 꺼 두었고, 묻지도 않습니다.

### 먼저 볼 것

**Window → Bookmarks**에서 `Findings`로 거르면 키·비밀값, URL, 경로, 루팅·후킹 탐지, 인증서 고정 후보가 그것을 쓰는 함수와 함께 나옵니다. 줄을 누르면 그 함수로 갑니다. 내용과 한계는 [4장](#4-번들-변환)의 `findings.tsv`와 같습니다.

![Hermes Findings](images/15_extension_findings.png)

Script Manager에서 `HermesExportReports.java`를 실행하면 `findings.tsv`, `modules.tsv`, `out.hasm`을 고른 폴더에 저장합니다. `HermesExportDecomp.java`도 확장에 들어 있습니다.

### headless

```bash
mkdir -p "$PWD/ghidra_proj"
<GHIDRA_HOME>/support/analyzeHeadless "$PWD/ghidra_proj" app \
  -import index.android.bundle \
  -postScript HermesExportReports.java "$PWD/reports" \
  -postScript HermesExportDecomp.java "$PWD/decompiled.c"
```

### 확장 직접 만들기

받을 zip이 없는 Ghidra 버전이면 직접 만듭니다. 그 Ghidra가 요구하는 JDK와 Gradle(11.2~12.1은 JDK 21과 Gradle 8.5 이상, 12.2는 JDK 25와 Gradle 9.1 이상), 파이썬 3.8 이상이 필요하고, 파이썬은 빌드할 때만 씁니다.

```bash
git clone https://github.com/ejmlf0/hermes-ghidra.git && cd hermes-ghidra
gradle -p extension -PGHIDRA_INSTALL_DIR=<GHIDRA_HOME>
# -> extension/dist/ghidra_<버전>_PUBLIC_<날짜>_HermesGhidra.zip
```

## 1. 준비

| 항목 | 버전 | 비고 |
|---|---|---|
| Python | 3.8 이상 | Windows는 설치 시 "Add to PATH" 체크 |
| Ghidra | 11.2 이상 (11.2.1, 11.3.2, 11.4.3, 12.0.4, 12.1.4, 12.2에서 검증) | |
| JDK | 21 (Ghidra 12.2는 25) | Ghidra 요구사항. JRE가 아닌 JDK |

```bash
git clone https://github.com/ejmlf0/hermes-ghidra.git
cd hermes-ghidra
```

파이썬 패키지는 따로 설치할 것이 없습니다. 변환기와 프로세서 생성기는 표준 라이브러리만 씁니다.

## 2. 프로세서 모듈 설치

Ghidra가 Hermes opcode를 이해하려면 프로세서 모듈이 필요합니다. 한 번만 하면 됩니다.

### 2-1. 생성과 컴파일

```bash
cd processor

# 필요한 버전만 (권장)
python gen_hermes_sleigh.py -v 96 --ghidra "C:\tools\ghidra_11.3.2_PUBLIC"

# 여러 버전
python gen_hermes_sleigh.py -v 90,95,96 --ghidra <GHIDRA_HOME>

# 표에 있는 전 버전 (v51~v99 중 31개, 몇 초)
python gen_hermes_sleigh.py --all --ghidra <GHIDRA_HOME>
```

`--ghidra`를 주면 Ghidra에 들어 있는 sleigh 컴파일러로 `.sla`까지 만들어 문법 오류를 미리 걸러냅니다.
`--ghidra` 없이 만들면 Ghidra가 그 언어를 처음 쓸 때 자동으로 컴파일합니다.

어떤 버전이 필요한지 모르면 `python hbc.py <번들>`로 확인하세요(3장). 같은 `-o` 폴더에 버전을 나눠 생성해도
언어 목록(`Hermes.ldefs`)에는 그 폴더의 모든 버전이 남으니, 생성할 때마다 폴더 전체를 다시 복사하면 됩니다.

### 2-2. 복사

생성된 `processor/Hermes` 폴더를 통째로 Ghidra 프로세서 폴더에 복사합니다.

```
<GHIDRA_HOME>/Ghidra/Processors/Hermes/
    Module.manifest
    data/languages/Hermes.ldefs
    data/languages/Hermes96.slaspec / .sla / .pspec / .cspec
```

Windows 예:

```bat
xcopy /E /I /Y Hermes "C:\tools\ghidra_11.3.2_PUBLIC\Ghidra\Processors\Hermes"
```

Ghidra를 다시 시작하고, Import 대화상자의 Language 목록에서 `hermes`로 검색해
`Hermes:LE:32:v96`이 보이면 설치된 것입니다.

## 3. 앱에서 번들 꺼내기

| 플랫폼 | 위치 |
|---|---|
| Android | APK 압축 해제 후 `assets/index.android.bundle` |
| iOS | 복호화한 IPA의 `Payload/<앱>.app/main.jsbundle` |
| Expo OTA | 앱 데이터 폴더의 `.expo-internal/` 등 업데이트 번들 (기기에서 추출) |

Hermes 번들인지, 몇 버전인지 확인:

```bash
python hbc.py index.android.bundle
# HBC 버전 : v96
# 지원     : 예
# 함수     : 10555
# 문자열   : 3376
# Ghidra   : Hermes:LE:32:v96
# 프로세서 : cd processor && python gen_hermes_sleigh.py -v 96 --ghidra <GHIDRA_HOME>
```

`xxd index.android.bundle | head -1`로 봐도 됩니다. `c61f bc03 c103 191f` 다음 4바이트가 버전입니다(`60 00 00 00` = v96).

첫 바이트가 `var __BUNDLE_START_TIME__` 같은 평문 JS라면 Hermes가 아닙니다.
변환할 필요 없이 그대로 읽으면 됩니다.

> **판정 참고**: Hermes 바이트코드로 컴파일된 것 자체는 난독화가 아닙니다.
> 함수명과 문자열이 그대로 복원되면 식별자 난독화가 적용되지 않은 것입니다.

## 4. 번들 변환

```bash
python hbcconvertghidra.py index.android.bundle
```

출력 예:

```
[hbc2ghidra] HBC 버전: v96
[hbc2ghidra] 디스어셈블 중...
[hbc2ghidra] 함수 10555개, 명령 355881개
[hbc2ghidra] 상호참조: 문자열 25494, 클로저 10554, 호출 20436
[hbc2ghidra] 완료 -> ...\index.android.bundle.ghidra
```

옵션:

| 옵션 | 설명 |
|---|---|
| `-o <폴더>` | 출력 폴더 지정 (기본 `<번들>.ghidra`) |
| `--hermes-dec-js` | (선택) [hermes-dec](https://github.com/P1sec/hermes-dec)가 따로 설치돼 있으면 그 디컴파일 결과 `out.js`도 만듭니다. 없어도 모든 기능이 동작합니다 |

변환기는 번들을 직접 파싱합니다(`hbc.py`, `xref.py`, `flow.py`, `members.py`, `modules.py`, `findings.py`). 함수 6,282개짜리 React Native 앱 번들 변환이 7초 정도 걸립니다.

산출물:

| 파일 | 용도 |
|---|---|
| `hermes_image.bin` | Ghidra에 임포트할 파일 |
| `hermes_ghidra.json` | 임포터가 읽는 함수 메타데이터 |
| `out.hasm` | 전체 디스어셈블. 문자열·함수·리터럴 주석 포함. grep 검색용 |
| `findings.tsv` | 먼저 볼 문자열과 이름. 키·비밀값, URL, 경로, 루팅·후킹 탐지, 인증서 고정 후보 |
| `modules.tsv` | React Native 모듈 목록. 엑셀이나 텍스트 편집기로 엽니다 (모듈로 나뉜 번들만) |
| `HermesImportDisasm.java` | 임포터 스크립트 사본 |

**먼저 볼 것**: `findings.tsv`에는 진단할 때 먼저 확인할 값이 그것을 쓰는 함수와 함께 나옵니다. 예제 앱의 결과입니다(모듈이 없는 번들이라 `구분`과 `모듈`이 비어 있습니다).

```
구분  분류            값                               단서         함수                                      모듈
      키·비밀값       DEMO-KEY-0000-NOT-A-REAL-SECRET  속성 apiKey  F0_global
      URL             https://api.example.com/v2       baseUrl      F0_global
      경로            /auth/login                                   F9_onSubmit
      루팅·후킹 탐지  isJailbroken                     이름         F0_global, F3_isJailbroken, F7_main
      루팅·후킹 탐지  /system/xbin/su                  값의 모양    F3_isJailbroken
```

- 함수 이름은 Ghidra에 보이는 이름과 같습니다. `G`를 누르고 붙여 넣으면 이동합니다.
- React Native 앱이면 라이브러리로 알아본 코드의 값은 뒤쪽에 나옵니다.
- 글자 모양과 이름으로 고른 **후보**입니다. 키가 실제로 유효한지는 확인하지 않습니다.
- 실행 중에 조합하는 값, 이름도 모양도 특징이 없는 비밀값, 네이티브 코드(`.so`, 프레임워크)에 있는 탐지와 인증서 고정은 나오지 않습니다. 목록이 비어 있어도 없다고 판단하지 말고 아래 검색으로 한 번 더 확인하세요.

**앱 코드부터 보기**: React Native 앱은 모듈 대부분이 라이브러리입니다. `modules.tsv`를 열면 앱 코드로 보이는 모듈(`앱 후보`)이 맨 위에 있고, 줄마다 내보낸 이름, 쓰는 네이티브 모듈, 주요 문자열(URL과 경로 먼저)이 나옵니다.

```
구분     모듈  함수    단계  내보낸 이름               네이티브 모듈  주요 문자열
앱 후보  493   F4565   2     default                   FileCheck      '/sbin/su', '/system/xbin/su', ...
앱 후보  663   F5509   2     Session, login, signBody                 '/login'
```

볼 모듈을 정했으면 Ghidra에서 `G`를 누르고 `F5509_module_663`을 입력하면 됩니다.
`앱 후보`는 시작 모듈에서 `require`로 닿는 모듈 가운데 라이브러리와 그 안쪽을 뺀 것입니다. 작은 라이브러리는 섞일 수 있으니 `단계`가 작은 줄부터 보세요.
그 아래 `묶음 (190개)`은 바깥 모듈을 거의 가져오지 않고 외따로 뭉친 모듈들의 대표입니다. 대부분 이름을 모르는 라이브러리지만 앱의 독립된 폴더일 수도 있으니, 내보낸 이름을 보고 앱 코드 같으면 `묶음 안쪽 (대표 모듈 번호)` 줄에서 나머지를 찾으세요. 반대로 앱 모듈이 라이브러리와 같은 이름들을 내보내면 `라이브러리`로 나올 수 있으니, 못 찾으면 아래쪽 줄도 검색하세요.

> 산출물에는 대상 앱의 코드와 문자열이 그대로 들어 있습니다. 진단 자료 보관 규정에 맞게 관리하고, 저장소에 커밋하지 마세요. (`.gitignore`에 이미 제외돼 있습니다.)

## 5. Ghidra에서 분석

### 5-1. 임포트

1. 새 프로젝트를 만들거나 기존 프로젝트를 엽니다.
2. **File → Import File** → `hermes_image.bin`
3. 설정:
   - **Format**: Raw Binary
   - **Language**: `...` 버튼 → `hermes` 검색 → 번들 버전과 같은 `Hermes:LE:32:vNN`
   - **Options...** → Base Address `0`, **Length가 파일 크기 전체인지 확인**
4. OK

![Language 선택](images/06a_import_language.png)

![임포트 설정](images/06b_import_dialog.png) ![임포트 옵션](images/06c_import_options.png)

### 5-2. 임포터 실행

1. 임포트한 파일을 더블클릭해 **CodeBrowser**로 엽니다. 이 시점에는 전부 `??`로 보이는 것이 정상입니다.
2. "Analyze now?"는 **No**. 자동 분석은 시작점을 몰라 아무것도 못 합니다.
3. **Window → Script Manager** (툴바의 초록 재생 아이콘)를 엽니다.
4. 처음 한 번은 스크립트 폴더를 등록합니다. Script Manager 툴바의 **Manage Script Directories** 아이콘을 누르면
   Ghidra 11에서는 **Bundle Manager** 창이 열립니다. 초록 `+`를 눌러 이 저장소의 `ghidra_scripts` 폴더를 추가합니다.
   (`~/ghidra_scripts`에 `HermesImportDisasm.java`를 복사해 두면 등록 없이 바로 보입니다.)
5. 필터에 `Hermes` → `HermesImportDisasm.java` 더블클릭 → `hermes_ghidra.json` 선택

![Script Manager](images/07b_script_manager.png)

콘솔 예 (함수 12개짜리 데모 번들):

![임포터 콘솔](images/07c_importer_console.png)

함수가 수만 개인 실제 앱 번들은 수 분 걸리고, 5,000개마다 `... disasm N` 진행 로그가 나옵니다.

### 5-3. 결과 확인

- **Symbol Tree → Functions**: `F<id>_<함수명>` 형태로 모든 함수가 등록됩니다. 이름이 없거나 압축된 함수는 저장된 속성 이름이나 내보낸 이름으로, React Native 모듈 함수는 `F<id>_module_<모듈 번호>`로 나옵니다. 알 수 있는 이름이 없으면 `F<id>_anon_<id>`입니다.
- **Listing**: 실제 Hermes 명령어가 보입니다.
- **Plate 주석** (함수 위 `*` 상자):
  - `Hermes #id 이름`
  - `size`(바이트), `calls`(Call·Construct 수), `closures`(만드는 하위 함수 수)
  - `name in bundle:` 다른 이름으로 바꿔 표시한 함수의 원래 이름
  - `module 663  requires: 1, 11` React Native 모듈 번호와 그 모듈이 가져오는 모듈 번호, `exports:` 내보낸 이름. `F…_module_11`을 찾으면 그 모듈로 갑니다
  - `strings:` 함수 안의 문자열 상수 (최대 8개 표시)
  - `literal:` 객체·배열 리터럴 내용 (하드코딩 설정, 경로 목록 등)
  - `assigned as:` 이름 없는 함수가 대입된 속성 이름 (`Session.prototype.login = function(){}` → `.login`). 이 이름이 함수 라벨로도 쓰입니다
- **EOL 주석**: `-> closures: #8:anon_8 ...` 이 함수가 만드는 하위 함수
- **문자열 데이터**: 문자열 저장소의 문자열이 `ds` 데이터로 정의됩니다. **Window → Defined Strings**에서 볼 수 있습니다. Hermes는 다른 문자열의 일부와 같은 문자열을 따로 저장하지 않습니다(`signingSecret`이 더 긴 문자열 안에 있는 경우). 그런 문자열은 `shared_strings` 블록에 사본을 만들어 목록에 나오게 하고, 참조도 사본에 모읍니다. 사본에서 번들 안의 원래 자리로 가는 참조가 있습니다
- **상호참조**:
  - 명령 오퍼랜드에 `offset s_/auth/login_...`처럼 문자열이 연결되고, 오른쪽에 값(`= "/auth/login"`)이 표시됩니다
  - 호출 명령에 `r6=>F2_request`처럼 대상 함수가 표시됩니다
  - 함수 머리의 `XREF` 열에 이 함수를 만드는 곳 `(*)`과 호출하는 곳 `(c)`이 나옵니다
  - 문자열이나 함수에서 우클릭 → **References → Show References to**로 사용처 전체를 봅니다
  - **Window → Function Call Trees**, **Function Call Graph**로 호출 관계를 봅니다
- **Bookmarks** (Ctrl+B): 타입 `Hermes`로 전 함수 목록
- **Decompile 창**: 함수를 고르면 의사 코드가 나옵니다. 아래 5-4를 보세요.
- **Function Graph** (Window → Function Graph): 조건 분기가 블록으로 나뉘어 그려집니다.
  처음 열 때 "Nested Code Layout" 오류가 나면 레이아웃 메뉴에서 **Flow Chart**를 고르세요.

![Listing](images/02b_listing_isJailbroken_literal.png)

![상호참조](images/08_xrefs_onSubmit.png)

![Function Call Trees](images/10_call_trees.png)

![Function Graph](images/04_function_graph.png)

> **보기 좋게 하는 설정**: Listing 툴바의 **Edit the Listing fields** 아이콘을 누르면 필드 머리글이 나옵니다.
> `Instruction/Data` 탭에서 **Mnemonic** 칸을 넓히면 `GetByIdShort` 같은 긴 이름이 잘리지 않고,
> `Plate` 탭에서 **Plate Comment** 칸을 넓히면 리터럴 주석이 한 줄에 다 보입니다.

### 5-4. 디컴파일러

Window → **Decompile**을 열고 Listing에서 함수를 고르면 의사 코드가 나옵니다.

![디컴파일러](images/12_decompiler_onSubmit.png)

- Hermes 연산은 함수 호출 형태로 나옵니다. 예: `GetById(obj, s_validatePin)`, `StrictEqual(a, b)`, `Call2(f, this, a)`, `CreateClosure(env, fn_F9_onSubmit)`
- 문자열 오퍼랜드는 `s_<문자열>`, 함수 오퍼랜드는 `fn_F<id>_<이름>`으로 표시됩니다. 라벨에 쓸 수 없는 문자는 `_`로 바꾸고(`/auth/login` → `s__auth_login`), 기호만 있는 문자열은 16진수(`=` → `s_x3d`)로 표시합니다
- 조건 분기와 반복문은 `if`/`while`/`do-while`로, 정수 `switch`는 `switch`로 복원됩니다. 문자열 `switch`(v97 이후)는 `StringSwitchIndex(x)`로 나오고 case마다 `case '값'` 주석이 붙습니다
- `if (Exception() != 0)`는 `try` 안에서 예외가 나면 `catch`로 간다는 표시입니다. 실제 호출이 아니고, 위치도 근사치입니다. `Catch()`는 잡힌 예외 값입니다
- `Call(f, this, a, b, …)`, `Construct(f, this, a, …)`는 `this`와 인자를 모두 나열합니다. `this` 포함 12개를 넘으면 `Call_MoreArgs(f, 개수, …)`로 앞의 12개만 나오니 나머지는 Listing이나 `out.hasm`에서 보세요
- 레지스터는 모두 8바이트 값(`undefined8`)으로 다룹니다. JS 값 타입은 추적하지 않습니다
- 객체·배열 리터럴의 내용은 `NewObjectWithBuffer(…)`·`NewArrayWithBuffer(…)` 바로 위 주석에 나옵니다. 1,000자를 넘으면 잘리니 전체는 `out.hasm`에서 보세요
- `/* -> F12_이름 */`은 바로 아래 호출이 그 함수를 부른다는 뜻입니다. 변수, 객체 속성, `require`로 가져온 모듈을 따라가 찾은 대상입니다. `F12_module_663`이면 그 모듈을 가져오는 `require`입니다. `F3_a | F4_b`처럼 여러 개면 그중 하나가 불립니다
- `/* NativeModules.FileCheck.exists */`, `/* JSON.stringify */`처럼 화살표 없는 이름은 바로 아래 호출이 부르는 대상입니다. 네이티브 모듈이나 엔진 내장 함수이거나, 어느 함수인지 확정하지 못한 호출입니다. `arg1`은 첫 번째 인자, `?`는 알 수 없는 부분입니다
- 그 밖의 `Call*` 대상은 Listing의 `=>F2_request` 표시나 XREF로 확인하세요

모든 함수의 의사 코드를 파일 하나로 저장하려면 Script Manager에서 `HermesExportDecomp.java`를 실행하고 저장할 파일을 고릅니다.
함수 1,000개마다 진행 상황이 콘솔에 나오고, 실패한 함수가 있으면 `<저장한 파일>.failed.tsv`에 따로 적습니다.
결과 예는 [`examples/output/decompiled.c`](../examples/output/decompiled.c)에 있습니다.

데모 앱으로 따라 하는 전체 과정은 [EXAMPLE.md](EXAMPLE.md)에 있습니다.

## 6. 분석 요령

### 명령어 읽는 법

- `rN`은 Hermes VM 레지스터입니다. 함수마다 독립적입니다.
- `GetById r_dst, r_obj, 캐시, string_id` 같은 명령의 마지막 숫자는 문자열 테이블 id입니다.
  어떤 문자열인지는 `out.hasm`의 같은 위치 주석(`# String: 'login'`)이나 Plate 주석에서 봅니다.
- `CreateClosure r_dst, r_env, function_id`는 하위 함수 생성입니다. function_id는 `F<id>_...` 라벨과 같은 번호입니다.
- `Call*`/`Construct`는 레지스터 간접 호출입니다. 변환기가 대상을 추정할 수 있으면 `=>F2_request`처럼 호출 참조를 붙입니다.
  표시가 없으면 바로 앞의 `GetById`/`GetByIdShort`로 꺼낸 속성 이름으로 직접 추적하세요(내장 함수, 동적으로 정해지는 대상 등).

### 자주 쓰는 검색

`out.hasm`에서 먼저 위치를 찾고 Ghidra에서 흐름을 보는 방식이 빠릅니다.

```bash
# 엔드포인트·키 후보
grep -nE "String: '(https?://|/api/)" out.hasm
grep -niE "String: '.*(secret|apikey|api_key|token|password).*'" out.hasm

# 객체·배열 리터럴 (하드코딩 설정, 경로 목록 등)
grep -nE "# (Object|Array):" out.hasm

# 특정 문자열을 쓰는 함수 찾기 -> 그 줄 위쪽의 "=> [Function #N" 이 소속 함수
grep -n "isJailbroken\|isRooted" out.hasm
# (Ghidra 에서는 Defined Strings 에서 문자열을 찾아 Show References to 로 바로 확인)
```

Ghidra에서는 **Search → For Strings**가 아니라 **Bookmarks 필터**나 **Symbol Tree 필터**에
함수명을 넣는 것이 빠릅니다. 문자열은 Plate 주석에 들어 있으므로 **Search → Program Text → Comments**로도 찾을 수 있습니다.

### 의사 코드로 읽기

Decompile 창이 가장 빠릅니다. 함수가 많으면 `HermesExportDecomp.java`로 전체를 저장한 뒤
`grep -n "s_password" decompiled.c`처럼 검색하고, 찾은 함수 이름으로 Ghidra에서 이동(`g`)하면 됩니다.

## 7. headless 일괄 처리

GUI 없이 프로젝트까지 한 번에 만들 수 있습니다.

```bash
python hbcconvertghidra.py index.android.bundle
mkdir -p "$PWD/ghidra_proj"

<GHIDRA_HOME>/support/analyzeHeadless "$PWD/ghidra_proj" app \
  -import index.android.bundle.ghidra/hermes_image.bin \
  -loader BinaryLoader -processor Hermes:LE:32:v96 -noanalysis \
  -scriptPath ./ghidra_scripts \
  -postScript HermesImportDisasm.java index.android.bundle.ghidra/hermes_ghidra.json \
  -postScript HermesExportDecomp.java index.android.bundle.ghidra/decompiled.c
```

프로젝트 폴더는 미리 만들고 절대 경로로 주세요. Ghidra 12는 `./ghidra_proj`처럼 `.`으로 시작하는 경로를 거부합니다.

마지막 `-postScript`는 전 함수 의사 코드 저장입니다. 필요 없으면 빼세요. 함수 8,801개짜리 번들에서 1분 정도 걸립니다.

Windows는 `analyzeHeadless.bat`를 쓰고 줄바꿈 `\` 대신 `^`를 씁니다.
끝나면 GUI에서 `ghidra_proj/app.gpr`을 열면 됩니다.

## 8. 업데이트·삭제

- **새 HBC 버전이 나왔을 때**:
  1. Hermes 소스에서 opcode 표 추가
     ```bash
     git clone --filter=blob:none --no-checkout https://github.com/facebook/hermes.git
     python tools/extract_opcodes.py --hermes ./hermes --list      # 버전과 출처 확인
     python tools/extract_opcodes.py --hermes ./hermes -v 100
     ```
     릴리스 태그가 있는 버전은 태그의 정의를 쓰고, 없으면 최근 커밋을 쓰니 출력의 "확인 필요"를 살펴보세요.
  2. `gen_hermes_sleigh.py -v 96,100 --ghidra ...` → 다시 복사
  3. 변환기는 같은 표를 읽으므로 따로 할 일이 없습니다. 다만 파일 헤더나 함수 헤더 형식이 바뀐 버전이면 `hbc.py`도 고쳐야 합니다

  같은 출력 폴더에 생성하면 이전에 만든 버전도 언어 목록에 남으므로 새 버전만 생성해도 됩니다.
- **이 저장소를 업데이트했을 때**: 프로세서 정의가 바뀌었을 수 있으니 2장대로 다시 생성·복사하고, 번들 변환과 임포트부터 다시 하세요. 임포터가 `프로세서 모듈이 예전 버전입니다`라고 경고하면 모듈을 다시 만들지 않은 것입니다.
- **확장**: 업데이트는 새 zip을 같은 방법으로 설치하고, 삭제는 **File → Install Extensions**에서 체크를 풉니다. Ghidra를 새 버전으로 바꾸면 그 버전의 zip을 다시 설치해야 합니다. 이미 연 프로그램은 그대로이니, 새 분석 결과가 필요하면 번들을 다시 임포트하세요.
- **삭제**: Ghidra를 끄고 `<GHIDRA_HOME>/Ghidra/Processors/Hermes` 폴더를 지웁니다.
