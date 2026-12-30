# 예제: 데모 앱 분석하기

[`examples/demo_app.js`](../examples/demo_app.js)를 Hermes 바이트코드로 컴파일하고, 이 툴체인으로 Ghidra에서 분석하는 과정을 처음부터 끝까지 보여줍니다.
데모 앱은 실제 앱과 관계없는 더미 코드입니다. 진단에서 자주 찾는 패턴을 일부러 넣어 두었습니다.

| 넣어 둔 패턴 | 함수 |
|---|---|
| API 엔드포인트, 하드코딩 API 키 | 전역 `CONFIG` 객체 |
| 탈옥·루팅 탐지 경로 목록 | `isJailbroken` |
| 클라이언트 측 PIN 검증 | `validatePin` |
| 등급별 이체 한도 (클라이언트 하드코딩) | `transferLimit` |
| 로그인 요청 생성 | `LoginScreen.prototype.onSubmit` (익명 함수) |

화면은 모두 Ghidra 11.3.2에서 실제로 캡처했습니다. 1.5.0에서 임포터 콘솔에 추가된 `분기: switch= catch=` 줄과, 1.6.0과 1.8.0에서 디컴파일 창에 추가된 리터럴·호출 이름 주석은 화면에 없습니다.

---

## 1. 번들 만들기

이미 번들이 있으면 건너뛰세요. 데모용 번들은 `hermes-compiler` npm 패키지의 `hermesc`로 만들었습니다(HBC v96).

```bash
npm i hermes-compiler@0.17.0
# 패키지 안의 OS별 실행 파일을 씁니다 (linux64-bin / osx-bin / win64-bin\hermesc.exe)
node_modules/hermes-compiler/hermesc/linux64-bin/hermesc -emit-binary -out demo_app.hbc examples/demo_app.js
xxd demo_app.hbc | head -1
# 00000000: c61f bc03 c103 191f 6000 0000 ...   <- 매직 + 버전 0x60 = 96
```

> Hermes 컴파일러는 `class` 문법을 바로 받지 않습니다. 데모 앱은 그래서 생성자 함수와 `prototype`으로 썼습니다.
> 실제 RN 앱은 Babel이 먼저 변환하므로 신경 쓸 필요 없습니다.

## 2. 변환

```bash
python hbcconvertghidra.py demo_app.hbc
```

```
[hbc2ghidra] HBC 버전: v96
[hbc2ghidra] 디스어셈블 중...
[hbc2ghidra] 함수 12개, 명령 244개
[hbc2ghidra] 상호참조: 문자열 95, 클로저 11, 호출 9
[hbc2ghidra] 먼저 볼 것: 키·비밀값 1, URL 1, 경로 1, 루팅·후킹 탐지 5, 인증서 고정 0 (라이브러리 0줄 제외, findings.tsv)
[hbc2ghidra] 완료 -> demo_app.hbc.ghidra
```

이렇게 만든 산출물이 [`examples/output/`](../examples/output/)에 들어 있습니다.

- [`hermes_ghidra.json`](../examples/output/hermes_ghidra.json): 함수 메타데이터
- [`out.hasm`](../examples/output/out.hasm): 디스어셈블 (문자열·함수·리터럴 주석 포함)
- [`findings.tsv`](../examples/output/findings.tsv): 먼저 볼 것 (키 후보, URL, 경로, 탈옥 탐지와 쓰는 함수)
- [`decompiled.c`](../examples/output/decompiled.c): Ghidra 디컴파일러 결과 (7장의 `HermesExportDecomp.java`로 저장)

`hermes_ghidra.json`의 함수 하나는 이렇게 생겼습니다.

```json
{
  "id": 3,
  "name": "isJailbroken",
  "size": 65,
  "offset": 1748,
  "calls": 1,
  "closures": [],
  "strings": [],
  "literals": [
    "['/Applications/Cydia.app', '/bin/bash', '/usr/sbin/sshd', '/system/xbin/su']"
  ],
  "assigned_names": [
    "isJailbroken"
  ],
  "this_reg": 6,
  "switches": [],
  "catches": [],
  "noreturn_end": null
}
```

`strings`는 함수 안에서 쓰는 문자열 상수이고, `literals`는 객체·배열 리터럴(`NewObjectWithBuffer`, `NewArrayWithBuffer`)의 내용입니다.
`this_reg`(호출할 때 `this`를 넣는 레지스터), `switches`(점프 테이블), `catches`(예외 분기), `noreturn_end`(돌아오지 않는 호출로 끝나는 함수의 마지막 명령)는 디컴파일러가 인자와 흐름을 복원하는 데 씁니다.
그 밖에 `strings_table`(문자열 id별 파일 위치·길이), `string_values`(문자열 id별 값, 디컴파일러 이름용)와 `refs`(상호참조 목록 `[주소, 종류, 대상, 오퍼랜드 번호]`)가 들어 있습니다.
종류는 `s` 문자열, `f` 클로저 생성, `c` 호출입니다.

## 3. Ghidra로 임포트

프로세서 모듈이 설치돼 있어야 합니다([사용 가이드 2장](USAGE.md#2-프로세서-모듈-설치)).

**File → Import File**로 `hermes_image.bin`을 고르고, Format은 **Raw Binary**로 둡니다.
Language 옆 `...`을 눌러 `hermes`로 검색하면 설치된 버전이 나옵니다.

![Language 선택](images/06a_import_language.png)

**Options...** 버튼을 눌러 Base Address `0`, Length가 파일 크기 전체(데모는 `0xccd` = 3,277바이트)인지 확인합니다.

![임포트 설정](images/06b_import_dialog.png) ![임포트 옵션](images/06c_import_options.png)

임포트 후 프로젝트 창:

![프로젝트 창](images/01_project.png)

## 4. 임포터 실행

CodeBrowser로 열면 처음에는 전부 `??`입니다. Raw Binary에는 코드가 어디서 시작하는지 정보가 없기 때문입니다. 자동 분석은 **No**를 누르세요.

![임포터 실행 전](images/07a_before_importer.png)

Script Manager(초록 재생 아이콘)에서 `Hermes`로 필터링하고 `HermesImportDisasm.java`를 더블클릭한 뒤 `hermes_ghidra.json`을 고릅니다.

![Script Manager](images/07b_script_manager.png)

> 스크립트가 안 보이면 Script Manager 툴바의 **Manage Script Directories** 아이콘을 누르세요. Ghidra 11에서는 Bundle Manager 창이 열립니다. 거기서 초록 `+`로 이 저장소의 `ghidra_scripts` 폴더를 추가합니다.

콘솔에 결과가 나옵니다.

![임포터 콘솔](images/07c_importer_console.png)

## 5. 결과 보기

### 함수 목록과 북마크

Symbol Tree → Functions에 `F<id>_<이름>`으로 전 함수가 등록되고, Bookmarks(Ctrl+B)에 크기와 함께 정리됩니다.
이름이 없는 함수(`anon_N`)는 대부분 `prototype`에 붙인 메서드나 콜백입니다.

![Symbol Tree와 Bookmarks](images/05_bookmarks_symbols.png)

### 하드코딩된 설정값 찾기 — `F0_global`

전역 함수의 Plate 주석에 `CONFIG` 객체 리터럴이 그대로 보입니다. API 키와 엔드포인트가 평문입니다.

![global 리터럴](images/02c_listing_global_literal.png)

진단 판정 예: *클라이언트 번들에 API 키 하드코딩*. `out.hasm`에서도 바로 찾을 수 있습니다.

```bash
grep -n "apiKey" examples/output/out.hasm
# 30:==> 00000079: <NewObjectWithBuffer>: ...  # Object: {'baseUrl': 'https://api.example.com/v2', 'apiKey': 'DEMO-KEY-0000-NOT-A-REAL-SECRET', 'timeoutMs': 5000}
```

### 탈옥 탐지 로직 — `F3_isJailbroken`

Plate 주석에 검사하는 경로 목록이 나오고, 아래로 루프가 이어집니다.
`JLess`로 배열을 돌다가 `JmpTrue`로 `LoadConstTrue`(탐지됨)에 빠지는 구조입니다.

![isJailbroken](images/02b_listing_isJailbroken_literal.png)

**Window → Function Graph**로 보면 흐름이 더 분명합니다. 우회 지점(마지막 `Ret` 직전의 `LoadConstTrue`/`LoadConstFalse`)을 바로 찾을 수 있습니다.

![Function Graph](images/04_function_graph.png)

> Function Graph를 처음 열 때 "Nested Code Layout" 오류가 나면 툴바의 레이아웃 메뉴에서 **Flow Chart**를 고르세요.

### 클라이언트 검증 — `F4_validatePin`

문자열 상수(`"PIN_LENGTH"`, `"PIN_REPEAT"`, 정규식)와 `JStrictNotEqual` 분기로 검증 규칙을 읽을 수 있습니다.
서버가 같은 검증을 하는지 따로 확인해야 하는 항목입니다.

![validatePin](images/02_listing_validatePin.png)

### 함수 간 관계 — `F7_main`

EOL 주석 `-> closures: #8:anon_8`은 `main`이 8번 함수를 클로저로 만든다는 뜻입니다.
`Call*`은 레지스터 간접 호출이라, 변환기가 바로 앞의 `GetById`/`TryGetById`가 꺼내는 속성 이름으로 대상을 추정해 호출 참조를 붙입니다(6장). 추정할 수 없는 호출은 속성 이름을 보고 직접 따라가세요.

![main closures](images/03_listing_main_closures.png)

## 6. 상호참조로 따라가기

변환기는 문자열·클로저·호출 상호참조도 만듭니다. 콘솔에 개수가 나옵니다.

```
[hbc2ghidra] 상호참조: 문자열 95, 클로저 11, 호출 9
```

### 문자열에서 사용처 찾기

로그인 API 경로 `/auth/login`을 누가 쓰는지 보려면 **Window → Defined Strings**에서 찾거나 해당 주소로 이동합니다.
`XREF` 열에 `F9_onSubmit`이 바로 나옵니다. `application/json`, `transferLimit` 같은 다른 문자열도 사용처가 함께 보입니다.

![문자열 XREF](images/09_string_xrefs.png)

### 함수 안에서 보기 — `F9_onSubmit`

이름 없는 prototype 메서드였지만, 대입된 속성 이름으로 `F9_onSubmit`이 붙었습니다(`assigned as: .onSubmit`).

- 오퍼랜드: `offset s_/auth/login_0000031f`처럼 문자열 데이터에 연결되고, 오른쪽에 값이 표시됩니다
- 호출: `r1=>F4_validatePin`, `r6=>F2_request`처럼 호출 대상 함수가 표시됩니다
- 함수 머리 `XREF`: `F0_global`이 이 함수를 만들고 `(*)`, `F7_main`이 호출합니다 `(c)`

![onSubmit 상호참조](images/08_xrefs_onSubmit.png)

### 호출 관계 — Function Call Trees / Graph

`F7_main`에서 **Window → Function Call Trees**를 열면 아래로 펼쳐집니다.
`main → onSubmit → request → buildUrl`, `main → isJailbroken → exists`처럼 실제 소스의 호출 관계와 같습니다.

![Function Call Trees](images/10_call_trees.png)

**Window → Function Call Graph**:

![Function Call Graph](images/11_call_graph.png)

> 호출 참조 중 `CallDirect`가 아닌 것은 추정입니다. 레지스터, 바깥 함수의 변수, 객체 속성, 모듈에 담긴 함수와 `this`의 클래스를 추적하고,
> 그래도 모르면 속성 이름(`isJailbroken`, `onSubmit`)으로 후보를 찾습니다. 내장 함수 호출(`print`, `JSON.stringify`)은 연결하지 않습니다.

## 7. 디컴파일러로 읽기

Window → **Decompile**을 열고 함수를 고르면 의사 코드가 나옵니다.

### 로그인 처리 — `F9_onSubmit`

![onSubmit 디컴파일](images/12_decompiler_onSubmit.png)

```c
  uVar3 = GetById(uVar6,s_validatePin);
  uVar8 = undefined();
  uVar3 = Call2(uVar3,uVar8,uVar2);
  uVar5 = String(s_OK);
  cVar1 = StrictEqual(uVar3,uVar5);
  if (cVar1 != '\0') {
    ...
    PutNewOwnById(uVar6,uVar5,s_userId);
    PutNewOwnById(uVar6,uVar2,s_pin);
    uVar5 = String(s_POST);
    uVar2 = String(s__auth_login);
    uVar2 = Call4(uVar7,uVar8,uVar5,uVar2,uVar6);
```

`validatePin(pin) === "OK"`일 때만 `/auth/login`으로 `{userId, pin}`을 보내는 구조가 한눈에 보입니다.
PIN 검증이 클라이언트에서만 이뤄진다는 진단 포인트입니다. 실패 쪽 `failCount` 증가도 같은 화면 아래에 있습니다.

### 탈옥 탐지 루프 — `F3_isJailbroken`

![isJailbroken 디컴파일](images/13_decompiler_isJailbroken.png)

경로 배열(`NewArrayWithBuffer`, 내용은 바로 위 주석)을 `while` 루프로 돌며 `exists`를 호출하고, 하나라도 참이면 `true`를 반환합니다.
후킹 지점은 이 함수의 반환값이나 `exists` 호출입니다.

### 전체 저장

Script Manager에서 `HermesExportDecomp.java`를 실행하면 모든 함수의 의사 코드를 파일 하나로 저장합니다.
결과가 [`examples/output/decompiled.c`](../examples/output/decompiled.c)입니다. 함수가 많은 앱은 이 파일을 grep으로 검색한 뒤 Ghidra에서 해당 함수로 이동하는 방식이 빠릅니다.

> 디컴파일 결과는 Hermes 연산을 호출 형태로 보여 줍니다. 읽는 법은 [문제 해결](TROUBLESHOOTING.md#디컴파일-결과에-getbyid-call2-같은-함수가-가득함)에 정리돼 있습니다.
