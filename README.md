# hermes-ghidra

[English](README.en.md) | **한국어**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)
![Ghidra 11.2–12.2](https://img.shields.io/badge/Ghidra-11.2%E2%80%9312.2-red.svg)
![HBC v51–v99](https://img.shields.io/badge/HBC-v51%E2%80%93v99-informational.svg)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

React Native **Hermes 바이트코드(HBC)** 를 Ghidra에서 분석하기 위한 툴체인입니다.

![isJailbroken 함수 분석 화면](docs/images/02b_listing_isJailbroken_literal.png)

- **Ghidra 확장**: 번들을 변환 없이 바로 엽니다. APK 안의 번들도 열리고, 아래 프로세서와 분석이 모두 들어 있습니다.
- **Hermes SLEIGH 프로세서**: opcode를 실제 명령어로 디스어셈블하고, 모든 opcode의 의미(p-code)를 정의해 **Ghidra 디컴파일러**가 동작합니다. HBC v51~v99를 지원합니다.
- **변환기**: 번들을 직접 파싱해(자체 디스어셈블러 `hbc.py`) Ghidra용 이미지·함수 메타데이터·디스어셈블 목록을 만듭니다. 외부 의존성이 없습니다.
- **Ghidra 임포터 스크립트**: 함수를 만들고 이름, 크기·호출 수, 클로저 관계, 문자열, 객체·배열 리터럴 주석과 북마크를 붙입니다.
- **디컴파일 내보내기**: 전 함수의 의사 코드를 파일 하나로 저장합니다.
- **먼저 볼 것 목록**: 하드코딩된 키 후보, 서버 주소, API 경로, 루팅·후킹 탐지, 인증서 고정 후보를 그것을 쓰는 함수, 모듈과 함께 `findings.tsv` 한 파일로 모읍니다.
- **상호참조**: 문자열 데이터를 정의하고 문자열·클로저·호출 참조를 만들어, Ghidra의 XREF, References To, Function Call Trees, Function Call Graph가 그대로 동작합니다. 바깥 함수의 변수에 담긴 함수를 부르는 호출도 대상까지 이어집니다.

## 문서

| 문서 | 내용 |
|---|---|
| [따라 하기](docs/WALKTHROUGH.md) | APK를 열어 요청 서명 키와 서명 규칙을 찾고, 실제 요청과 대조하는 진단 과정 |
| [예제](docs/EXAMPLE.md) | 데모 앱을 처음부터 끝까지 분석하는 과정 (스크린샷 포함) |
| [사용 가이드](docs/USAGE.md) | 설치, 번들 추출, 변환, Ghidra 분석, 분석 요령, headless 처리 |
| [문제 해결](docs/TROUBLESHOOTING.md) | 자주 나오는 오류와 해결 방법 |
| [변경 이력](CHANGELOG.md) | |

## 빠른 시작

### 확장으로 바로 열기 (권장)

1. [Releases](https://github.com/ejmlf0/hermes-ghidra/releases)에서 쓰는 Ghidra와 **같은 버전**의 zip을 받습니다(11.2부터 계열마다 마지막 버전용이 있고, [같은 계열이면 설치됩니다](docs/USAGE.md#0-확장으로-바로-열기)). 없으면 [직접 만듭니다](docs/USAGE.md#확장-직접-만들기).
2. Ghidra 프로젝트 창에서 **File → Install Extensions** → `+` → zip 선택 → Ghidra 재시작
3. **File → Import File**로 `index.android.bundle`을 엽니다. Format이 `React Native Hermes Bytecode`로 잡히면 OK만 누르면 됩니다.

![확장 화면](docs/images/15_extension_findings.png)

키 후보, URL, 루팅 탐지처럼 먼저 볼 값은 **Window → Bookmarks**에서 `Findings`로 거르면 나옵니다.

### 변환기로 열기

확장을 설치할 수 없거나, 표를 파일로 먼저 보고 싶거나, 다른 도구와 이어 쓸 때의 방법입니다. 파이썬 3.8+ 표준 라이브러리만 씁니다. 설치할 패키지가 없습니다.

```bash
# 1. 번들의 HBC 버전 확인
python hbc.py index.android.bundle
#    HBC 버전 : v96
#    Ghidra   : Hermes:LE:32:v96
#    프로세서 : cd processor && python gen_hermes_sleigh.py -v 96 --ghidra <GHIDRA_HOME>

# 2. 그 버전의 프로세서 모듈 생성 (여러 버전은 -v 89,96, 전 버전은 --all)
cd processor && python gen_hermes_sleigh.py -v 96 --ghidra <GHIDRA_HOME> && cd ..
#    -> processor/Hermes 폴더를 <GHIDRA_HOME>/Ghidra/Processors/Hermes 로 복사하고 Ghidra 재시작

# 3. 번들 변환
python hbcconvertghidra.py index.android.bundle
#    -> index.android.bundle.ghidra/ 에 hermes_image.bin(임포트할 파일),
#       hermes_ghidra.json(임포터 입력), out.hasm(전체 디스어셈블)이 생깁니다.
#       findings.tsv 에는 키·비밀값, URL, 루팅 탐지, 인증서 고정 후보가 쓰는 함수와 함께 나옵니다.
#       React Native 앱이면 modules.tsv(모듈 목록)도 생깁니다. 앱 코드로 보이는 모듈이 맨 위에 있습니다

# 4. Ghidra
#    hermes_image.bin 을 Raw Binary / Hermes:LE:32:v96 / Base 0x0 으로 임포트 (자동 분석은 No)
#    CodeBrowser 의 Script Manager 에서 HermesImportDisasm.java 실행 -> hermes_ghidra.json 선택
#    Window > Decompile 로 의사 코드 확인
```

자세한 절차는 [사용 가이드](docs/USAGE.md)를 보세요.

## 화면

![디컴파일러](docs/images/12_decompiler_onSubmit.png)

Listing(가운데)과 Ghidra 디컴파일러(오른쪽). 같은 함수의 디컴파일 결과(일부)는 이렇습니다.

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

`validatePin(pin) === "OK"`일 때만 `/auth/login`으로 `{userId, pin}`을 보내고, 아니면 `failCount`를 올리는 흐름이 그대로 읽힙니다.
Hermes 연산은 opcode 이름의 함수 호출로, 문자열·함수 오퍼랜드는 `s_이름`·`fn_F<id>_이름`으로 나오고 분기는 `if`로 복원됩니다.
변수 선언부와 뒷부분만 `...`로 줄였고 나머지는 출력 그대로입니다. 전체는 [`examples/output/decompiled.c`](examples/output/decompiled.c)에 있습니다.

| | |
|---|---|
| ![탈옥 탐지 루프 디컴파일](docs/images/13_decompiler_isJailbroken.png) | ![Function Graph](docs/images/04_function_graph.png) |
| 탈옥 탐지 경로 배열을 도는 `while` 루프 | 같은 함수의 Function Graph |
| ![하드코딩 설정값](docs/images/02c_listing_global_literal.png) | ![상호참조](docs/images/08_xrefs_onSubmit.png) |
| 전역 객체 리터럴에 하드코딩된 API 키 | 문자열·호출 상호참조 (`offset s_/auth/login`, `=>F2_request`, 함수 머리 XREF) |
| ![Function Call Trees](docs/images/10_call_trees.png) | ![Function Call Graph](docs/images/11_call_graph.png) |
| Function Call Trees로 본 호출 관계 | Function Call Graph |

화면 속 앱은 [`examples/demo_app.js`](examples/demo_app.js)로 만든 더미입니다. 같은 번들로 만든 산출물이 [`examples/output/`](examples/output/)에 있습니다.

## 구성

```
hbcconvertghidra.py                     번들 -> Ghidra 패키지 변환기
xref.py                                 상호참조 분석 (레지스터·클로저 변수 추적)
flow.py                                 객체 속성과 React Native 모듈을 지나는 함수 추적 (xref.py 가 사용)
members.py                              this.메서드() 의 클래스와 async 함수의 이름 찾기 (xref.py 가 사용)
modules.py                              React Native 모듈 목록(modules.tsv) 작성
findings.py                             키·URL·루팅 탐지·인증서 고정 후보 목록(findings.tsv) 작성
hbc.py                                  HBC 파서·디스어셈블러 (단독 실행 시 버전 확인)
extension/                              번들을 바로 여는 Ghidra 확장 (로더, 자바로 옮긴 분석)
ghidra_scripts/HermesImportDisasm.java  Ghidra 임포터 (디스어셈블 + 함수/주석/북마크/상호참조)
ghidra_scripts/HermesExportDecomp.java  전 함수 디컴파일 결과를 파일로 저장
processor/gen_hermes_sleigh.py          Hermes 프로세서 모듈 생성기 (명령어 + p-code)
processor/hermes_opcodes.json           버전별 opcode 표 (Hermes 소스에서 추출, MIT)
tools/extract_opcodes.py                Hermes 소스에서 opcode 표를 추출·추가하는 도구
examples/demo_app.js                    예제용 데모 앱 (더미)
examples/sample.js                      최소 테스트용 더미
examples/output/                        demo_app 변환 결과 (json, hasm, 디컴파일 결과)
tests/                                  회귀 테스트와 테스트용 더미 번들
docs/                                   예제, 사용 가이드, 문제 해결, 스크린샷
```

## 요구 사항

- 변환기로 열 때: Python 3.8 이상 (추가 패키지 없음). 확장으로 열 때는 필요 없습니다
- Ghidra 11.2 이상과 그 Ghidra가 요구하는 JDK(12.1까지 21, 12.2는 25). 11.2.1, 11.3.2, 11.4.3, 12.0.4, 12.1.4, 12.2에서 검증
- macOS에서 Ghidra 12.1.4, 12.2를 쓰면 디컴파일러를 [한 번 빌드](docs/TROUBLESHOOTING.md#macos의-ghidra-1214-122에서-디컴파일이-모두-실패함)해야 합니다

## 동작 방식과 한계

- 오퍼랜드는 크기별 토큰으로 정의해 UInt32·string_id 같은 멀티바이트 값이 정확히 표시됩니다. `Reg8`만 `r0..r255`로 표시합니다.
- **p-code(디컴파일러)**
  - 레지스터는 8바이트 값으로 두고, JS 연산(`GetById`, `Add`, `Call2` 등)은 opcode 이름 그대로의 사용자 정의 연산(pcodeop)으로 정의했습니다. 그래서 디컴파일 결과에 `GetById(obj, s_name)`처럼 나옵니다.
  - 목적지 레지스터는 대입, 상수는 인자로 넘깁니다. `*ById`의 캐시 인덱스처럼 의미 없는 오퍼랜드는 뺍니다.
  - 조건 분기는 비교 연산 결과로 `if`를 만들고(`JLess` → `Less(a,b)`, `JmpFalse` → `truthy(x)`), `Ret`은 값을 반환합니다.
  - 문자열 id와 함수 id는 전용 주소 공간(`strs`, `fnid`)을 가리키게 하고 임포터가 그 주소에 이름을 붙여, 디컴파일러에 `s_validatePin`, `fn_F9_onSubmit`으로 보입니다.
  - `switch`(`SwitchImm` 계열)는 번들의 점프 테이블을 읽어 `switch`로 복원합니다. 문자열 `switch`(v97 이후)는 case 자리에 `case '값'` 주석이 붙습니다.
  - `Call`, `Construct`, `CallBuiltin`처럼 인자를 프레임 끝 레지스터로 넘기는 호출도 `Call(f, this, a, b, …)`로 인자를 나열합니다. 인자(`this` 포함)가 12개를 넘으면 디컴파일러 한계 때문에 `Call_MoreArgs(f, 개수, 앞의 12개)`로 줄입니다. `CallWithNewTargetLong`은 인자 개수만 나옵니다.
  - `try`/`catch`는 근사치입니다. `catch` 블록이 결과에 남도록 `try` 시작과 그 안에서 값이 바뀌는 지점에 `if (Exception()) goto catch` 분기를 넣습니다. `Exception()`은 실제 호출이 아니며, `Catch()`가 잡힌 예외 값입니다.
  - 제너레이터는 `SaveGenerator()` 분기로 `yield` 뒤의 코드가 이어집니다. v97 이후는 상태 번호를 비교하는 코드로 나옵니다.
  - 이 정보는 임포터(`HermesImportDisasm.java`)가 넣으므로, 임포터를 돌리지 않으면 `catch` 블록과 프레임 인자는 나오지 않습니다.
  - 객체·배열 리터럴은 `NewObjectWithBuffer(…)` 바로 위에 내용을 주석으로 붙입니다(1,000자까지, 전체는 `out.hasm`).
  - 바깥 함수의 변수는 `LoadFromEnvironment(env, 번호)`로 나옵니다. 변수, 객체 속성, 모듈을 따라가 찾은 호출에는 `/* -> F12_이름 */` 주석을 붙입니다. 이을 함수가 없으면 `/* NativeModules.FileCheck.exists */`처럼 부르는 대상의 이름을 붙이고, 앞부분을 모르면 `?.push`로 씁니다. 함수가 아닌 값은 추적하지 않습니다.
  - JS 값 타입은 추적하지 않습니다. 원래 JS 문법으로 복원하는 도구가 아니라, Ghidra 안에서 흐름과 데이터 사용을 빠르게 읽는 용도입니다.
- 상호참조는 변환기가 디스어셈블 결과를 분석해 만들고 임포터가 Ghidra에 등록합니다. 문자열·클로저 참조는 정확하고, `CallDirect`가 아닌 호출은 추정입니다.

<details>
<summary>상호참조 종류별 동작</summary>

- **문자열 (READ)**: `string_id` 오퍼랜드 → 문자열 저장소의 실제 문자열 데이터. 정확합니다.
- **클로저 (DATA)**: `CreateClosure` 계열의 `function_id` → 생성되는 함수. 정확합니다.
- **호출 (COMPUTED_CALL)**: `CallDirect`는 정확합니다. `Call*`/`Construct*`는 분기와 `try`/`catch`를 따라가며 대상 레지스터에 담길 수 있는 함수를 찾습니다.
  - 지역 변수나 바깥 함수의 변수에 담긴 함수: 변수에 저장되는 함수를 모두 연결합니다. 변수에 여러 함수가 저장되면 대상도 여러 개이고, 8개를 넘으면 연결하지 않습니다.
  - 객체 속성과 모듈: 번들 안에서 만든 객체와 React Native 모듈(`__d`로 등록)의 `exports`는 저장된 함수를 따라가 연결합니다. `require(deps[k])`는 그 모듈 함수로 연결합니다.
  - `this.메서드()`: `this`가 어느 클래스나 객체인지 찾아 그 메서드로 연결합니다. 부모 클래스의 메서드와 자식 클래스에서 다시 정의한 메서드도 후보에 넣습니다. 화살표 함수의 `this`, `bind(this)`, `this.이름 = 함수`도 따라갑니다. `new X()`로 만든 객체의 메서드는 객체가 변수, 모듈, `this.이름`에 담겨 있어도 X와 그 부모에서 찾습니다. 생성자가 다른 객체를 돌려주면 그 객체의 메서드도 후보에 넣습니다. 함수 하나가 부를 때마다 클래스를 새로 만들면 그 클래스들을 구별하지 못합니다. 번들에서 찾은 함수만 연결하므로, 같은 이름에 모르는 함수도 저장되거나 부모 클래스를 찾지 못하면 실제로 불리는 함수가 빠질 수 있습니다.
  - 어느 객체인지 모르는 속성 호출(`obj.foo()`): 이름으로 추정합니다. 이름은 함수 이름, `obj.foo = …` 대입, 클래스 메서드에서 모으고, 후보가 3개 이하일 때만 연결합니다. 같은 이름의 다른 함수로 이어질 수 있습니다. `Math.max`처럼 엔진 내장 객체에서 꺼낸 것은 연결하지 않습니다.
  - 매개변수로 받은 콜백은 그 함수를 만든 함수 안에서 바로 부른 자리의 인자만 따라갑니다. 다른 함수에서 불러 넘긴 콜백이나 전역 함수에 넘긴 콜백은 빠지므로, 콜백 호출에 붙은 대상이 전부가 아닐 수 있습니다. 다른 경로로 받은 콜백, 배열에서 꺼낸 함수, 네이티브 모듈은 연결하지 않습니다.
  - 함수 이름: 이름이 없거나 두 글자 이하로 압축된 함수는 저장된 속성 이름, 내보낸 이름, 클래스 메서드 이름으로 표시합니다. 번들에 있던 이름은 함수 위 주석에 남습니다.
  - async 함수: `async function login()`은 컴파일하면 함수 세 개로 나뉩니다. 겉 함수는 `login`, 실제 코드가 든 함수는 `login_body`, 그 사이의 함수는 `login_generator`로 표시합니다. 원래 이름을 알 수 없으면 `async_body`나 `generator_body`입니다.
- 객체·배열 리터럴 버퍼 안의 문자열 참조와 내장 함수(`print`, `JSON.stringify` 등) 호출은 만들지 않습니다.

</details>

- 지원 버전은 HBC v51~v99 중 아래 31개입니다. Hermes 릴리스 태그에 있는 버전은 모두 들어 있습니다. v51은 실행할 컴파일러를 구하지 못해 Hermes 소스만 보고 맞췄습니다. 새 버전은 `tools/extract_opcodes.py`로 Hermes 소스에서 표를 추가합니다. 변환기와 프로세서가 같은 표를 씁니다.

<details>
<summary>지원 HBC 버전 전체 목록 (31개)</summary>

v51, 58, 59, 60, 61, 62, 68, 69, 70, 71, 72, 73, 74, 76, 80, 81, 82, 83, 84, 85, 86, 87, 89, 90, 92, 94, 95, 96, 97, 98, 99

</details>

## 검증

- react-dom, lodash 등을 묶은 번들(v96·v98·v99, 명령 5.9만~8.1만 개)에서 빠지거나 이름이 틀린 명령 0개, 디컴파일 실패 0건.
- 대상 함수로 이어지는 호출의 비율:

  | 번들 | 1.6.0 | 지금 | `require` 호출을 빼면 |
  |---|---|---|---|
  | React Native 0.76 앱 (axios, react-navigation 포함, 함수 6,282개), v96 | 32% | 63% | 48% |
  | 같은 앱, v99 | 26% | 58% | 43% |
  | react-dom, lodash 등을 묶은 번들, v96 | 74% | 76% | 76% |
  | 같은 번들, v99 | 51% | 52% | 52% |

- 위 React Native 앱(v96)의 JS를 Node.js에서 실행해 실제로 불린 함수와 비교했습니다. 변수·속성·모듈을 따라가 찾은 호출은 3,619곳 중 3,618곳, 이름으로 추정한 호출은 661곳 중 653곳(99%)이 맞았습니다. `require` 1,884곳은 모두 맞는 모듈로 이어졌습니다. 실행되지 않은 호출은 비교하지 못했습니다.
- 1.13.0에서 `this.메서드()` 연결을 넣은 뒤, 같은 구성으로 새로 만든 앱(함수 6,417개, v96)으로 다시 비교했습니다. 변수·속성·모듈·`this`를 따라가 찾은 호출 3,214곳 중 3,211곳이 맞았고, 1곳은 다른 함수로 이어졌으며, 2곳은 실제로 불린 함수 일부가 후보에 없었습니다. 함수 안에서 바로 부르는 `this.메서드()` 364곳 중 283곳이 추정 없이 이어졌습니다(전에는 0곳). `new X()`로 만든 객체의 메서드까지 이은 뒤에는 같은 앱에서 찾은 호출 3,291곳 중 3,288곳이 맞았고, 새로 틀린 곳은 없었습니다.
- 같은 앱의 모듈 707개 중 `modules.tsv`의 앱 후보는 직접 작성한 모듈 5개뿐이었습니다. 목록에 없는 라이브러리 위주로 만든 다른 앱(모듈 1,991개)에서는 후보 132개와 묶음 9개로 줄었고, 직접 작성한 모듈 59개가 모두 후보에 있었습니다.
- 라이브러리는 내보내는 이름과 import 관계로 알아봅니다. 작은 라이브러리(모듈 5개 이하)는 후보에 남고, 앱에서도 다른 코드와 떨어진 폴더는 `묶음`이 될 수 있습니다. 위 수치는 직접 만든 시험 앱의 것입니다.
- 공개된 오픈소스 앱 7개(LNReader, PocketPal, Zeus, BlueWallet, Mattermost, Bluesky, Joplin)의 배포 APK에서 꺼낸 번들 15개(v76~v99, 3.5~38.5MB, 함수 1.9만~6.9만 개)를 모두 변환했고, 디스어셈블 실패는 없었습니다. 앱 6개를 소스와 대조하니 번들에 든 URL은 153개 중 152개(나머지는 일부러 빼는 XML 네임스페이스), API 경로는 248개 중 247개가 `findings.tsv`에 있었습니다. 상용 앱으로는 재지 않았습니다.
- `switch`, `try`/`catch`, 인자 많은 호출, `delete`, 제너레이터가 디컴파일 결과에 제대로 나오는지 [회귀 테스트](tests/README.md)로 확인합니다. 디컴파일 실패 0건이 모든 내용이 정확하다는 뜻은 아니니, 중요한 판단은 `out.hasm`과 대조하세요.

<details>
<summary>검증 항목 상세</summary>

- 확장의 분석 결과는 테스트 번들 85개, React Native 0.76 앱 번들 4개, 위 오픈소스 앱 번들 4개, 손상시킨 번들 90개에서 파이썬 변환기와 같았습니다(1.13.0. 1.12.1에서는 오픈소스 앱 번들 15개 모두에서 확인). 테스트 번들을 확장으로 연 프로그램도 임포터로 만든 것과 같습니다(Ghidra 11.2.1, 11.3.2, 11.4.3, 12.0.4, 12.1.4, 12.2).
- 31개 버전의 slaspec이 모두 Ghidra 11.3.2와 12.1.4의 sleigh 컴파일러를 통과했습니다.
- 회귀 테스트는 v59~v99 중 11개 버전의 번들을 두 Ghidra에서 디컴파일해 내용을 확인합니다.
- `examples/demo_app.js`, `examples/sample.js`를 hermesc(hermes-compiler 0.17.0, HBC v96)로 컴파일해 GUI와 headless에서 확인했습니다.
  - 함수 시작점 디스어셈블 실패 0건
  - 임포터 실행 후 Ghidra 자동 분석을 다시 돌려도 오류 없음
- 서로 다른 Hermes 컴파일러 7종으로 만든 v76·83·84·89·96·98·99 번들에서
  - 자체 디스어셈블러(`hbc.py`)의 함수·명령·오퍼랜드가 hermes-dec와 100% 일치 (교차 검증용으로만 사용)
  - 모든 함수가 Ghidra 디컴파일러로 디컴파일됨 (실패 0건)
- 함수 8,801개(명령 32.8만 개)짜리 합성 번들에서 v76·89·98·99 전 함수 디컴파일 성공 (1.4.3에서 측정). React Native 앱 번들(함수 6,282개) 변환은 7초 정도. 같은 앱을 6번 복제한 함수 37,337개짜리는 변환에 1분 정도와 메모리 약 1.4GB를 씁니다. 위 오픈소스 앱의 번들은 24~140초, 메모리 0.8~3.4GB였습니다
- 13만 바이트짜리 함수와 큰 리터럴 버퍼(헤더 오버플로 형식)도 파싱·디컴파일 확인
- opcode 표는 Hermes 릴리스 태그의 `BytecodeList.def`에서 추출했고, v60·71·74·94를 뺀 27개 버전은 hermes-dec의 표와도 이름·번호·오퍼랜드가 일치

</details>

## 관련 도구

Hermes 분석 도구는 이미 여럿 있습니다. 이 저장소는 그중 "Ghidra에서, 여러 HBC 버전을, 가볍게"에 맞춘 도구입니다.

| 도구 | 형태 | 특징 |
|---|---|---|
| [hermes-dec](https://github.com/P1sec/hermes-dec) | CLI (Python) | 디스어셈블·의사 JS 디컴파일. 이 저장소는 쓰지 않으며, 원하면 `--hermes-dec-js`로 `out.js`를 함께 만들 수 있습니다 |
| [hbctool](https://github.com/bongtrop/hbctool) | CLI (Python) | 디스어셈블·재어셈블(패치). 지원 버전이 일부로 한정 |
| [hermes_rs](https://crates.io/crates/hermes_rs) | Rust 라이브러리 | 디스어셈블·어셈블, 스크립팅용 |
| [hermes-decomp](https://github.com/SymbioticSec/hermes-decomp) | CLI | 구조화된 JavaScript로 복원하는 디컴파일러 (HBC 40~99) |
| BN-Hermes ([논문](https://www.politesi.polimi.it/handle/10589/206456)) | Binary Ninja 플러그인 | 2023년 Politecnico di Milano 석사 논문. 리프팅과 디컴파일. 공개 저장소는 확인하지 못했습니다 |
| HermesLoader (논문) | Ghidra 확장 | SURE '26 논문. v96 전체 opcode를 P-code로 리프팅해 Ghidra 디컴파일러와 상호참조 지원. 공개 저장소는 확인하지 못했습니다 |

**이 저장소와의 차이**

- **지원 버전**: v51~v99 31개 버전의 프로세서(p-code 포함)를 Hermes 소스에서 추출한 opcode 표로 생성합니다. HermesLoader는 v96 대상입니다.
- **설치**: 확장 zip 하나를 설치하면 번들을 바로 엽니다. 확장을 쓰지 않아도 파이썬 표준 라이브러리만으로 스크립트 실행과 폴더 복사로 쓸 수 있습니다.
- **진단용 주석과 상호참조**: 함수마다 문자열·객체/배열 리터럴·클로저 관계를 붙이고, 문자열·클로저·호출(일부 추정) 상호참조를 만듭니다.
- **한계**: 디컴파일 결과는 Hermes 연산을 호출 형태로 보여 주는 수준입니다. 원래 JavaScript에 가까운 코드가 필요하면 hermes-decomp 같은 전용 디컴파일러가 더 낫습니다.

## 라이선스

[MIT](LICENSE). 상업적 이용·수정·재배포 모두 자유이며, 저작권·라이선스 고지만 유지하면 됩니다.

- opcode 표(`processor/hermes_opcodes.json`)는 [facebook/hermes](https://github.com/facebook/hermes)(MIT) 소스에서 추출했습니다.
- HBC 파일 형식 처리(`hbc.py`)는 Hermes(MIT) 소스의 공개된 구조 정의를 바탕으로 새로 작성했습니다. [hermes-dec](https://github.com/P1sec/hermes-dec)(AGPL-3.0) 코드는 쓰지도 포함하지도 않습니다.
- 자세한 내용은 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)를 보세요.

## 주의

허가받은 보안 진단과 연구 목적으로만 사용하세요. 분석 대상의 번들과 산출물(`*.ghidra/`, `findings.tsv`, `out.hasm`, `decompiled.c`, `out.js`)은 저장소에 올리지 마세요.
이 패턴들은 [`.gitignore`](.gitignore)에 이미 들어 있어 이 저장소를 복제해 작업하면 기본으로 커밋에서 빠집니다(데모 산출물인 `examples/output/`만 예외). 포크나 다른 저장소로 옮길 때는 그쪽 `.gitignore`도 확인하세요.
