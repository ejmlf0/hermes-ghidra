# 따라 하기: APK에서 요청 서명 키 찾기

[English](WALKTHROUGH.en.md) | **한국어**

확장 설치부터 분석 결과를 실제 요청과 대조하기까지, React Native 앱 하나를 진단하는 순서대로 따라 합니다. 대상은 이 저장소의 [가짜 쇼핑 앱](../examples/shop_app/)입니다. 직접 작성한 코드는 파일 6개뿐이지만 React Native가 함께 묶여, 번들에는 함수가 4,557개 있습니다. 실제 앱처럼 "어디부터 볼지"를 정해야 합니다.

이런 상황이라고 해 봅시다. 프록시로 송금 요청을 잡았는데 금액을 바꾸면 서버가 거부합니다. `X-Signature` 헤더 때문입니다. **서명을 어떻게 만드는지** 앱에서 알아내는 것이 목표입니다.

```http
POST /v1/transfer HTTP/1.1
Host: api.shop.example.com
Content-Type: application/json
X-Timestamp: 1798092600000
X-Signature: bca316951b86acdf85a1d89fdf312714ec574d1daf072f23de7fe0e7411fb4b9
Authorization: Bearer demo-token

{"to":"jiwoo","amount":50000}
```

화면과 결과는 Ghidra 12.1.4와 확장 1.14.0에서 얻었습니다. Ghidra 화면을 하나씩 익히고 싶다면 더 작은 앱을 다루는 [예제](EXAMPLE.md)를 먼저 보세요.

## 1. 준비

**확장 설치**

1. [Releases](https://github.com/ejmlf0/hermes-ghidra/releases)에서 쓰는 Ghidra와 **같은 버전**의 zip을 받습니다. 압축은 풀지 않습니다.
2. Ghidra 프로젝트 창에서 **File → Install Extensions** → 초록 `+` → zip 선택 → OK
3. Ghidra를 다시 시작합니다.
4. macOS에서 Ghidra 12.1.4나 12.2를 쓰면 디컴파일러를 [한 번 빌드](TROUBLESHOOTING.md#macos의-ghidra-1214-122에서-디컴파일이-모두-실패함)합니다.

**앱 만들기** (Node.js 22.2 이상)

```bash
git clone https://github.com/ejmlf0/hermes-ghidra.git
cd hermes-ghidra/examples/shop_app
npm install
npm run build
# -> dist/shop.apk
```

`src/` 폴더는 정답이니 분석이 끝난 뒤에 여세요.

## 2. APK에서 번들 열기

1. Ghidra에서 **File → New Project**로 프로젝트를 만듭니다.
2. **File → Open File System** → `dist/shop.apk`
3. `assets` 폴더를 펼치고 `index.android.bundle`을 우클릭 → **Import**

Format이 `React Native Hermes Bytecode`, Language가 `Hermes:LE:32:v96`으로 잡혀 있으면 OK를 누릅니다.

![임포트 창](images/16_walkthrough_import.png)

결과 창의 `Additional Information`에서 디스어셈블 실패가 0인지 봅니다. 마지막 줄에는 먼저 볼 것의 개수가 나옵니다.

```
[+] 디스어셈블: 성공=4557 실패=0
...
[+] 먼저 볼 것: 키·비밀값 1, URL 2, 경로 3, 루팅·후킹 탐지 3, 인증서 고정 1 (Bookmarks 창의 Hermes Findings)
```

프로젝트 창에서 `index.android.bundle`을 더블클릭해 CodeBrowser로 엽니다.

## 3. 먼저 볼 것부터 보기

**Window → Bookmarks**를 열고 Filter에 `Findings`를 넣으면 함수 4,557개가 8줄로 줄어듭니다. 줄을 누르면 그 함수로 이동합니다. Description 칸을 두 번 누르면 이동하지 않고 내용이 편집되니 다른 칸을 누르세요.

![Findings로 거른 북마크](images/17_walkthrough_findings.png)

| 나온 것 | 여기서 알 수 있는 것 |
|---|---|
| `DEMO-SIGNING-SECRET-NOT-REAL-0001` | 비밀값 후보. 함수 위 주석을 보면 속성 이름이 `signingSecret` |
| `https://api.shop.example.com/v1`, `http://staging.shop.example.com:8080` | 운영 서버와 스테이징 서버 주소. 스테이징은 평문 HTTP |
| `/auth/login`, `/transfer` | 요청을 보내는 함수 |
| `isRooted`, `/system/xbin/su` 등 | 루팅 탐지. 같은 코드가 쓰는 `/data/adb/magisk`는 `경로`로 나옵니다 |
| `sha256/AAAA...` | 인증서 고정 값 후보 |

서명 키로 보이는 값은 찾았습니다. 하지만 키만으로는 부족합니다. **무엇을 어떤 순서로** 이어 붙여 서명하는지도 알아야 합니다.

> 같은 내용을 파일로 받으려면 Script Manager에서 `HermesExportReports.java`를 실행하세요. `modules.tsv`에는 모듈 483개 중 직접 작성한 6개가 `앱 후보`로 맨 위에 나옵니다.

## 4. 서명 함수 찾기

송금 요청을 보내는 함수에서 출발합니다.

1. Bookmarks에서 `/transfer` 줄을 누릅니다. **Decompile** 창에 `/* -> F4542_module_480 */`과 `/* -> F4549_post */`라는 주석이 있습니다. 모듈 480을 불러오고, 그 모듈이 내보낸 `api`의 `post`로 요청을 보낸다는 뜻입니다.
2. `G`를 누르고 `F4542_module_480`을 입력해 그 모듈로 갑니다. `F4549_post`는 같은 코드를 함께 쓰는 다른 함수의 이름(`F4152__onLayout`)으로 열려 알아보기 어려우니 모듈에서 출발합니다. 주석의 `requires`에는 서명 키가 든 모듈 481도 있습니다.
3. 모듈 안의 함수는 보통 모듈 함수 바로 뒤 번호를 씁니다. 다음 모듈이 `F4550`이니 `F4543`부터 `F4549`까지가 이 모듈입니다. **Window → Functions**의 Filter에 `F454`를 넣으면 `F4545_setToken`, `F4546_sign`, `F4548_post_body`가 보입니다.
4. `F4546_sign`을 누릅니다.

**Decompile** 창에는 이렇게 나옵니다.

![sign 함수](images/18_walkthrough_sign.png)

```c
  uVar3 = NewArray(4);
  uVar1 = LoadParam(1);
  PutOwnByIndex(uVar3,uVar1,0);
  ...                                   // LoadParam(2), (3), (4)도 1, 2, 3번 칸에
  uVar2 = GetById(uVar3,s_join);
  uVar1 = String(s_\n);
                    /* ?.join */
  uVar4 = Call2(uVar2,uVar3,uVar1);
  ...
  uVar1 = GetById(uVar1,s_config);
  uVar1 = GetById(uVar1,s_signingSecret);
                    /* NativeModules.ShopCrypto.hmacSha256 */
  uVar1 = Call3(uVar2,uVar3,uVar1,uVar4);
  return uVar1;
```

위에서부터 읽습니다.

1. 인자 4개를 배열에 차례로 넣습니다.
2. 줄바꿈으로 이어 붙입니다. `s_\n`이 줄바꿈 문자열입니다. 파일로 저장한 의사 코드에는 `s__n`으로 나옵니다. 라벨에 쓸 수 없는 글자가 `_`로 바뀌기 때문이고, 실제 값은 함수 위 주석의 `strings:`에서 볼 수 있습니다.
3. 네이티브 모듈 `ShopCrypto.hmacSha256`에 `config.signingSecret`과 이어 붙인 문자열을 넘깁니다. 호출 이름은 바로 위 주석에 있습니다.

정리하면 `HMAC-SHA256(signingSecret, 인자1 \n 인자2 \n 인자3 \n 인자4)`입니다. 이제 인자 4개가 무엇인지 알아야 합니다.

## 5. 서명에 들어가는 값 확인하기

`sign`을 부르는 쪽을 봅니다. **Listing** 창에서 `F4546_sign` 라벨을 누르고 `Ctrl+Shift+F`를 누르면 참조가 2개 나옵니다. `COMPUTED_CALL`이 호출하는 곳이고, 누르면 `F4548_post_body`로 이동합니다. `X-Signature`를 붙여 요청을 보내는 함수입니다.

> **문자열로 찾을 때:** 이름을 모르면 **Window → Defined Strings**에서 `X-Signature`나 `signingSecret`을 찾아 `Ctrl+Shift+F`로 쓰는 곳을 봅니다. 1.13.0까지는 다른 문자열과 저장 공간을 함께 쓰는 문자열이 이 목록에 나오지 않았고, 이 번들의 `X-Signature`와 `signingSecret`도 그랬습니다.

```c
                    /* Date.now */
  uVar2 = Call1(uVar2,uVar7);
  ...
                    /* String */
  uVar9 = Call2(uVar5,uVar7,uVar2);
  ...
                    /* JSON.stringify */
  uVar5 = Call2(uVar5,uVar8,uVar2);
  uVar2 = GetById(uVar10,s_sign);
  uVar8 = String(s_POST);
                    /* -> F4546_sign */
  uVar2 = Call(uVar2,uVar10,uVar8,uVar4,uVar9,uVar5);
```

`Call(함수, this, 인자1, 인자2, 인자3, 인자4)` 순서이므로 변수를 거슬러 올라가면 됩니다.

| 인자 | 변수 | 값 |
|---|---|---|
| 1 | `uVar8` | `"POST"` |
| 2 | `uVar4` | 함수가 받은 첫 번째 인자(`LoadParam(1)`), 경로 |
| 3 | `uVar9` | `String(Date.now())`, `X-Timestamp`로도 보냄 |
| 4 | `uVar5` | `JSON.stringify(본문)` |

아래쪽에서는 `baseUrl`과 `uVar4`를 더해 주소를 만듭니다. `baseUrl`이 `/v1`로 끝나므로 **서명에 들어가는 경로에는 `/v1`이 없습니다.** 화면의 요청 줄만 보고 `/v1/transfer`로 계산하면 서명이 맞지 않습니다.

## 6. 분석이 맞는지 확인하기

읽은 규칙대로 서명을 만들어 처음에 잡은 요청의 값과 비교합니다. 추정으로 끝내지 않는 것이 중요합니다.

```python
import hashlib, hmac

KEY = b"DEMO-SIGNING-SECRET-NOT-REAL-0001"

def sign(method, path, timestamp, body):
    message = "\n".join([method, path, timestamp, body])
    return hmac.new(KEY, message.encode(), hashlib.sha256).hexdigest()

print(sign("POST", "/transfer", "1798092600000", '{"to":"jiwoo","amount":50000}'))
# bca316951b86acdf85a1d89fdf312714ec574d1daf072f23de7fe0e7411fb4b9
```

잡은 요청의 `X-Signature`와 같습니다. 이제 본문을 바꾸고도 올바른 서명을 붙일 수 있습니다. 본문은 공백까지 서명에 들어가므로 보낼 바이트 그대로 계산하세요.

## 7. 남은 두 가지 확인하기

**이체 한도.** `/transfer`를 쓰는 함수(`F4555_transfer_body`)는 요청을 보내기 전에 `F4552_validateAmount`를 부릅니다. 이 함수는 금액을 비교해 `LIMIT_EXCEEDED`를 돌려줄 뿐, 서버에 묻지 않습니다. 비교하는 한도는 바깥 변수에 있어, 모듈 함수 `F4551_module_482`에서 값 `1000000`을 볼 수 있습니다. 서버도 한도를 검사하는지는 번들만으로 알 수 없습니다. 허가받은 환경에서 한도를 넘는 금액에 올바른 서명을 붙여 보내 봐야 합니다.

**루팅 탐지.** `isRooted`의 실제 코드는 `F89_isRooted_body`입니다. 경로 3개를 `NativeModules.FileCheck.exists`로 하나씩 확인합니다. 결과를 앱 안에서만 쓰므로, 후킹으로 `false`를 돌려주면 우회됩니다.

> **`async` 함수 읽기:** `F86_isRooted`를 열면 본문이 없습니다. Babel이 `async` 함수를 여러 조각으로 나누기 때문입니다. 이름이 `_body`로 끝나는 함수가 실제 본문이고, `_generator`로 끝나는 함수는 본문을 만들기만 합니다. 본문에서 `SaveGenerator()`가 나오는 곳이 원래 코드의 `await`입니다.

## 8. 보고서로 정리하기

| 발견 | 근거 | 조치 |
|---|---|---|
| 요청 서명 키가 앱에 들어 있음 | `F4550_module_481`의 `signingSecret`, 6장에서 서명 재현 | 앱에 공통 비밀키를 두지 않음. 필요하면 로그인할 때 사용자별 키를 발급하고 기기 키 저장소에 보관 |
| 이체 한도를 앱에서 검사 | `F4552_validateAmount` | 서버에서 한도 검사. 서버 확인 전에는 "추가 확인 필요"로 표시 |
| 스테이징 주소가 운영 앱에 남아 있음 | `F4550_module_481`의 `stagingUrl` | 배포 빌드에서 제거, 외부 접속 차단 |
| 루팅 탐지가 앱 안에서만 판정됨 | `F89_isRooted_body` | 단독 방어로 보지 않고 서버 쪽 검증과 함께 사용 |

서명은 요청이 중간에 바뀌는 것을 막을 수 있지만, 키가 앱에 있으면 앱을 가진 누구나 서명을 만들 수 있습니다.

끝났으면 [`examples/shop_app/src/`](../examples/shop_app/src/)를 열어 읽은 내용이 원래 코드와 맞는지 비교해 보세요.

## 실제 앱에 적용할 때

- 함수 번호와 모듈 번호는 앱마다 다르고, 같은 앱도 빌드할 때마다 달라질 수 있습니다. 보고서에는 번들의 SHA-256을 함께 적으세요.
- 먼저 볼 것은 이름과 모양으로 고른 후보입니다. 목록이 비어 있어도 없다고 판단하지 말고 [자주 쓰는 검색](USAGE.md#자주-쓰는-검색)으로 확인하세요.
- 서명을 네이티브 코드(`.so`, 프레임워크) 안에서 모두 처리하면 번들에는 호출만 보입니다. 이때는 그 라이브러리를 따로 분석해야 합니다.
- 번들과 산출물에는 대상 앱의 코드가 들어 있습니다. 저장소에 올리지 마세요.
