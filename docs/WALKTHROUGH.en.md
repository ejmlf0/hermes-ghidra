# Walkthrough: finding a request signing key in an APK

**English** | [한국어](WALKTHROUGH.md)

This walkthrough assesses one React Native app in order, from installing the extension to checking the analysis against a real request. The target is the [fake shop app](../examples/shop_app/) in this repository. Only six files are hand-written, but React Native is bundled with them, so the bundle has 4,557 functions. As with a real app, the first problem is deciding where to look.

Suppose you captured a transfer request in a proxy, but the server rejects it when you change the amount. The `X-Signature` header is the reason. The goal is to find out **how the app creates the signature**.

```http
POST /v1/transfer HTTP/1.1
Host: api.shop.example.com
Content-Type: application/json
X-Timestamp: 1798092600000
X-Signature: bca316951b86acdf85a1d89fdf312714ec574d1daf072f23de7fe0e7411fb4b9
Authorization: Bearer demo-token

{"to":"jiwoo","amount":50000}
```

Screens and output are from Ghidra 12.1.4 and version 1.14.0 of the extension. The extension's messages and categories are in Korean, and this page explains the ones you need.

## 1. Set up

**Install the extension**

1. Download the zip for **exactly your Ghidra version** from [Releases](https://github.com/ejmlf0/hermes-ghidra/releases). Do not unzip it.
2. In the Ghidra project window, open **File → Install Extensions**, click the green `+`, select the zip and click OK.
3. Restart Ghidra.
4. On macOS with Ghidra 12.1.4 or 12.2, build the decompiler once as described under [Requirements](../README.en.md#requirements).

**Build the app** (Node.js 22.2 or later)

```bash
git clone https://github.com/ejmlf0/hermes-ghidra.git
cd hermes-ghidra/examples/shop_app
npm install
npm run build
# -> dist/shop.apk
```

The `src/` folder contains the answers, so leave it closed until you finish.

## 2. Open the bundle inside the APK

1. Create a project with **File → New Project**.
2. Choose **File → Open File System** and select `dist/shop.apk`.
3. Expand `assets`, right-click `index.android.bundle` and choose **Import**.

Click OK if Format is `React Native Hermes Bytecode` and Language is `Hermes:LE:32:v96`.

![Import dialog](images/16_walkthrough_import.png)

In the results window, check under `Additional Information` that no function failed to disassemble (`실패=0` means 0 failures). The last line counts the findings: 1 key or secret, 2 URLs, 3 paths, 3 root or hook detection items and 1 certificate pinning item.

```
[+] 디스어셈블: 성공=4557 실패=0
...
[+] 먼저 볼 것: 키·비밀값 1, URL 2, 경로 3, 루팅·후킹 탐지 3, 인증서 고정 1 (Bookmarks 창의 Hermes Findings)
```

Double-click `index.android.bundle` in the project window to open it in the CodeBrowser.

## 3. Start with the findings

Open **Window → Bookmarks** and type `Findings` in the filter. The 4,557 functions are reduced to 8 rows. Click a row to go to its function. Avoid double-clicking the Description column, which starts editing the text instead.

![Bookmarks filtered by Findings](images/17_walkthrough_findings.png)

| Finding | What it tells you |
|---|---|
| `DEMO-SIGNING-SECRET-NOT-REAL-0001` (`키·비밀값`, key or secret) | A secret candidate. The comment above the function shows that the property is named `signingSecret` |
| `https://api.shop.example.com/v1`, `http://staging.shop.example.com:8080` | Production and staging servers. Staging uses plain HTTP |
| `/auth/login`, `/transfer` (`경로`, path) | The functions that send requests |
| `isRooted`, `/system/xbin/su` and others (`루팅·후킹 탐지`, root or hook detection) | Root detection. `/data/adb/magisk`, used by the same code, is listed under `경로` (path) |
| `sha256/AAAA...` (`인증서 고정`, certificate pinning) | A pin candidate |

You have what looks like the signing key, but the key alone is not enough. You also need to know **which values are signed, and in what order**.

> To save the same information as files, run `HermesExportReports.java` from the Script Manager. In `modules.tsv`, the 6 hand-written modules out of 483 are at the top, marked `앱 후보` (app candidate).

## 4. Find the signing function

Start from the function that sends the transfer.

1. In Bookmarks, click the `/transfer` row. The **Decompile** window contains the comments `/* -> F4542_module_480 */` and `/* -> F4549_post */`. The code loads module 480 and sends the request with `post` of the `api` object that the module exports.
2. Press `G` and enter `F4542_module_480` to go to that module. `F4549_post` opens under the name of another function that shares the same code (`F4152__onLayout`), which is hard to recognize, so start from the module. The `requires` line of the comment includes module 481, which holds the key.
3. Functions inside a module usually have the numbers right after the module function. The next module is `F4550`, so `F4543` to `F4549` belong to this one. Open **Window → Functions** and type `F454` in the filter. You will see `F4545_setToken`, `F4546_sign` and `F4548_post_body`.
4. Click `F4546_sign`.

The **Decompile** window shows:

![The sign function](images/18_walkthrough_sign.png)

```c
  uVar3 = NewArray(4);
  uVar1 = LoadParam(1);
  PutOwnByIndex(uVar3,uVar1,0);
  ...                                   // LoadParam(2), (3) and (4) go to indexes 1, 2 and 3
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

Read it from the top:

1. Four arguments are placed in an array.
2. They are joined with a newline. `s_\n` is the newline string. In pseudocode saved to a file it appears as `s__n`, because characters that are not allowed in a label become `_`. The `strings:` line above the function shows the real value.
3. `config.signingSecret` and the joined string are passed to the native module function `ShopCrypto.hmacSha256`. The comment above the call gives its name.

The signature is `HMAC-SHA256(signingSecret, arg1 \n arg2 \n arg3 \n arg4)`. Next, find out what the four arguments are.

## 5. Identify the signed values

Look at the caller of `sign`. In the **Listing** window, click the `F4546_sign` label and press `Ctrl+Shift+F`. There are two references. `COMPUTED_CALL` is the call, and clicking it takes you to `F4548_post_body`, which adds `X-Signature` and sends the request.

> **Searching by string:** if you do not know a name, find `X-Signature` or `signingSecret` in **Window → Defined Strings** and press `Ctrl+Shift+F` to see where it is used. Up to 1.13.0 this window did not list strings that share storage with another string, and both `X-Signature` and `signingSecret` in this bundle were among them.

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

The order is `Call(function, this, arg1, arg2, arg3, arg4)`, so trace each variable back:

| Argument | Variable | Value |
|---|---|---|
| 1 | `uVar8` | `"POST"` |
| 2 | `uVar4` | The first argument of this function (`LoadParam(1)`), the path |
| 3 | `uVar9` | `String(Date.now())`, also sent as `X-Timestamp` |
| 4 | `uVar5` | `JSON.stringify(body)` |

Further down, the URL is built by adding `uVar4` to `baseUrl`, which ends in `/v1`. **The signed path therefore does not include `/v1`.** If you copy `/v1/transfer` from the captured request line, the signature will not match.

## 6. Check the analysis

Build a signature from the rules you read and compare it with the captured request. Do not stop at a plausible guess.

```python
import hashlib, hmac

KEY = b"DEMO-SIGNING-SECRET-NOT-REAL-0001"

def sign(method, path, timestamp, body):
    message = "\n".join([method, path, timestamp, body])
    return hmac.new(KEY, message.encode(), hashlib.sha256).hexdigest()

print(sign("POST", "/transfer", "1798092600000", '{"to":"jiwoo","amount":50000}'))
# bca316951b86acdf85a1d89fdf312714ec574d1daf072f23de7fe0e7411fb4b9
```

This matches the captured `X-Signature`. You can now change the body and attach a valid signature. Spaces in the body are signed too, so calculate it over the exact bytes you send.

## 7. Check two more findings

**Transfer limit.** The function that uses `/transfer` (`F4555_transfer_body`) calls `F4552_validateAmount` before sending. That function compares the amount and returns `LIMIT_EXCEEDED` without asking the server. The limit is in an outer variable, and the value `1000000` is visible in the module function `F4551_module_482`. The bundle cannot tell you whether the server also checks the limit. In an environment you are allowed to test, send an amount over the limit with a valid signature.

**Root detection.** The real code of `isRooted` is in `F89_isRooted_body`. It checks three paths, one at a time, with `NativeModules.FileCheck.exists`. The result is used only inside the app, so a hook that returns `false` bypasses it.

> **Reading `async` functions:** `F86_isRooted` does not contain the function body, because Babel splits an `async` function into several pieces. The function whose name ends in `_body` has the real code, and the one ending in `_generator` only creates it. Inside the body, each `SaveGenerator()` is an `await` in the original code.

## 8. Write it up

| Finding | Evidence | Fix |
|---|---|---|
| The request signing key is in the app | `signingSecret` in `F4550_module_481`, signature reproduced in step 6 | Do not ship a shared secret. If signing is needed, issue a key per user at login and keep it in the device key store |
| The transfer limit is checked in the app | `F4552_validateAmount` | Check the limit on the server. Until the server is tested, report it as "needs confirmation" |
| The staging address is in the production app | `stagingUrl` in `F4550_module_481` | Remove it from release builds and block outside access |
| Root detection is decided only in the app | `F89_isRooted_body` | Do not rely on it alone. Combine it with checks on the server |

A signature can stop a request from being changed in transit. If the key is in the app, anyone who has the app can create valid signatures.

When you finish, open [`examples/shop_app/src/`](../examples/shop_app/src/) and compare your reading with the original code.

## On a real app

- Function and module numbers differ between apps and can change with every build. Record the SHA-256 of the bundle in your report.
- Findings are candidates chosen by name and shape. An empty list does not mean there is nothing. Also search `out.hasm` for terms such as `secret`, `token` and `https://`.
- If signing happens entirely in native code (`.so` files or frameworks), the bundle only shows the call. Analyze that library separately.
- Bundles and exported files contain the target app's code. Do not commit them to a repository.
