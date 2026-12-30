# 서드파티 고지 (Third-Party Notices)

이 저장소의 코드는 MIT 라이선스입니다([LICENSE](LICENSE)). 아래는 저장소에 포함되거나 함께 쓰이는 서드파티 구성요소입니다.

## 저장소에 포함된 것

### Hermes opcode 표 — `processor/hermes_opcodes.json`

[facebook/hermes](https://github.com/facebook/hermes)의 `include/hermes/BCGen/HBC/BytecodeList.def`에서 opcode 이름·번호·오퍼랜드 형식을 추출한 데이터입니다.
버전별 원본 커밋은 파일 안 `source_commit`에 적혀 있습니다. 추출 도구는 `tools/extract_opcodes.py`입니다.
`hbc.py`의 파일 형식 처리(헤더·함수 헤더·문자열 테이블·리터럴 버퍼 구조)도 Hermes 소스(`BytecodeFileFormat.h`, `SerializedLiteralParser` 등)의 구조 정의를 참고해 새로 작성했습니다.
Hermes는 MIT 라이선스이며, 원본 고지는 다음과 같습니다.

```
MIT License

Copyright (c) Meta Platforms, Inc. and affiliates.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 예제 산출물 — `examples/output/`

이 저장소의 `examples/demo_app.js`(MIT)를 이 저장소의 변환기와 Ghidra로 처리한 결과입니다(`out.hasm`, `hermes_ghidra.json`, `decompiled.c`).

### 스크린샷 — `docs/images/`

[Ghidra](https://github.com/NationalSecurityAgency/ghidra)(Apache-2.0) 화면을 캡처한 것입니다. 화면 속 분석 대상은 이 저장소의 데모 앱입니다.

### 테스트 번들 — `tests/fixtures/`

`tests/fixtures/*.hbc` 는 이 저장소의 `tests/probe*.js`(MIT)를 Hermes 컴파일러(`hermesc`)로 컴파일한 더미입니다. 다른 사람의 코드는 들어 있지 않습니다. 만드는 법은 [tests/README.md](tests/README.md)에 있습니다.

## 함께 쓰지만 포함하지 않는 것

| 구성요소 | 라이선스 | 쓰는 방식 |
|---|---|---|
| [hermes-dec](https://github.com/P1sec/hermes-dec) (`hbc-decompiler`) | AGPL-3.0-or-later | **선택 사항.** 사용자가 따로 설치하고 `--hermes-dec-js`를 준 경우에만 변환기가 별도 프로그램(명령줄)으로 실행해 `out.js`를 만듭니다. 코드를 가져오거나(import) 저장소에 포함하지 않으며, 없어도 모든 기능이 동작합니다. 개발 중에는 `hbc.py`의 결과를 교차 검증하는 데에만 썼습니다. |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Apache-2.0 | 임포터 스크립트가 Ghidra 스크립트 API를 씁니다. JSON 파싱에 쓰는 Gson은 Ghidra에 포함된 것을 씁니다. |
| [Hermes 컴파일러](https://github.com/facebook/hermes) (`hermesc`) | MIT | 데모 번들과 테스트 번들(`tests/fixtures/`)을 만들 때만 썼습니다. 저장소에 포함하지 않습니다. |
| React Native, React, `@babel/core`, `@react-native/babel-preset`, `@react-native/metro-config` (`examples/shop_app/package.json`) | MIT | 따라 하기 예제(`examples/shop_app`)를 빌드할 때 npm 이 내려받습니다. 저장소에 포함하지 않습니다. |
