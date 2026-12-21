# 변경 이력

## 1.4.3 - 2026-12-21

첫 공개 버전입니다.

### 기능
- **Hermes SLEIGH 프로세서 생성기** (`processor/gen_hermes_sleigh.py`)
  - HBC v51~v99 중 27개 버전의 프로세서 모듈을 생성
  - 모든 opcode의 p-code 정의로 Ghidra 디컴파일러 지원 (JS 연산은 opcode 이름의 사용자 정의 연산, 조건 분기 `if`/`while` 복원)
  - 문자열·함수 id를 전용 주소 공간(`strs`, `fnid`)으로 표현해 디컴파일러에 `s_이름`, `fn_F<id>_이름`으로 표시
  - sleigh 컴파일러를 OS·CPU에 맞게 탐색 (Windows/macOS/Linux, x86_64/arm64), macOS 격리 속성으로 실패 시 원인 안내와 대체 컴파일러 재시도
  - 같은 출력 폴더에 나눠 생성한 버전도 언어 목록(`Hermes.ldefs`)에 누적
- **opcode 표** (`processor/hermes_opcodes.json`): [facebook/hermes](https://github.com/facebook/hermes)(MIT) 릴리스 태그의 `BytecodeList.def`에서 추출. 오퍼랜드 의미(문자열·함수·BigInt id) 포함. 새 버전은 `tools/extract_opcodes.py`로 추가
- **HBC 파서·디스어셈블러** (`hbc.py`): 표준 라이브러리만 사용. 헤더·함수 헤더(오버플로 포함)·문자열 테이블·리터럴 버퍼 처리. `python hbc.py <번들>`로 버전·지원 여부 확인
- **변환기** (`hbcconvertghidra.py`): 번들 → Ghidra 이미지, 함수 메타데이터, 상호참조, 디스어셈블 목록(`out.hasm`)
- **Ghidra 임포터** (`HermesImportDisasm.java`): 디스어셈블, 함수 생성, 이름·크기·호출 수·클로저 관계·문자열·리터럴 주석, 북마크, 문자열 데이터 정의, 문자열·클로저·호출(일부 추정) 상호참조
- **디컴파일 내보내기** (`HermesExportDecomp.java`): 전 함수 의사 코드를 파일 하나로 저장
- 예제 데모 앱, 변환·디컴파일 산출물, 스크린샷, 한국어 문서(예제·사용 가이드·문제 해결)와 영문 README
