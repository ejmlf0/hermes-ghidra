# 변경 이력

## 1.5.0 - 2026-12-22

디컴파일 결과에서 내용이 경고 없이 빠지거나 틀리던 결함을 고쳤습니다. **프로세서 모듈을 다시 만들어 설치하고, 번들 변환과 임포트도 다시 하세요.**

### 고침
- `switch`: case가 사라지고 마지막 분기만 남던 문제. 점프 테이블을 읽어 `switch`로 복원하고 case 코드를 디스어셈블합니다. v97 이후의 문자열 `switch`도 지원합니다
- `try`/`catch`: `catch`·`finally` 블록이 디스어셈블과 디컴파일에서 통째로 빠지던 문제
- 호출 인자: `Call`, `Construct`, `CallBuiltin` 등 프레임으로 인자를 넘기는 호출에서 인자가 나오지 않던 문제 (`this` 포함 12개까지 나열)
- 결과 레지스터: `delete`, 제너레이터, `for-in`/이터레이터 명령의 결과가 엉뚱한 값으로 나오던 문제
- 제너레이터: `yield` 뒤의 코드가 빠지던 문제
- 돌아오지 않는 호출로 끝나는 함수가 다음 함수의 코드로 이어지던 문제
- 잘리거나 손상된 번들에서 파이썬 오류 대신 원인을 안내
- 옛 번들(v70 이하)의 문자열 종류 표, v56 미만의 헤더 순서
- 코드를 공유하는 함수의 이름이 마지막 것으로 덮어쓰이던 문제. 첫 이름을 쓰고 나머지는 라벨과 주석으로 남깁니다
- `tools/extract_opcodes.py`의 `--commit` 옵션이 오류로 끝나던 문제

### 추가
- HBC v60, v71, v74, v94(React Native 0.72) 지원. 모두 31개 버전
- Ghidra 12.1.4에서 검증
- [회귀 테스트](tests/README.md)와 GitHub Actions
- 임포터가 예전 프로세서 모듈을 감지해 경고

### 문서
- 정확하지 않던 검증 문구("명령 주소·이름 100% 일치")를 측정한 결과로 바꾸고, `try`/`catch` 근사와 인자 개수 한계를 적었습니다
- headless 예제의 프로젝트 경로를 절대 경로로 수정 (Ghidra 12는 `./`로 시작하는 경로를 거부)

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
