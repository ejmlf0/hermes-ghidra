# 테스트

```bash
# Ghidra 없이 (파서, 제어 흐름 분석, 변환기, 프로세서 생성기, 확장 일괄 빌드). 20초 안팎
python -m unittest tests/test_convert.py -v

# 실제 Ghidra 로 디컴파일해 내용 확인. 2분 안팎
python processor/gen_hermes_sleigh.py --all -o <GHIDRA_HOME>/Ghidra/Processors/Hermes --ghidra <GHIDRA_HOME>
GHIDRA_HOME=<GHIDRA_HOME> python -m unittest tests/test_ghidra.py -v

# 확장: 자바 분석과 로더의 결과가 파이썬 변환기, 임포터의 결과와 같은지 비교. 1~2분
gradle -p extension -PGHIDRA_INSTALL_DIR=<GHIDRA_HOME>
unzip -o extension/dist/*.zip -d <GHIDRA_HOME>/Ghidra/Extensions
GHIDRA_HOME=<GHIDRA_HOME> python -m unittest tests/test_extension.py -v
```

분석 코드를 고칠 때는 파이썬(`hbc.py`, `xref.py`, `flow.py`, `members.py`, `modules.py`, `findings.py`)과 자바(`extension/src/main/java/hermes/`)를 함께 고쳐야 합니다. 한쪽만 고치면 마지막 테스트가 실패합니다.

`GHIDRA_HOME`이 없으면 뒤의 두 테스트는 건너뜁니다. `JOBS=4`처럼 동시에 돌릴 Ghidra 수를 정할 수 있습니다(기본 3).
GitHub Actions(`.github/workflows/test.yml`)에서도 `extension/ghidra-versions.json`에 적힌 Ghidra 버전마다 같은 테스트를 돌리고, 첫 번째 테스트는 Windows에서도 돌립니다. Release에 올릴 확장 zip은 `python tools/build_extensions.py`가 같은 목록으로 만듭니다(Gradle 9.1 이상, JDK 25 필요).

## 테스트 번들

`fixtures/`의 `.hbc`는 이 폴더의 `probe*.js`를 이 폴더에서 `-O -emit-binary -out <출력> <입력>`으로 컴파일한 더미입니다.
`.js`를 고치면 같은 컴파일러로 모두 다시 만드세요. 원본의 해시가 번들에 들어가므로 주석만 바꿔도 파일이 달라집니다.

| HBC | 컴파일러 (npm) |
|---|---|
| v59, v60, v62, v71 | `hermes-engine` 0.1.0, 0.1.1, 0.2.1, 0.3.0 |
| v74, v76, v84 | `hermes-engine` 0.5.1, 0.7.2, 0.11.0 |
| v94 | `react-native` 0.72 (`sdks/hermesc`) |
| v96, v98, v99 | `hermes-compiler` 0.17.0, 250829098.0.19, 260318099.0.9 |

`probe_new`는 `new C()`로 만든 객체의 메서드 호출을, `probe_newclass`(v98, v99)는 `class`로 만든 것을 봅니다. `probe_many`는 `this.메서드()`를 잇는 한도, 깊은 재귀, 인자로 받은 부모의 판정을 보는 것이라 v96만 있습니다. `probe_many.js`는 `python probe_many.py > probe_many.js`로 만듭니다.

`probe_ids`는 최근 Metro의 모듈 등록 모양을 보는 것이라 v96, v98, v99만 있습니다.

v59 컴파일러는 제너레이터를 지원하지 않아 `probe_gen`과 `probe_async`가 없습니다. 클래스 명령은 v98부터 있어 `probe_class`와 `probe_native`는 v98, v99만 있습니다.
