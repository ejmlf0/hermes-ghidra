# 작업 방법 (Claude 용)

- 설명은 `README.md`(한국어)와 `README.en.md`(영어), 시험은 `tests/README.md`
- 고치기 전후로 `tools/check.sh`. 분석 코드, 프로세서, 확장을 고쳤으면 `tools/check.sh --ghidra <폴더>` 를 Ghidra 11.3.2 와 12.1.4 로 각각 돌린다. gradle 이 없으면 확장 시험을 건너뛰고도 통과로 끝나니 "건너뜀" 줄을 확인한다. 이 명령은 그 폴더의 Hermes 프로세서를 덮어쓰고 확장을 지운 뒤 다시 설치하므로 평소 쓰는 Ghidra 가 아니라 시험용으로 따로 푼 폴더를 준다
- 버그를 고치면 그 버그를 잡는 시험을 `tests/` 에 같이 넣는다
- 분석 코드는 파이썬과 `extension/src/main/java/hermes/` 의 자바를 함께 고친다
- `main` 병합을 사용자에게 묻기 전에 별도 리뷰를 거친다. 코드를 쓴 대화에서 스스로 리뷰하지 않고 `change-reviewer` 에이전트(`.claude/agents/change-reviewer.md`)에게 `git diff origin/main...<브랜치>` 전체를 맡긴다. 이 에이전트가 목록에 없으면 새 에이전트에게 그 파일을 읽고 따르게 한다
  - 지적은 실제 코드와 대조해 맞는 것만 고치고, 고친 부분은 다시 리뷰받는다. 합치다 충돌을 풀었으면 그 부분도 리뷰받는다
  - `README`, `CHANGELOG.md`, `docs/` 의 글만 바꿨으면 생략한다. 이미지를 넣거나 바꿨으면 생략하지 않는다 (자동 점검은 이미지 속 글자를 보지 못함). `CLAUDE.md`, `.claude/`, 점검 스크립트와 훅도 생략하지 않는다
  - 병합은 로컬에서 `git merge --no-ff` 로 하고, 병합 커밋 메시지에 `리뷰: <리뷰한 커밋> 지적 N건, 고침 N건, 남김 N건(이유)` 또는 `리뷰: 생략(문서만)` 을 한 줄 적는다. 병합을 물을 때도 같은 내용을 알린다
  - 무료 외부 AI 와 맥 AI 의 리뷰는 참고만 하고 이 리뷰를 대신하지 않는다
- 공개 저장소다. push 와 `main` 병합, Release 는 사용자에게 확인받고 한다. 파일, 커밋 메시지, 시험 자료에 실명, 개인 이메일, 고객사 이름과 자료, 실제 대상의 주소를 넣지 않는다
- 커밋 작성자는 `main` 의 최근 커밋과 같은 GitHub noreply 주소를 쓴다. GitHub 의 병합 버튼은 쓰지 않는다
- 저장소를 새로 받으면 `git config core.hooksPath .githooks`
