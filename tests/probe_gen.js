// 회귀 테스트용 더미: 제너레이터의 yield 뒤 코드가 디컴파일 결과에 남는지 확인한다.
function* gen(a) { var x = yield a; yield x + 1; return "gen-end"; }
this.gen = gen;
