// 회귀 테스트용 더미: 클래스 명령(v98 이후)의 결과 레지스터와 메서드 호출 대상을 확인한다.
class Base {
  constructor(x) { this.x = x; }
  to_method(y) { return this.to_other(y); }
  to_other(z) { return "other" + z; }
}
class Derived extends Base {
  constructor() { super(2); }
  to_other(z) { return super.to_other(z) + "derived"; }
}
this.Derived = Derived;
