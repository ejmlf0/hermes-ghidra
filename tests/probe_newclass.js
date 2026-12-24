// class 로 만든 객체의 메서드 호출. 최신 Hermes 는 생성자를 부르는 쪽에 펼치고 SelectObject 를 쓰지 않기도 한다
(function () {
  class LogA { constructor(x) { this.a = x; } write(x) { 'noinline'; return x + 1; } }
  class LogB { constructor(x) { this.b = x; } write(x) { 'noinline'; return x + 2; } }
  class A { constructor(x) { 'noinline'; this.a = x; } hook(x) { 'noinline'; return 1; } only(x) { 'noinline'; return 3; } }
  class Z { constructor(x) { 'noinline'; this.z = x; } hook(x) { 'noinline'; return 4; } only(x) { 'noinline'; return 5; } }
  class B extends A { constructor(x) { super(x); this.log = new LogB(x); } hook(x) { 'noinline'; return 6; } }
  class C extends B { hook(x) { 'noinline'; return 7; } }
  class Q {
    constructor(x) { 'noinline'; this.log = new LogA(x); }
    hook(x) { 'noinline'; return 8; }
    q_make(x) { 'noinline'; return new B(x).hook(2); }      // 펼친 생성자의 this 는 Q 가 아니다
    q_log(x) { 'noinline'; return this.log.write(x); }
  }
  globalThis.probe = [new Q(1).q_make(3), new Q(1).q_log(3), new Z(1).hook(1), new Z(2).only(1)];
  globalThis.more = [
    function use_a() { return new A(1).hook(1); },
    function use_b() { return new B(1).hook(2); },
    function use_c() { return new C(1).hook(3); },
    function use_only() { return new C(1).only(4); },
  ];
})();
