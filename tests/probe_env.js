// 회귀 테스트용 더미: 바깥 함수의 변수에 담긴 함수를 부르는 호출과 리터럴 표시를 확인한다.
// 이름이 to_ 로 시작하는 함수가 호출 대상이다. 인라인되지 않도록 두 곳 이상에서 쓰고 try 를 넣었다.
function outer(flag, unknown) {
  function to_direct(a) { try { return a.x1(); } catch (e) { return e; } }
  function to_left(a) { try { return a.x2(); } catch (e) { return e; } }
  function to_right(a) { try { return a.x3(); } catch (e) { return e; } }
  function max(a) { try { return a.x4(); } catch (e) { return e; } }
  var either = flag ? to_left : to_right;
  var later;
  var copy = to_direct;
  var builtin = Math.max;
  function setLater() { later = to_right; return max; }
  function middle(own) {
    function to_near(a) { try { return a.x5(own); } catch (e) { return e; } }
    return function deep(v) {
      if (v) v = to_near(v); else v = own;
      var r = [to_direct(v), either(v), later(v), copy(v), to_near(r)];
      try { r.push(to_left(v)); } catch (e) { r.push(to_right(e)); }
      return [r, unknown(v), builtin(v, 1)];
    };
  }
  return [middle, setLater, to_left, to_right, to_direct, to_direct(flag), max];
}
function literals() {
  return [{ url: "https://api.example.com/*/v1", key: "DEMO-KEY", n: 5000 }, ["line1\nline2", "it's", null, true]];
}
this.outer = outer;
this.literals = literals;
