// 회귀 테스트용 더미. 디컴파일 결과에서 내용이 빠지거나 틀리기 쉬운 패턴을 모았다.
// tests/fixtures/probe_v<HBC 버전>.hbc 는 이 파일을 hermesc -O -emit-binary 로 컴파일한 것이다 (tests/README.md).
function manyArgs(api) { return api.send("alpha", "bravo", "charlie", "delta", "echo"); }
function tooManyArgs(api) { return api.send("m00", "m01", "m02", "m03", "m04", "m05", "m06", "m07", "m08", "m09", "m10", "m11", "m12", "m13", "m14", "m15", "m16", "m17", "m18", "m19", "m20", "m21", "m22", "m23", "m24", "m25", "m26", "m27", "m28", "m29", "m30", "m31", "m32", "m33", "m34", "m35", "m36", "m37", "m38", "m39"); }
function newErr(x) { throw new TypeError("secret-" + x); }
function newBox(x) { return new Box("boxarg", x); }
function delProp(o) { return delete o.token; }
function delVal(o, k) { return delete o[k]; }
function intSwitch(n) {
  switch (n) {
    case 0: return "n0";
    case 1: return "n1";
    case 2: return "n2";
    case 3: return "n3";
    case 4: return "n4";
    case 5: return "n5";
    case 6: return "n6";
    case 7: return "n7";
    case 8: return "n8";
    case 9: return "n9";
    case 10: return "n10";
    case 11: return "n11";
    default: return "other";
  }
}
function strSwitch(s) {
  switch (s) {
    case "k00": return "v00";
    case "k01": return "v01";
    case "k02": return "v02";
    case "k03": return "v03";
    case "k04": return "v04";
    case "k05": return "v05";
    case "k06": return "v06";
    case "k07": return "v07";
    case "k08": return "v08";
    case "k09": return "v09";
    case "k10": return "v10";
    case "k11": return "v11";
    default: return "none";
  }
}
function tryCatch(f) {
  var state = "before";
  try {
    f.first();
    state = "middle";
    f.second();
  } catch (e) {
    f.log("caught-handler", state, e);
    return "fallback";
  }
  return "fine";
}
function nestedTry(f) {
  try {
    try { f.inner(); } catch (e) { f.log("inner-handler"); }
    f.outer();
  } catch (e) {
    f.log("outer-handler");
  } finally {
    f.done("finally-block");
  }
}
function forIn(o) { var s = ""; for (var k in o) s += k; return s; }
this.probe = [manyArgs, tooManyArgs, newErr, newBox, delProp, delVal, intSwitch, strSwitch,
                    tryCatch, nestedTry, forIn];
