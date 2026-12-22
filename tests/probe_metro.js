// 회귀 테스트용 더미: Metro 가 묶은 React Native 번들의 모양. require 로 가져온 함수와 Babel 클래스 메서드를 확인한다.
// 이름이 to_ 로 시작하는 속성이 호출 대상이다. 함수 이름은 압축된 것처럼 짧게 지었다.
(function (global) {
  global.unknown = function () {};
  var natives = { FileCheck: { exists: String } };
  global.nativeModuleProxy = natives;
  var table = {};
  function load(id) {
    var m = table[id];
    if (!m.done) { m.done = true; m.factory(global, load, importDefault, importAll, m.module, m.module.exports, m.deps); }
    return m.module.exports;
  }
  function importDefault(id) { var e = load(id); return e && e.__esModule ? e.default : e; }
  function importAll(id) { return load(id); }
  global.__r = load;
  global.__d = function (factory, id, deps) { table[id] = { factory: factory, deps: deps, module: { exports: {} } }; };
})(this);

// 10: 여러 방법으로 내보내는 모듈
__d(function (g, r, i, a, m, e, d) {
  Object.defineProperty(e, "__esModule", { value: true });
  e.to_sign = s;
  e.default = function (x) { try { return x.d1(); } catch (y) { return y; } };
  Object.defineProperty(e, "to_getter", { enumerable: true, get: function () { return t; } });
  function s(x) { try { return x.s1(); } catch (y) { return y; } }
  function t(x) { try { return x.t1(); } catch (y) { return y; } }
}, 10, []);
// 11: _interopRequireDefault
__d(function (g, r, i, a, m, e, d) {
  m.exports = function (x) { return x && x.__esModule ? x : { default: x }; };
}, 11, []);
// 12: module.exports 가 함수인 모듈
__d(function (g, r, i, a, m, e, d) {
  m.exports = function to_whole(x) { try { return x.w1(); } catch (y) { return y; } };
}, 12, []);
// 13: _createClass 와 클래스
__d(function (g, r, i, a, m, e, d) {
  m.exports = function (c, p) {
    for (var k = 0; k < p.length; k++) Object.defineProperty(c.prototype, p[k].key, p[k]);
    return c;
  };
}, 13, []);
__d(function (g, r, i, a, m, e, d) {
  var c = r(d[0]);
  e.to_class = (function () {
    function k(x) { try { this.x = x.k1(); } catch (y) { this.x = y; } }
    return c(k, [
      { key: "to_expired", value: function (x) { try { return x.e1(this); } catch (y) { return y; } } },
      { key: "to_size", get: function () { try { return this.x.z1(); } catch (y) { return y; } } }
    ]);
  })();
  var lazy = { get to_lazy() { return r(d[1]).to_sign; } };
  e.lazy = lazy;
  g.unknown.prototype.to_proto = function (x) { return x; };
  e.bare = { __proto__: null, first: 1, second: "two", third: c };
}, 14, [13, 10]);
// 20: 위 모듈들을 쓰는 화면
__d(function (g, r, i, a, m, e, d) {
  var w = r(d[0]), n = w(r(d[1])), q = w(r(d[2])), b = r(d[1]), l = r(d[3]);
  e.screen = function (x, unknown) {
    var out = [(0, b.to_sign)(x), (0, n.default)(x), (0, b.to_getter)(x), (0, q.default)(x), i(d[2])(x)];
    try { out.push(new l.to_class(x).to_expired(1), l.lazy.to_lazy(x), r(d[1]).to_sign.call(null, x)); }
    catch (y) { out.push(unknown(y)); }
    return out;
  };
}, 20, [11, 10, 12, 14]);
// 21: 개발용 번들처럼 파일 이름이 더 붙은 등록
__d(function (g, r, i, a, m, e, d) { r(d[0]).screen(g); r(d[1]).exists("/sbin/su"); }, 21, [20, 30], "index.js");
// 30: 네이티브 모듈과 엔진 내장 함수를 부르는 앱 코드. exists 는 같은 이름의 네이티브 함수를 감싼다
__d(function (g, r, i, a, m, e, d) {
  var n = r(d[0]);
  e.exists = function exists(p) { try { return n.NativeModules.FileCheck.exists(p); } catch (y) { return y; } };
  e.vault = function (p) { try { return n.TurboModuleRegistry.get("Vault").open(JSON.stringify(p)); } catch (y) { return y; } };
  // 바깥 함수의 인자와 두 갈래로 갈리는 네이티브 모듈은 이름을 단정할 수 없다
  e.outer = function (cb) { return function inner_cb(p) { return cb.run(p); }; };
  e.either = function (c) {
    var k = c ? n.NativeModules.FileCheck : n.NativeModules.Vault;
    return function picked(p) { return k.scan(p); };
  };
  e.lone = "\uD800 lone";       // 짝 없는 서로게이트
}, 30, [31]);
// 31, 32: react-native 처럼 보이는 라이브러리와 그 안쪽 모듈
__d(function (g, r, i, a, m, e, d) {
  e.NativeModules = g.nativeModuleProxy;
  e.StyleSheet = {};
  e.Platform = r(d[0]);
  e.TurboModuleRegistry = { get: function (x) { return g.nativeModuleProxy[x]; } };
}, 31, [32]);
__d(function (g, r, i, a, m, e, d) { e.OS = "https://library.example/"; }, 32, []);
// 40~42: 의존 목록이 배열이 아닌 등록. Metro 0.88 부터는 가져오는 것이 없으면 빼고, 개발용이면 null 을 넣는다
__d(function (g, r, i, a, m, e, d) { e.lazy = function lazy_caller() { return r(d[1]).to_bare(r(d[2])); }; }, 40, { 0: null, 1: 41, 2: 42, paths: { 41: "x" } });
__d(function (g, r, i, a, m, e, d) { e.to_bare = function () {}; }, 41);
__d(function (g, r, i, a, m, e, d) { e.to_null = function () {}; }, 42, null, "null.js");
__d(function (g, r, i, a, m, e, d) { e.named = 1; }, 43, { name: 1, nn: 2 });
__r(21);
