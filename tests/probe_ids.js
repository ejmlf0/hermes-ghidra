// 회귀 테스트용 더미: 최근 Metro 가 묶은 번들의 모양. 가져오는 모듈이 없으면 deps 를 넘기지 않고, 모듈 id 가 32비트보다 클 수 있다.
(function (global) {
  var table = {};
  global.__r = function (id) {
    var m = table[id];
    if (!m.done) { m.done = true; m.factory(global, global.__r, null, null, m.module, m.module.exports, m.deps); }
    return m.module.exports;
  };
  global.__d = function (factory, id, deps) { table[id] = { factory: factory, deps: deps, module: { exports: {} } }; };
})(this);

// 0: 시작 모듈
__d(function (g, r, i, a, m, e, d) { r(d[0]).start(r(d[1]), r(d[2])); }, 0, [1, 28639621172, 3]);
// 1: deps 를 넘기지 않은 모듈
__d(function (g, r, i, a, m, e, d) {
  e.start = function to_start(x) { try { return x.s1(); } catch (y) { return y; } };
}, 1);
// 32비트보다 큰 id
__d(function (g, r, i, a, m, e, d) {
  e.big = function (x) { return r(d[0]).start(x); };
}, 28639621172, [1]);
// 3: 번역 표, 그림 등록, 주소가 이름인 설정, 진짜 키
__d(function (g, r, i, a, m, e, d) {
  e.words = { "login.password": "Passwort", apiKey: "키를 입력", kiv: "kiv-Latn-TZ", eosToken: "<eos>" };
  e.image = g.register({ __packager_asset: true, width: 8, hashes: ["0f1e2d3c4b5a69788796a5b4c3d2e1f0"], name: "logo" });
  e.pins = { "https://pinned.example/api": 1 };
  e.keys = { aesKey: "demo-key-1" };
  // 내용이 같은 함수 25개. Hermes 가 바이트코드 하나로 합친다
  e.same = [function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }, function (x) { return [x]; }];
}, 3);
__r(0);
