// 회귀 테스트용 더미: Babel 이 바꾼 async 함수의 본문에 원래 이름이 붙고, 그 안의 this.메서드() 가 이어지는지 확인한다.
function asyncToGenerator(fn) {
  return function () {
    var self = this, args = arguments;
    return new Promise(function (resolve) { resolve(fn.apply(self, args)); });
  };
}
var regenerator = {
  mark: function (fn) { return fn; },
  wrap: function (body, outer, self) { return body.call(self, {}); },
  async: function (body, outer, self) { return body.call(self, {}); }
};
(function () {
  function login(user) { return _login.apply(this, arguments); }
  function _login() {
    _login = asyncToGenerator(function* (user) { yield user; return "in-login"; });
    return _login.apply(this, arguments);
  }
  var save = function () {
    var _ref = asyncToGenerator(function* (row) { yield row; return "in-save"; });
    return function save(row) { return _ref.apply(this, arguments); };
  }();
  var isRooted = function () {
    var _ref2 = asyncToGenerator(function* () { yield 1; return "in-root"; });
    return function isRooted() { return _ref2.apply(this, arguments); };
  }();
  function* count() { yield "in-count"; }
  var api = {
    to_sign: function api_sign() { return 1; },
    send: function send() {
      var _this = this;
      return asyncToGenerator(function* () { yield "in-send"; return _this.to_sign(); })();
    },
    old: function old() {
      return regenerator.async(function (context) { return this.to_sign("in-old"); }, null, this);
    },
    mixed: function () {
      var _mixed = asyncToGenerator(regenerator.mark(function _callee2(x) {
        return regenerator.wrap(function _callee2$(context) { return this.to_sign("in-mixed", x); }, _callee2, this);
      }));
      function mixed(x) { return _mixed.apply(this, arguments); }
      return mixed;
    }()
  };
  api.on_tap = asyncToGenerator(function* () { yield "in-tap"; });
  var other = { to_sign: function () { return 2; } }, third = { to_sign: function () { return 3; } };
  var more = { to_sign: function () { return 4; } };
  this.keep = [login, save, isRooted, count, api, other, third, more];
}).call(this);
