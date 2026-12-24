// 회귀 테스트용 더미: this.메서드() 가 그 클래스와 객체의 메서드로 이어지는지 확인한다.
// 같은 이름(to_run)의 함수를 여러 개 두어 이름만으로는 이을 수 없게 했다.
// 실제 앱에서는 도우미가 다른 모듈에 있어 펼쳐지지 않는다. 여기서는 'noinline' 으로 막는다.
(function () {
  function defineAll(target, props) {
    for (var i = 0; i < props.length; i++) Object.defineProperty(target, props[i].key, props[i]);
  }
  function createClass(C, protos, statics) {
    'noinline';
    if (protos) defineAll(C.prototype, protos);
    if (statics) defineAll(C, statics);
    return C;
  }
  function inherits(C, Parent) {
    'noinline';
    C.prototype = Object.create(Parent && Parent.prototype, { constructor: { value: C } });
    Object.setPrototypeOf(C, Parent);
  }
  function callSuper(self, C, args) { 'noinline'; return Object.getPrototypeOf(C).apply(self, args) || self; }
  var Base = function () {
    function Base() { this.to_init(); }
    return createClass(Base, [
      { key: "to_init", value: function base_init() { return "base-init"; } },
      { key: "to_run", value: function base_run() { return this.to_name(1); } },
      { key: "to_name", value: function base_name(x) { return x; } }
    ], [
      { key: "to_run", value: function static_run() { return this.to_make(); } },
      { key: "to_make", value: function static_make() { return "make"; } }
    ]);
  }();
  var Derived = function (Parent) {
    function Derived() {
      var _this;
      _this = callSuper(this, Derived, arguments);
      _this.to_field = function field_fn() { return _this.to_run(); };
      _this.to_tap = _this.to_tap.bind(_this);
      return _this;
    }
    inherits(Derived, Parent);
    return createClass(Derived, [
      { key: "to_name", value: function derived_name(x) { return x + "derived"; } },
      { key: "use_field", value: function use_field() { return this.to_field(); } },
      { key: "to_tap", value: function derived_tap() {
        var _this2 = this;
        [1].forEach(function in_arrow() { _this2.to_init(); });
        [2].forEach(function in_bind() { this.to_name(2); }.bind(this));
        return this.to_run.call(this);
      } }
    ]);
  }(Base);
  function Old() { this.to_run(); }
  Old.prototype.to_run = function old_run() { return this.to_name("old-run"); };
  Old.prototype.to_name = function old_name(x) { return x + "old"; };
  function Whole() {}
  Whole.prototype = {
    start: function whole_start() { return this.to_run("whole-start"); },
    to_run: function whole_run() { return "whole"; }
  };
  var table = {
    start: function table_start() { return this.to_run("table-start"); },
    to_run: function table_run() { return "table"; },
    get size() { return this.to_run("size"); }
  };
  function unknown() { return this.to_run("unknown"); }
  this.keep = [Derived, Old, Whole, table, unknown];
})();
