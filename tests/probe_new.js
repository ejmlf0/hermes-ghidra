// new 로 만든 객체의 메서드 호출. 빌드: tests/README.md
(function () {
  function defineAll(target, props) {
    for (var i = 0; i < props.length; i++) Object.defineProperty(target, props[i].key, props[i]);
  }
  function createClass(C, props) { 'noinline'; defineAll(C.prototype, props); return C; }

  // Babel 클래스. 필드에 다른 객체를 담는다
  function Logger() { this.lines = []; }
  Logger.prototype.write = function logger_write(s) { 'noinline'; this.lines.push(s); return this.lines.length; };
  var Client = function () {
    function Client(host) { 'noinline'; this.host = host; this.log = new Logger(); }
    return createClass(Client, [
      { key: "send", value: function client_send(x) { 'noinline'; return this.log.write(x); } },
      { key: "close", value: function client_close() { 'noinline'; return this.host; } }]);
  }();

  // 이름이 같은 메서드를 가진 다른 클래스들. 이름만으로는 고를 수 없다
  function Socket() { 'noinline'; this.open = true; }
  Socket.prototype.send = function socket_send(x) { 'noinline'; return x; };
  Socket.prototype.close = function socket_close() { 'noinline'; this.open = false; };
  Socket.prototype.write = function socket_write(x) { 'noinline'; return x; };

  // 부모의 메서드를 물려받고 하나는 다시 정의한다
  function Secure() { 'noinline'; this.key = 1; }
  Secure.prototype = new Socket();
  Secure.prototype.close = function secure_close() { 'noinline'; return this.key; };

  // 생성자가 다른 객체를 돌려준다
  function Impl() { 'noinline'; this.impl = 1; }
  Impl.prototype.run = function impl_run() { 'noinline'; return this.impl; };
  function Wrap() { 'noinline'; return new Impl(); }
  Wrap.prototype.run = function wrap_run() { 'noinline'; return 2; };

  // 자식 클래스가 필드에 다른 객체를 담는다
  function Printer() { 'noinline'; this.page = 1; }
  Printer.prototype.write = function printer_write(x) { 'noinline'; return this.page + x; };
  function Loud() { 'noinline'; this.log = new Printer(); }
  Loud.prototype = Object.create(Client.prototype);

  var shared = new Client("a");
  function make() { 'noinline'; return new Socket(); }
  globalThis.probe = [
    function use_direct() { var c = new Client("b"); return c.send(1); },
    function use_shared() { return shared.close(); },
    function use_field() { return shared.log.write("x"); },
    function use_made() { return make().send(2); },
    function use_parent() { var s = new Secure(); return s.send(3); },
    function use_child() { var s = new Secure(); return s.close(); },
    function use_base() { var s = new Socket(); return s.close(); },    // 자식의 close 는 아니다
    function use_own() { var s = new Socket(); s.send = function own_send() { return 0; }; return s.send(4); },
    function use_wrap() { return new Wrap().run(); },
    function use_loud() { return new Loud().log.write(5); },
    function use_created() { return new Loud().close(); },
    function use_unknown(s) { return s.close(); },                      // 무엇이 올지 모른다
  ];
})();
