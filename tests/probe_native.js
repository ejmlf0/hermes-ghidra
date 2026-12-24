// 회귀 테스트용 더미: 엔진이 직접 처리하는 class 와 async (v98 이후)의 this 와 이름을 확인한다.
async function login(user) { await user; return "in-login"; }
class Base {
  to_run() { return this.to_name(); }
  to_name() { return "base"; }
  static to_run() { return this.to_make(); }
  static to_make() { return "make"; }
}
class Api extends Base {
  constructor() { super(); this.to_name(); }
  to_name() { return "api"; }
  async send(body) { await body; return this.to_run("in-send"); }
  on_tap = () => { this.to_run("in-tap"); };
  get size() { return this.to_run("in-size"); }
  set size(v) { this.to_run("in-set"); }
}
const other = { to_run() { return 1; } }, third = { to_run() { return 2; } };
this.keep = [login, Api, other, third];
