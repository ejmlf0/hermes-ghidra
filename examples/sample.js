// 공개용 샘플 — 실제 앱과 무관한 더미 코드
const API_BASE = "https://api.example.com/v1";
function buildUrl(path) { return API_BASE + path; }
function checkPin(pin) {
  if (pin.length !== 6) return false;
  return pin === "123456";
}
function Session(user) { this.user = user; this.token = null; }
Session.prototype.login = function (pin) {
  this.token = checkPin(pin) ? "dummy-token" : null;
  return this.token !== null;
};
const s = new Session("demo");
for (let i = 0; i < 3; i++) { print(buildUrl("/items/" + i)); }
print(s.login("123456"));
