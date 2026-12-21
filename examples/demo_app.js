// 예제용 데모 앱 — 실제 앱과 무관한 더미 코드입니다.
// 진단에서 흔히 찾는 패턴(엔드포인트, 하드코딩 키, 클라이언트 검증, 탈옥 탐지)을 일부러 넣었습니다.

var CONFIG = {
  baseUrl: "https://api.example.com/v2",
  apiKey: "DEMO-KEY-0000-NOT-A-REAL-SECRET",
  timeoutMs: 5000
};

function buildUrl(path, params) {
  var url = CONFIG.baseUrl + path;
  var keys = Object.keys(params || {});
  for (var i = 0; i < keys.length; i++) {
    url += (i === 0 ? "?" : "&") + keys[i] + "=" + encodeURIComponent(params[keys[i]]);
  }
  return url;
}

function request(method, path, body) {
  return {
    method: method,
    url: buildUrl(path),
    headers: { "X-Api-Key": CONFIG.apiKey, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : null
  };
}

function isJailbroken(fs) {
  var paths = ["/Applications/Cydia.app", "/bin/bash", "/usr/sbin/sshd", "/system/xbin/su"];
  for (var i = 0; i < paths.length; i++) {
    if (fs.exists(paths[i])) return true;
  }
  return false;
}

function validatePin(pin) {
  if (typeof pin !== "string" || pin.length !== 6) return "PIN_LENGTH";
  if (/^(\d)\1+$/.test(pin)) return "PIN_REPEAT";
  return "OK";
}

function transferLimit(grade) {
  switch (grade) {
    case "VIP": return 50000000;
    case "GOLD": return 10000000;
    case "SILVER": return 3000000;
    default: return 1000000;
  }
}

function LoginScreen(api) {
  this.api = api;
  this.failCount = 0;
}

LoginScreen.prototype.onSubmit = function (userId, pin) {
  var v = validatePin(pin);
  if (v !== "OK") {
    this.failCount++;
    return { ok: false, reason: v };
  }
  return this.api(request("POST", "/auth/login", { userId: userId, pin: pin }));
};

LoginScreen.prototype.render = function () {
  return { title: "로그인", locked: this.failCount >= 5 };
};

function main(env) {
  if (isJailbroken(env.fs)) {
    print("blocked: jailbreak detected");
    return;
  }
  var screen = new LoginScreen(function (req) { return { ok: true, req: req }; });
  print(JSON.stringify(screen.onSubmit("demo", "123456")));
  print(transferLimit("GOLD"));
}

main({ fs: { exists: function () { return false; } } });
