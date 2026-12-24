// Ghidra decompiler output (hermes-ghidra) - hermes_image.bin
// Hermes 연산은 함수 호출 형태로 표시됩니다 (예: GetById(obj, s_name), Call2(f, this, a)).


/* Hermes #0  global
   size=210B  calls=1  closures=10
   literal: {'baseUrl': 'https://api.example.com/v2', 'apiKey': 'DEMO-KEY-0000-NOT-A-REAL-SECRET',
   'timeoutMs': 5000} */

undefined8 F0_global(void)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  
  DeclareGlobalVar(s_CONFIG);
  DeclareGlobalVar(s_buildUrl);
  DeclareGlobalVar(s_request);
  DeclareGlobalVar(s_isJailbroken);
  DeclareGlobalVar(s_validatePin);
  DeclareGlobalVar(s_transferLimit);
  DeclareGlobalVar(s_LoginScreen);
  DeclareGlobalVar(s_main);
  uVar4 = CreateEnvironment();
  uVar2 = CreateClosure(uVar4,fn_F1_buildUrl);
  uVar1 = GetGlobalObject();
  PutById(uVar1,uVar2,s_buildUrl);
  uVar2 = CreateClosure(uVar4,fn_F2_request);
  PutById(uVar1,uVar2,s_request);
  uVar2 = CreateClosure(uVar4,fn_F3_isJailbroken);
  PutById(uVar1,uVar2,s_isJailbroken);
  uVar2 = CreateClosure(uVar4,fn_F4_validatePin);
  PutById(uVar1,uVar2,s_validatePin);
  uVar2 = CreateClosure(uVar4,fn_F5_transferLimit);
  PutById(uVar1,uVar2,s_transferLimit);
  uVar2 = CreateClosure(uVar4,fn_F6_LoginScreen);
  PutById(uVar1,uVar2,s_LoginScreen);
  uVar2 = CreateClosure(uVar4,fn_F7_main);
  PutById(uVar1,uVar2,s_main);
                    /* {'baseUrl': 'https://api.example.com/v2', 'apiKey':
                       'DEMO-KEY-0000-NOT-A-REAL-SECRET', 'timeoutMs': 5000} */
  uVar2 = NewObjectWithBuffer(3,3,0,0);
  PutById(uVar1,uVar2,s_CONFIG);
  uVar2 = GetById(uVar1,s_LoginScreen);
  uVar3 = GetById(uVar2,s_prototype);
  uVar2 = CreateClosure(uVar4,fn_F9_onSubmit);
  PutById(uVar3,uVar2,s_onSubmit);
  uVar2 = GetById(uVar1,s_LoginScreen);
  uVar3 = GetById(uVar2,s_prototype);
  uVar2 = CreateClosure(uVar4,fn_F10_render);
  PutById(uVar3,uVar2,s_render);
  uVar3 = GetById(uVar1,s_main);
  uVar2 = NewObject();
  uVar1 = NewObject();
  uVar4 = CreateClosure(uVar4,fn_F11_exists);
  PutNewOwnById(uVar1,uVar4,s_exists);
  PutNewOwnById(uVar2,uVar1,s_fs);
  uVar1 = undefined();
                    /* main */
  uVar1 = Call2(uVar3,uVar1,uVar2);
  return uVar1;
}



/* Hermes #1  buildUrl
   size=154B  calls=2  closures=0
   strings: "=", "?", "&"
   assigned as: .buildUrl */

undefined8 F1_buildUrl(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  
  uVar11 = LoadParam(2);
  uVar10 = GetGlobalObject();
  uVar2 = GetById(uVar10,s_CONFIG);
  uVar3 = GetById(uVar2,s_baseUrl);
  uVar2 = LoadParam(1);
  uVar2 = Add(uVar3,uVar2);
  uVar5 = TryGetById(uVar10,s_Object);
  uVar4 = GetById(uVar5,s_keys);
  cVar1 = truthy(uVar11);
  uVar3 = uVar11;
  if (cVar1 == '\0') {
    uVar3 = NewObject();
  }
                    /* Object.keys */
  uVar9 = Call2(uVar4,uVar5,uVar3);
  uVar3 = GetById(uVar9,s_length);
  uVar4 = Less(0,uVar3);
  uVar8 = undefined();
  uVar7 = String(s_x3d);
  uVar6 = String(s_x3f);
  uVar5 = String(s_x26);
  uVar3 = 0;
  cVar1 = truthy(uVar4);
  while (cVar1 != '\0') {
    cVar1 = StrictEqual(uVar3,0);
    uVar4 = uVar5;
    if (cVar1 != '\0') {
      uVar4 = uVar6;
    }
    uVar12 = GetByVal(uVar9,uVar3);
    uVar4 = Add(uVar4,uVar12);
    uVar13 = TryGetById(uVar10,s_encodeURIComponent);
    uVar12 = GetByVal(uVar9,uVar3);
    uVar12 = GetByVal(uVar11,uVar12);
                    /* encodeURIComponent */
    uVar12 = Call2(uVar13,uVar8,uVar12);
    uVar4 = Add(uVar4,uVar7);
    uVar4 = Add(uVar4,uVar12);
    uVar2 = Add(uVar2,uVar4);
    uVar3 = Inc(uVar3);
    uVar4 = GetById(uVar9,s_length);
    cVar1 = Less(uVar3,uVar4);
  }
  return uVar2;
}



/* Hermes #2  request
   size=88B  calls=2  closures=0
   strings: "application/json"
   assigned as: .request */

undefined8 F2_request(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  
  uVar6 = LoadParam(3);
  uVar2 = NewObject();
  uVar3 = LoadParam(1);
  PutNewOwnById(uVar2,uVar3,s_method);
  uVar4 = GetGlobalObject();
  uVar7 = GetById(uVar4,s_buildUrl);
  uVar5 = undefined();
  uVar3 = LoadParam(2);
                    /* buildUrl */
  uVar3 = Call2(uVar7,uVar5,uVar3);
  PutNewOwnById(uVar2,uVar3,s_url);
  uVar3 = NewObject();
  uVar5 = GetById(uVar4,s_CONFIG);
  uVar5 = GetById(uVar5,s_apiKey);
  PutNewOwnById(uVar3,uVar5,s_X_Api_Key);
  uVar5 = String(s_application_json);
  PutNewOwnById(uVar3,uVar5,s_Content_Type);
  PutNewOwnById(uVar2,uVar3,s_headers);
  uVar3 = null();
  cVar1 = truthy(uVar6);
  if (cVar1 != '\0') {
    uVar4 = TryGetById(uVar4,s_JSON);
    uVar3 = GetById(uVar4,s_stringify);
                    /* JSON.stringify */
    uVar3 = Call2(uVar3,uVar4,uVar6);
  }
  PutNewOwnById(uVar2,uVar3,s_body);
  return uVar2;
}



/* Hermes #3  isJailbroken
   size=65B  calls=1  closures=0
   assigned as: .isJailbroken
   literal: ['/Applications/Cydia.app', '/bin/bash', '/usr/sbin/sshd', '/system/xbin/su'] */

undefined8 F3_isJailbroken(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  
  uVar5 = LoadParam(1);
                    /* ['/Applications/Cydia.app', '/bin/bash', '/usr/sbin/sshd', '/system/xbin/su']
                        */
  uVar4 = NewArrayWithBuffer(4,4,0);
  uVar2 = GetById(uVar4,s_length);
  uVar3 = 0;
  uVar2 = Less(0,uVar2);
  cVar1 = truthy(uVar2);
  while( true ) {
    if (cVar1 == '\0') {
      uVar3 = false();
      return uVar3;
    }
    uVar6 = GetById(uVar5,s_exists);
    uVar2 = GetByVal(uVar4,uVar3);
                    /* arg1.exists */
    uVar2 = Call2(uVar6,uVar5,uVar2);
    cVar1 = truthy(uVar2);
    if (cVar1 != '\0') break;
    uVar3 = Inc(uVar3);
    uVar2 = GetById(uVar4,s_length);
    cVar1 = Less(uVar3,uVar2);
  }
  uVar3 = true();
  return uVar3;
}



/* Hermes #4  validatePin
   size=71B  calls=1  closures=0
   strings: "string", "^(\d)\1+$", "OK", "PIN_REPEAT", "PIN_LENGTH"
   assigned as: .validatePin */

undefined8 F4_validatePin(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  
  uVar4 = LoadParam(1);
  uVar3 = TypeOf(uVar4);
  uVar2 = String(s_string);
  cVar1 = StrictEqual(uVar3,uVar2);
  if (cVar1 != '\0') {
    uVar2 = GetById(uVar4,s_length);
    cVar1 = StrictEqual(uVar2,6);
    if (cVar1 != '\0') {
      uVar3 = CreateRegExp(s_____d___1__,s_empty,0);
      uVar2 = GetById(uVar3,s_test);
                    /* ?.test */
      uVar2 = Call2(uVar2,uVar3,uVar4);
      cVar1 = truthy(uVar2);
      if (cVar1 == '\0') {
        uVar2 = String(s_OK);
        return uVar2;
      }
      uVar2 = String(s_PIN_REPEAT);
      return uVar2;
    }
  }
  uVar2 = String(s_PIN_LENGTH);
  return uVar2;
}



/* Hermes #5  transferLimit
   size=59B  calls=0  closures=0
   strings: "VIP", "GOLD", "SILVER"
   assigned as: .transferLimit */

undefined8 F5_transferLimit(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  
  uVar3 = LoadParam(1);
  uVar2 = String(s_VIP);
  cVar1 = StrictEqual(uVar2,uVar3);
  if (cVar1 != '\0') {
    return 50000000;
  }
  uVar2 = String(s_GOLD);
  cVar1 = StrictEqual(uVar2,uVar3);
  if (cVar1 == '\0') {
    uVar2 = String(s_SILVER);
    cVar1 = StrictEqual(uVar2,uVar3);
    if (cVar1 == '\0') {
      return 1000000;
    }
    return 3000000;
  }
  return 10000000;
}



/* Hermes #6  LoginScreen
   size=23B  calls=0  closures=0
   assigned as: .LoginScreen */

undefined8 F6_LoginScreen(void)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar2 = LoadThisNS();
  uVar1 = LoadParam(1);
  PutById(uVar2,uVar1,s_api);
  PutById(uVar2,0,s_failCount);
  uVar1 = undefined();
  return uVar1;
}



/* Hermes #7  main
   size=147B  calls=8  closures=1
   strings: "demo", "123456", "GOLD", "blocked: jailbreak detected"
   assigned as: .main */

undefined8 F7_main(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  
  uVar3 = GetGlobalObject();
  uVar5 = GetById(uVar3,s_isJailbroken);
  uVar2 = LoadParam(1);
  uVar4 = GetById(uVar2,s_fs);
  uVar2 = undefined();
                    /* isJailbroken */
  uVar4 = Call2(uVar5,uVar2,uVar4);
  cVar1 = truthy(uVar4);
  if (cVar1 == '\0') {
    uVar6 = GetById(uVar3,s_LoginScreen);
    uVar4 = GetById(uVar6,s_prototype);
    uVar5 = CreateThis(uVar4,uVar6);
    uVar4 = CreateEnvironment();
    uVar4 = CreateClosure(uVar4,fn_F8_anon_8);
                    /* LoginScreen */
    uVar4 = Construct(uVar6,uVar5,uVar4);
    uVar10 = SelectObject(uVar5,uVar4);
    uVar5 = TryGetById(uVar3,s_print);
    uVar7 = TryGetById(uVar3,s_JSON);
    uVar6 = GetById(uVar7,s_stringify);
    uVar9 = GetById(uVar10,s_onSubmit);
    uVar8 = String(s_demo);
    uVar4 = String(s_123456);
                    /* ?.onSubmit */
    uVar4 = Call3(uVar9,uVar10,uVar8,uVar4);
                    /* JSON.stringify */
    uVar4 = Call2(uVar6,uVar7,uVar4);
                    /* print */
    Call2(uVar5,uVar2,uVar4);
    uVar4 = TryGetById(uVar3,s_print);
    uVar5 = GetById(uVar3,s_transferLimit);
    uVar3 = String(s_GOLD);
                    /* transferLimit */
    uVar3 = Call2(uVar5,uVar2,uVar3);
                    /* print */
    Call2(uVar4,uVar2,uVar3);
    return uVar2;
  }
  uVar4 = TryGetById(uVar3,s_print);
  uVar3 = String(s_blocked__jailbreak_detected);
                    /* print */
  Call2(uVar4,uVar2,uVar3);
  return uVar2;
}



/* Hermes #8  anon_8
   size=17B  calls=0  closures=0 */

undefined8 F8_anon_8(void)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = NewObject();
  uVar2 = true();
  PutNewOwnById(uVar1,uVar2,s_ok);
  uVar2 = LoadParam(1);
  PutNewOwnById(uVar1,uVar2,s_req);
  return uVar1;
}



/* Hermes #9  onSubmit
   size=100B  calls=3  closures=0
   strings: "OK", "POST", "/auth/login"
   assigned as: .onSubmit */

undefined8 F9_onSubmit(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  
  uVar2 = LoadParam(2);
  uVar4 = LoadThisNS();
  uVar6 = GetGlobalObject();
  uVar3 = GetById(uVar6,s_validatePin);
  uVar8 = undefined();
                    /* validatePin */
  uVar3 = Call2(uVar3,uVar8,uVar2);
  uVar5 = String(s_OK);
  cVar1 = StrictEqual(uVar3,uVar5);
  if (cVar1 != '\0') {
    uVar3 = GetById(uVar4,s_api);
    uVar7 = GetById(uVar6,s_request);
    uVar6 = NewObject();
    uVar5 = LoadParam(1);
    PutNewOwnById(uVar6,uVar5,s_userId);
    PutNewOwnById(uVar6,uVar2,s_pin);
    uVar5 = String(s_POST);
    uVar2 = String(s__auth_login);
                    /* request */
    uVar2 = Call4(uVar7,uVar8,uVar5,uVar2,uVar6);
                    /* this.api */
    uVar2 = Call2(uVar3,uVar4,uVar2);
    return uVar2;
  }
  uVar2 = GetById(uVar4,s_failCount);
  uVar2 = Inc(uVar2);
  PutById(uVar4,uVar2,s_failCount);
  uVar2 = NewObject();
  uVar4 = false();
  PutNewOwnById(uVar2,uVar4,s_ok);
  PutNewOwnById(uVar2,uVar3,s_reason);
  return uVar2;
}



/* Hermes #10  render
   size=30B  calls=0  closures=0
   strings: "로그인"
   assigned as: .render */

undefined8 F10_render(void)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = NewObject();
  uVar2 = String(s__ub85c_uadf8_uc778);
  PutNewOwnById(uVar1,uVar2,s_title);
  uVar2 = LoadThisNS();
  uVar2 = GetById(uVar2,s_failCount);
  uVar2 = GreaterEq(uVar2,5);
  PutNewOwnById(uVar1,uVar2,s_locked);
  return uVar1;
}



/* Hermes #11  exists
   size=4B  calls=0  closures=0
   assigned as: .exists */

undefined8 F11_exists(void)

{
  undefined8 uVar1;
  
  uVar1 = false();
  return uVar1;
}


