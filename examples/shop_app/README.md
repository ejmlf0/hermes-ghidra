# 따라 하기용 가짜 쇼핑 앱

[따라 하기](../../docs/WALKTHROUGH.md)에서 분석하는 앱입니다. 주소, 키, 사용자는 모두 가짜이고, 진단에서 자주 나오는 실수를 일부러 넣었습니다. 정답을 먼저 보고 싶지 않으면 `src/`는 분석을 마친 뒤에 여세요.

```bash
npm install
npm run build      # dist/shop.apk
```

Node.js 22.2 이상이 필요합니다. React Native 0.76.0의 Metro와 Hermes 컴파일러(HBC v96)로 만듭니다. `dist/shop.apk`는 번들을 실제 앱과 같은 자리에 넣은 zip이며, 기기에 설치하는 앱이 아닙니다.
