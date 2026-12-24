// 진단에서 자주 나오는 실수를 일부러 넣었다. 주소와 키는 모두 가짜다 (example.com 은 예시용 도메인).
export const config = {
  baseUrl: 'https://api.shop.example.com/v1',
  stagingUrl: 'http://staging.shop.example.com:8080',
  signingSecret: 'DEMO-SIGNING-SECRET-NOT-REAL-0001',
  pins: ['sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='],
};
