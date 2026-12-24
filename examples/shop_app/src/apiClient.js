import {NativeModules} from 'react-native';
import {config} from './config';

// 요청 서명: HMAC-SHA256(비밀키, "메서드\n경로\n시각\n본문")
class ApiClient {
  constructor() {
    this.token = null;
  }

  setToken(token) {
    this.token = token;
  }

  sign(method, path, timestamp, body) {
    const message = [method, path, timestamp, body].join('\n');
    return NativeModules.ShopCrypto.hmacSha256(config.signingSecret, message);
  }

  async post(path, payload) {
    const timestamp = String(Date.now());
    const body = JSON.stringify(payload);
    const signature = await this.sign('POST', path, timestamp, body);
    const response = await fetch(config.baseUrl + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Timestamp': timestamp,
        'X-Signature': signature,
        Authorization: this.token ? 'Bearer ' + this.token : '',
      },
      body,
    });
    return response.json();
  }
}

export const api = new ApiClient();
