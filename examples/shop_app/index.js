// 시작 모듈. 화면 대신 버튼을 누른 것처럼 차례로 부른다.
import {login} from './src/session';
import {transfer} from './src/transfer';
import {checkDevice} from './src/deviceGuard';

export async function start(userId, pin, to, amount) {
  if (!(await checkDevice())) {
    return 'BLOCKED';
  }
  await login(userId, pin);
  return transfer(to, amount);
}

globalThis.startDemo = start;
