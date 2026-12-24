import {api} from './apiClient';

const DAILY_LIMIT = 1000000;

export function validateAmount(amount) {
  if (amount <= 0) {
    return 'AMOUNT_INVALID';
  }
  if (amount > DAILY_LIMIT) {
    return 'LIMIT_EXCEEDED';
  }
  return 'OK';
}

// 한도 검사가 앱에만 있다. 서버도 검사하는지는 요청을 보내 확인해야 한다.
export async function transfer(to, amount) {
  const verdict = validateAmount(amount);
  if (verdict !== 'OK') {
    return verdict;
  }
  return api.post('/transfer', {to, amount});
}
