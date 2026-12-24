import {api} from './apiClient';

export async function login(userId, pin) {
  const result = await api.post('/auth/login', {userId, pin});
  api.setToken(result.token);
  return result;
}
