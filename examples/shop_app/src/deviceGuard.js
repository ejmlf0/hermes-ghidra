import {NativeModules} from 'react-native';

const ROOT_PATHS = ['/system/xbin/su', '/sbin/su', '/data/adb/magisk'];

export async function isRooted() {
  for (const path of ROOT_PATHS) {
    if (await NativeModules.FileCheck.exists(path)) {
      return true;
    }
  }
  return false;
}

export async function checkDevice() {
  return !(await isRooted());
}
