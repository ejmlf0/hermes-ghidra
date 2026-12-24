// npm install && npm run build  ->  dist/shop.apk (안에 assets/index.android.bundle)
// 기기에 설치하는 앱이 아니라, 번들을 실제 앱과 같은 자리에 넣은 zip 이다.
const {execFileSync} = require('child_process');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

process.env.NODE_ENV = 'production';
process.chdir(__dirname);

const HERMESC = {linux: 'linux64-bin/hermesc', darwin: 'osx-bin/hermesc', win32: 'win64-bin/hermesc.exe'};

// 파일 하나짜리 zip. 압축 프로그램이 없어도 되게 직접 쓴다.
function zipOne(name, data) {
  const packed = zlib.deflateRawSync(data);
  const n = Buffer.from(name);
  const common = Buffer.alloc(26);
  common.writeUInt16LE(20, 0);
  common.writeUInt16LE(8, 4);
  common.writeUInt16LE(0x21, 8); // 1980-01-01
  common.writeUInt32LE(zlib.crc32(data), 10);
  common.writeUInt32LE(packed.length, 14);
  common.writeUInt32LE(data.length, 18);
  common.writeUInt16LE(n.length, 22);
  const local = Buffer.concat([Buffer.from('PK\x03\x04'), common, n, packed]);
  const central = Buffer.concat([Buffer.from('PK\x01\x02\x14\x00'), common, Buffer.alloc(14), n]);
  const end = Buffer.alloc(22);
  end.write('PK\x05\x06', 'latin1');
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, central, end]);
}

async function main() {
  const Metro = require('metro');
  const {getDefaultConfig} = require('@react-native/metro-config');
  fs.mkdirSync('dist', {recursive: true});
  await Metro.runBuild(getDefaultConfig(__dirname), {
    entry: 'index.js', platform: 'android', dev: false, minify: true, out: 'dist/index.js',
  });
  const sdk = path.join(path.dirname(require.resolve('react-native/package.json')), 'sdks/hermesc');
  execFileSync(path.join(sdk, HERMESC[process.platform]),
    ['-O', '-w', '-emit-binary', '-out', 'dist/index.android.bundle', 'dist/index.js'], {stdio: 'inherit'});
  fs.writeFileSync('dist/shop.apk', zipOne('assets/index.android.bundle', fs.readFileSync('dist/index.android.bundle')));
  console.log('dist/shop.apk');
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
