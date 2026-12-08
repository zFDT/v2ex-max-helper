'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const totp = require('../lib/totp');

// RFC 6238 附录 B 的 SHA1 测试向量（密钥为 ASCII "12345678901234567890"）。
const RFC_KEY = Buffer.from('12345678901234567890', 'ascii');
const RFC_VECTORS = [
  [59, '94287082'],
  [1111111109, '07081804'],
  [1111111111, '14050471'],
  [1234567890, '89005924'],
  [2000000000, '69279037'],
  [20000000000, '65353130'],
];

test('generateAt 与 RFC 6238 SHA1 向量一致', () => {
  for (const [seconds, expected] of RFC_VECTORS) {
    assert.equal(totp.generateAt(RFC_KEY, seconds, { digits: 8 }).code, expected, `T=${seconds}`);
  }
});

test('generateAt 默认 6 位并按 30 秒窗口切换', () => {
  const now = 1796749000; // 1796749000 % 30 = 10，本窗口到 1796749019 结束
  const first = totp.generateAt(RFC_KEY, now);
  assert.match(first.code, /^\d{6}$/);
  assert.equal(first.secondsRemaining, 20);
  assert.equal(totp.generateAt(RFC_KEY, now + 19).code, first.code);
  assert.notEqual(totp.generateAt(RFC_KEY, now + 20).code, first.code);
});

test('normalizeSecret 同时接受 hex 与 base32', () => {
  const hex = 'bd4e148202a545342ede';
  const fromHex = totp.normalizeSecret(hex);
  assert.equal(fromHex.toString('hex'), hex);

  const base32 = 'XVHBJAQCUVCTILW6'; // 同一串字节的 base32 写法
  const fromBase32 = totp.normalizeSecret(base32);
  assert.equal(fromBase32.toString('hex'), hex);

  // 带 = 填充、带空格、大小写混写都应归一
  assert.equal(totp.normalizeSecret(' xvhb jaqcuvctilw6==== ').toString('hex'), hex);
});

test('normalizeSecret 对非法密钥返回 null', () => {
  assert.equal(totp.normalizeSecret(''), null);
  assert.equal(totp.normalizeSecret('short'), null);
  assert.equal(totp.normalizeSecret('not-a-valid-secret!!'), null);
  // 纯 hex 但长度不足 16 视为非法
  assert.equal(totp.normalizeSecret('bd4e1482'), null);
});

test('candidateCodes 覆盖前后各一个窗口', () => {
  const codes = totp.candidateCodes(RFC_KEY, { nowSeconds: 1796749000, digits: 6 });
  assert.equal(codes.length, 3);
  assert.equal(codes[0].code, totp.generateAt(RFC_KEY, 1796749000).code);
  assert.equal(codes[1].code, totp.generateAt(RFC_KEY, 1796749000 - 30).code);
  assert.equal(codes[2].code, totp.generateAt(RFC_KEY, 1796749000 + 30).code);
  assert.notEqual(codes[0].code, codes[1].code);
});
