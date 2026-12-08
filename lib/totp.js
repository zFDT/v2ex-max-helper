'use strict';

// V2EX 两步验证（TOTP / RFC 6238）本地验证码生成。
//
// 只负责「从密钥算验证码」这一件事：
//   - 密钥读取与落盘策略在 lib/two-factor.js；
//   - 本模块不写日志、不回显密钥，避免验证码/密钥进入 journal。
// 默认参数与 V2EX 实际下发的一致：SHA1 / 6 位 / 30 秒。

const crypto = require('crypto');

const DEFAULT_DIGITS = 6;
const DEFAULT_PERIOD = 30;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32(text) {
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of text) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) throw new Error('TOTP 密钥不是合法的 base32');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

// 支持三种常见写法：hex（V2EX 导出常见）、base32（标准 otpauth）、base32 带 = 填充。
// 传入非法内容时返回 null，调用方按「未配置」处理，不要抛出到主流程。
function normalizeSecret(input) {
  const text = String(input || '').replace(/\s+/g, '').trim();
  if (!text) return null;
  if (/^[0-9a-fA-F]+$/.test(text) && text.length % 2 === 0 && text.length >= 16) {
    return Buffer.from(text, 'hex');
  }
  const base32 = text.replace(/=+$/, '').toUpperCase();
  if (base32.length < 16 || !/^[A-Z2-7]+$/.test(base32)) return null;
  try {
    const bytes = decodeBase32(base32);
    return bytes.length >= 10 ? bytes : null;
  } catch (_) {
    return null;
  }
}

function hotp(key, counter, digits) {
  const buffer = Buffer.alloc(8);
  buffer.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buffer.writeUInt32BE(counter >>> 0, 4);
  const digest = crypto.createHmac('sha1', key).update(buffer).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code = ((digest[offset] & 0x7f) << 24 |
    digest[offset + 1] << 16 |
    digest[offset + 2] << 8 |
    digest[offset + 3]) % 10 ** digits;
  return String(code).padStart(digits, '0');
}

function generateAt(secret, epochSeconds, options = {}) {
  const key = Buffer.isBuffer(secret) ? secret : normalizeSecret(secret);
  if (!key) throw new Error('TOTP 密钥无效');
  const digits = options.digits || DEFAULT_DIGITS;
  const period = options.period || DEFAULT_PERIOD;
  const counter = Math.floor(epochSeconds / period);
  return {
    code: hotp(key, counter, digits),
    // 当前窗口还剩多少秒，调用方据此决定是否等下一个窗口再发请求。
    secondsRemaining: period - (epochSeconds % period),
  };
}

function generateCode(secret, options = {}) {
  const nowSeconds = Number.isFinite(options.nowSeconds)
    ? options.nowSeconds
    : Math.floor((options.nowMs || Date.now()) / 1000);
  return generateAt(secret, nowSeconds, options).code;
}

// 校验用：同时给出当前窗口与相邻窗口，服务端允许 ±1 个窗口时也能对上。
function candidateCodes(secret, options = {}) {
  const nowSeconds = Number.isFinite(options.nowSeconds)
    ? options.nowSeconds
    : Math.floor((options.nowMs || Date.now()) / 1000);
  const period = options.period || DEFAULT_PERIOD;
  return [
    generateAt(secret, nowSeconds, options),
    generateAt(secret, nowSeconds - period, options),
    generateAt(secret, nowSeconds + period, options),
  ];
}

module.exports = {
  DEFAULT_DIGITS,
  DEFAULT_PERIOD,
  candidateCodes,
  generateAt,
  generateCode,
  hotp,
  normalizeSecret,
};
