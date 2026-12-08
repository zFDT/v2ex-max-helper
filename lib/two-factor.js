'use strict';

// V2EX 两步验证（2FA）自动通过。
//
// 背景：V2EX 开启两步验证后，会话每两周需要重新输入一次 6 位验证码；
// 未验证时除 /settings 外的页面都会 302 到 /2fa，只看日志很容易被误判成
// 「Cookie 失效」。本模块在认证探针之前把这道闸门过一次，让每天自动化的
// reader / checkin 不需要人工介入。
//
// 安全约束：
//   - 密钥只从环境变量 V2EX_TOTP 或 600 权限文件读取，从不写日志、不回显；
//   - 未配置密钥时行为与改动前一致（调用方仍会看到 two_factor_required）；
//   - 验证失败最多再试一个时间窗口，避免把账号打成错误次数限制。

const fs = require('fs');
const https = require('https');
const config = require('./config');
const profileAuth = require('./profile-auth');
const totp = require('./totp');

const V2EX_ORIGIN = 'https://www.v2ex.com';
const DEFAULT_TIMEOUT_MS = 15000;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_REDIRECTS = 3;
const DEFAULT_USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const DEFAULT_ACCEPT_LANGUAGE = 'zh-CN,zh;q=0.9,en;q=0.8';

function readTotpSecret(cfg, options = {}) {
  const fromEnv = totp.normalizeSecret(process.env.V2EX_TOTP);
  if (fromEnv) return { value: fromEnv, source: 'env' };
  const file = options.totpFile || (cfg && cfg.totpFile) || '';
  if (!file) return { value: null, source: 'missing' };
  try {
    if (!fs.existsSync(file)) return { value: null, source: 'missing' };
    const value = totp.normalizeSecret(fs.readFileSync(file, 'utf8'));
    return value ? { value, source: 'file' } : { value: null, source: 'missing' };
  } catch (_) {
    return { value: null, source: 'missing' };
  }
}

function cookieToMap(cookie) {
  const map = new Map();
  for (const part of String(cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index <= 0) continue;
    map.set(part.slice(0, index).trim(), part.slice(index + 1).trim());
  }
  return map;
}

function serializeCookies(map) {
  return Array.from(map.entries()).map(([name, value]) => `${name}=${value}`).join('; ');
}

// 扁平 Cookie 文件表达不了 Path/Domain 作用域，只接受根路径、v2ex.com 域的条目。
function mergeSetCookies(map, setCookies) {
  let changed = false;
  for (const raw of [].concat(setCookies || [])) {
    const text = String(raw);
    const attrs = text.split(';').slice(1).join(';');
    const domain = (attrs.match(/(?:^|;)\s*Domain=([^;]+)/i) || [])[1];
    const attrPath = (attrs.match(/(?:^|;)\s*Path=([^;]+)/i) || [])[1];
    if (domain && !/(^|\.)v2ex\.com$/i.test(domain.trim())) continue;
    if (attrPath && attrPath.trim() !== '/') continue;

    const first = text.split(';')[0];
    const index = first.indexOf('=');
    if (index <= 0) continue;
    const name = first.slice(0, index).trim();
    const value = first.slice(index + 1).trim();
    if (!name) continue;

    const expires = (attrs.match(/(?:^|;)\s*Expires=([^;]+)/i) || [])[1];
    const expiresAt = expires ? Date.parse(expires) : NaN;
    const removed = value === '' || /^deleted$/i.test(value) ||
      /(?:^|;)\s*Max-Age=0(?:;|$)/i.test(text) ||
      (Number.isFinite(expiresAt) && expiresAt <= Date.now());
    if (removed) {
      if (map.delete(name)) changed = true;
      continue;
    }
    if (map.get(name) !== value) {
      map.set(name, value);
      changed = true;
    }
  }
  return changed;
}

function defaultRequest(target, options = {}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(target, V2EX_ORIGIN);
    } catch (e) {
      reject(e);
      return;
    }
    if (parsed.origin !== V2EX_ORIGIN || parsed.protocol !== 'https:') {
      reject(new Error('两步验证请求拒绝非 V2EX HTTPS 目标'));
      return;
    }
    const headers = {
      'User-Agent': options.userAgent || DEFAULT_USER_AGENT,
      'Accept-Language': options.acceptLanguage || DEFAULT_ACCEPT_LANGUAGE,
      Accept: 'text/html,application/xhtml+xml',
      Referer: `${V2EX_ORIGIN}/2fa`,
      Cookie: options.cookie || '',
    };
    if (options.body) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      headers['Content-Length'] = Buffer.byteLength(options.body);
    }
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      if (error) reject(error);
      else resolve(value);
    };
    const req = https.request({
      protocol: 'https:',
      hostname: parsed.hostname,
      port: parsed.port || 443,
      path: `${parsed.pathname}${parsed.search}`,
      method: options.method || 'GET',
      headers,
    }, (res) => {
      let body = '';
      let received = 0;
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        received += Buffer.byteLength(chunk);
        if (received > MAX_BODY_BYTES) {
          req.destroy(new Error('两步验证响应过大'));
          return;
        }
        body += chunk;
      });
      res.on('aborted', () => finish(new Error('两步验证响应被中断')));
      res.on('error', finish);
      res.on('end', () => finish(null, {
        statusCode: res.statusCode || 0,
        headers: res.headers || {},
        setCookie: res.headers['set-cookie'] || [],
        location: res.headers.location || '',
        body,
        finalUrl: parsed.toString(),
      }));
    });
    req.on('error', finish);
    req.setTimeout(options.timeoutMs || DEFAULT_TIMEOUT_MS, () => req.destroy(new Error('两步验证请求超时')));
    if (options.body) req.write(options.body);
    req.end();
  });
}

// 跟随重定向并累积每一跳的 Set-Cookie（V2EX 的 A2O 就是在 POST 的 302 里下发的）。
async function requestPage(request, target, options = {}, jar) {
  let currentTarget = target;
  let method = options.method || 'GET';
  let body = options.body || '';
  let last = null;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    last = await request(currentTarget, { ...options, method, body, cookie: serializeCookies(jar) });
    mergeSetCookies(jar, last.setCookie);
    if (![301, 302, 303, 307, 308].includes(last.statusCode) || !last.location) return last;
    let next;
    try {
      next = new URL(last.location, currentTarget);
    } catch (_) {
      return last;
    }
    if (next.origin !== V2EX_ORIGIN) return last;
    currentTarget = next.toString();
    // 303 之后统一改 GET，避免把验证码表单重复 POST 到别的路径。
    if (last.statusCode === 303 || last.statusCode === 302 || last.statusCode === 301) {
      method = 'GET';
      body = '';
    }
  }
  return last;
}

function parseOnceToken(body) {
  const html = String(body || '');
  const patterns = [
    /<input[^>]*name=["']once["'][^>]*value=["'](\d+)["']/i,
    /<input[^>]*value=["'](\d+)["'][^>]*name=["']once["']/i,
  ];
  for (const re of patterns) {
    const match = re.exec(html);
    if (match) return match[1];
  }
  return '';
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// 返回结构：
//   { required:false }                                   —— 会话本来就已通过 2FA
//   { required:true, solved:true, cookie }                —— 自动通过，cookie 是新的完整串
//   { required:true, solved:false, reason, message }     —— 没通过（未配置密钥/验证码被拒/网络异常）
async function solveIfRequired(cfg, cookie, options = {}) {
  const request = options.request || defaultRequest;
  const jar = cookieToMap(cookie);
  if (!cookie) return { required: false, solved: false, reason: 'no_cookie', message: '没有可用的 Cookie' };

  let gate;
  try {
    gate = await requestPage(request, `${V2EX_ORIGIN}/2fa`, { ...options }, jar);
  } catch (e) {
    return { required: false, solved: false, reason: 'network', message: `无法访问 /2fa: ${e.message}`, cookie: serializeCookies(jar) };
  }

  const gatePage = {
    statusCode: gate.statusCode,
    body: gate.body,
    finalUrl: gate.finalUrl,
  };
  if (!profileAuth.isTwoFactorPage(gatePage)) {
    return { required: false, solved: false, cookie: serializeCookies(jar) };
  }

  const secret = readTotpSecret(cfg, options);
  if (!secret.value) {
    return {
      required: true,
      solved: false,
      reason: 'totp_missing',
      message: '会话需要两步验证码，但未配置 TOTP 密钥（V2EX_TOTP 或 ~/.v2ex_totp）',
      cookie: serializeCookies(jar),
    };
  }

  let lastReason = 'code_rejected';
  let lastMessage = '两步验证码被拒绝';
  const nowMs = () => (Number.isFinite(options.nowMs) ? options.nowMs : Date.now());
  // 最多两个窗口：当前窗口 + 上一个窗口（容忍本机与 V2EX 的时钟偏差）。
  for (let attempt = 0; attempt < 2; attempt++) {
    const once = parseOnceToken(gate.body);
    if (!once) {
      return {
        required: true,
        solved: false,
        reason: 'once_missing',
        message: '/2fa 页未找到 once 令牌，页面结构可能已变化',
        cookie: serializeCookies(jar),
      };
    }

    const generated = totp.generateAt(secret.value, Math.floor(nowMs() / 1000) - attempt * 30);
    if (generated.secondsRemaining < 4) {
      // 逼近窗口末尾时先等下一个窗口，避免生成后到不了服务端就失效。
      await sleep((generated.secondsRemaining + 1) * 1000);
      gate = await requestPage(request, `${V2EX_ORIGIN}/2fa`, { ...options }, jar);
      continue;
    }

    const post = await requestPage(request, `${V2EX_ORIGIN}/2fa`, {
      ...options,
      method: 'POST',
      body: `code=${encodeURIComponent(generated.code)}&once=${encodeURIComponent(once)}`,
    }, jar);

    if (post.statusCode >= 500) {
      lastReason = 'server_error';
      lastMessage = `/2fa 返回 HTTP ${post.statusCode}`;
    } else if (profileAuth.isTwoFactorPage({ statusCode: post.statusCode, body: post.body, finalUrl: post.finalUrl })) {
      lastReason = 'code_rejected';
      lastMessage = '两步验证码被拒绝（验证码可能已过期或密钥不匹配）';
      gate = await requestPage(request, `${V2EX_ORIGIN}/2fa`, { ...options }, jar);
      continue;
    } else {
      // 离开 /2fa 只说明提交被接受，再用真实业务页确认一次。
      const probe = await requestPage(request, `${V2EX_ORIGIN}/balance`, { ...options }, jar);
      if (probe.statusCode === 200) {
        return { required: true, solved: true, cookie: serializeCookies(jar) };
      }
      lastReason = 'verify_failed';
      lastMessage = `通过 /2fa 后仍无法打开 /balance (HTTP ${probe.statusCode})`;
      gate = await requestPage(request, `${V2EX_ORIGIN}/2fa`, { ...options }, jar);
    }
  }

  return {
    required: true,
    solved: false,
    reason: lastReason,
    message: lastMessage,
    cookie: serializeCookies(jar),
  };
}

module.exports = {
  DEFAULT_USER_AGENT,
  cookieToMap,
  mergeSetCookies,
  parseOnceToken,
  readTotpSecret,
  serializeCookies,
  solveIfRequired,
};
