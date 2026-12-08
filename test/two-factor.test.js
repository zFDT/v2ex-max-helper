'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const twoFactor = require('../lib/two-factor');
const totp = require('../lib/totp');

const SECRET_HEX = 'bd4e148202a545342ede';
const NOW_MS = 1796749020000; // 1796749020 % 30 = 20，窗口还剩 10s

// 按 "METHOD path" 路由的假服务端，行为与 lib/two-factor 的 request 契约一致。
function fakeServer(routes) {
  const calls = [];
  const request = async (target, options = {}) => {
    const { pathname } = new URL(target);
    const method = options.method || 'GET';
    calls.push({ method, pathname, body: options.body || '', cookie: options.cookie || '' });
    const route = routes[`${method} ${pathname}`] || routes[pathname];
    if (!route) throw new Error(`unexpected ${method} ${pathname}`);
    const value = typeof route === 'function' ? route(options) : route;
    return {
      statusCode: value.statusCode || 200,
      headers: value.headers || {},
      setCookie: value.setCookie || [],
      location: value.location || '',
      body: value.body || '',
      finalUrl: target,
    };
  };
  return { request, calls };
}

function withSecretEnv(fn) {
  return async () => {
    const previous = process.env.V2EX_TOTP;
    process.env.V2EX_TOTP = SECRET_HEX;
    try { await fn(); } finally {
      if (previous === undefined) delete process.env.V2EX_TOTP;
      else process.env.V2EX_TOTP = previous;
    }
  };
}

const COOKIE = 'A2=abc; PB3_SESSION=def';
const HOME = '<a href="/member/a451697920" class="top">a</a><a href="/notifications">n</a>';
const GATE_BODY = '<title>V2EX › 两步验证登录</title><form method="post" action="/2fa">' +
  '<input type="number" name="code"><input type="hidden" value="67662" name="once" /></form>';

test('solveIfRequired 在会话已通过 2FA 时直接返回 not required', async () => {
  const server = fakeServer({
    'GET /2fa': { statusCode: 302, location: '/' },
    'GET /': { statusCode: 200, body: HOME },
  });
  const result = await twoFactor.solveIfRequired({ totpFile: '' }, COOKIE, { request: server.request });
  assert.equal(result.required, false);
  assert.equal(result.solved, false);
  assert.equal(result.cookie, COOKIE);
  // 只应发生一次 /2fa 探测 + 一次重定向跟随
  assert.equal(server.calls.filter(c => c.pathname === '/2fa').length, 1);
});

test('solveIfRequired 用 TOTP 自动过闸并回收新的 A2O', withSecretEnv(async () => {
  const server = fakeServer({
    'GET /2fa': { statusCode: 200, body: GATE_BODY },
    'POST /2fa': {
      statusCode: 302,
      location: '/',
      setCookie: [
        'A2O="2|1:0|10:1796749485|3:A2O|88:x==|y"; Path=/; HttpOnly',
        '__cf_bm=zzz; Path=/; Domain=.v2ex.com',
      ],
    },
    'GET /': { statusCode: 200, body: HOME },
    'GET /balance': { statusCode: 200, body: '<div class="balance_area bigger">ok</div>' },
  });

  const result = await twoFactor.solveIfRequired({ totpFile: '' }, COOKIE, {
    request: server.request,
    nowMs: NOW_MS,
  });

  assert.equal(result.required, true);
  assert.equal(result.solved, true, result.message);
  assert.match(result.cookie, /A2O="/);
  assert.match(result.cookie, /A2=abc/);
  assert.match(result.cookie, /PB3_SESSION=def/);

  const post = server.calls.find(c => c.method === 'POST');
  assert.match(post.body, /code=\d{6}/);
  assert.match(post.body, /once=67662/);
  // 真实验证码应与同一时刻生成的 TOTP 一致
  const expected = totp.generateAt(SECRET_HEX, Math.floor(NOW_MS / 1000)).code;
  assert.match(post.body, new RegExp(`code=${expected}`));
}));

test('solveIfRequired 在未配置密钥时保留 two_factor_required 而不报网络错误', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'v2ex-2fa-test-'));
  const previous = process.env.V2EX_TOTP;
  delete process.env.V2EX_TOTP;
  try {
    const server = fakeServer({ 'GET /2fa': { statusCode: 200, body: GATE_BODY } });
    const result = await twoFactor.solveIfRequired(
      { totpFile: path.join(dir, 'missing') },
      COOKIE,
      { request: server.request, nowMs: NOW_MS }
    );
    assert.equal(result.required, true);
    assert.equal(result.solved, false);
    assert.equal(result.reason, 'totp_missing');
    assert.match(result.message, /V2EX_TOTP/);
    // 没有密钥时不应尝试提交验证码
    assert.equal(server.calls.filter(c => c.method === 'POST').length, 0);
  } finally {
    if (previous !== undefined) process.env.V2EX_TOTP = previous;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('solveIfRequired 验证码被拒时最多重试一个窗口后放弃', withSecretEnv(async () => {
  let posts = 0;
  const server = fakeServer({
    'GET /2fa': { statusCode: 200, body: GATE_BODY },
    'POST /2fa': () => {
      posts += 1;
      return { statusCode: 200, body: GATE_BODY };
    },
  });

  const result = await twoFactor.solveIfRequired({ totpFile: '' }, COOKIE, {
    request: server.request,
    nowMs: NOW_MS,
  });

  assert.equal(result.required, true);
  assert.equal(result.solved, false);
  assert.equal(result.reason, 'code_rejected');
  assert.equal(posts, 2);
}));

test('solveIfRequired 对 /2fa 网络异常不抛错', async () => {
  const result = await twoFactor.solveIfRequired({ totpFile: '' }, COOKIE, {
    request: async () => { throw new Error('ECONNRESET'); },
  });
  assert.equal(result.required, false);
  assert.equal(result.solved, false);
  assert.equal(result.reason, 'network');
});

test('parseOnceToken 兼容 attribute 顺序', () => {
  assert.equal(twoFactor.parseOnceToken('<input name="once" value="123" />'), '123');
  assert.equal(twoFactor.parseOnceToken('<input value="456" name="once" />'), '456');
  assert.equal(twoFactor.parseOnceToken('<input name="code" value="1" />'), '');
});

test('mergeSetCookies 忽略非根路径与第三方域', () => {
  const map = twoFactor.cookieToMap('A2=old; KEEP=1');
  const changed = twoFactor.mergeSetCookies(map, [
    'A2=new; Path=/; HttpOnly',
    'TRACK=1; Path=/foo',
    'FOREIGN=1; Path=/; Domain=.example.com',
    'KEEP=; Max-Age=0; Path=/',
  ]);
  assert.equal(changed, true);
  const serialized = twoFactor.serializeCookies(map);
  assert.match(serialized, /A2=new/);
  assert.doesNotMatch(serialized, /TRACK/);
  assert.doesNotMatch(serialized, /FOREIGN/);
  assert.doesNotMatch(serialized, /KEEP/);
});
