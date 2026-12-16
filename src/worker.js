// qaqfl-notes — a personal, password-protected notes site (Apple Notes style).
// Runtime: Cloudflare Worker. Storage: one KV namespace bound as NOTES.
// Secrets (Worker secrets, never in code): SESSION_SECRET, SETUP_CODE.
// The access password is set by the owner on first visit (setup code required)
// and stored only as a PBKDF2 hash in KV.

const DATA_KEY = "data:v1";
const PASS_KEY = "config:password";
const SETTINGS_KEY = "config:settings";
const BG_IMAGE_KEY = "config:bgimage";
const SESSION_DAYS = 30;
const MAX_BODY = 200000;
const MAX_TITLE = 200;
const MAX_NAME = 60;
const MAX_NOTES = 2000;
const MAX_NOTEBOOKS = 200;

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64url(bytes) {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64url(str) {
  return unb64(str.replace(/-/g, "+").replace(/_/g, "/"));
}
function timingSafeEqual(a, b) {
  const ba = typeof a === "string" ? enc.encode(a) : a;
  const bb = typeof b === "string" ? enc.encode(b) : b;
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}
async function sha256(str) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}
async function hashPassword(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    key,
    256
  );
  return new Uint8Array(bits);
}
async function makePasswordRecord(password, version) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  // Cloudflare Workers caps PBKDF2 iterations at 100000.
  const iterations = 100000;
  const hash = await hashPassword(password, salt, iterations);
  return { salt: b64(salt), hash: b64(hash), iterations, version };
}
async function verifyPassword(password, record) {
  const hash = await hashPassword(password, unb64(record.salt), record.iterations);
  return timingSafeEqual(hash, unb64(record.hash));
}

async function signSession(env, version, userId = "owner") {
  const exp = Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400;
  const payload = exp + "." + version + "." + userId;
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(payload)));
  return b64url(enc.encode(payload)) + "." + b64url(sig);
}
async function verifySession(env, token, currentVersion) {
  if (!token || !env.SESSION_SECRET) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  let payload;
  try {
    payload = dec.decode(unb64url(parts[0]));
  } catch {
    return false;
  }
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]
  );
  let ok = false;
  try {
    ok = await crypto.subtle.verify("HMAC", key, unb64url(parts[1]), enc.encode(payload));
  } catch {
    return false;
  }
  if (!ok) return false;
  const [expStr, versionStr, userId] = payload.split(".");
  if (Number(expStr) < Math.floor(Date.now() / 1000)) return false;
  if (currentVersion != null && Number(versionStr) !== currentVersion) return false;
  return { version: Number(versionStr), userId: userId || "owner" };
}
function sessionCookie(token) {
  return (
    "session=" + token +
    "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + SESSION_DAYS * 86400
  );
}
function clearCookie() {
  return "session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
}
function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0 && part.slice(0, idx).trim() === name) return part.slice(idx + 1).trim();
  }
  return null;
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...extraHeaders,
    },
  });
}
function err(message, status = 400) {
  return json({ error: message }, status);
}

async function loadData(env, key = DATA_KEY) {
  const raw = await env.NOTES.get(key);
  if (raw) {
    try {
      const data = JSON.parse(raw);
      if (data && Array.isArray(data.notebooks) && Array.isArray(data.notes)) return data;
    } catch { /* fall through to seed */ }
  }
  return null;
}
function seedData() {
  const now = new Date().toISOString();
  const defaultId = "default";
  return {
    rev: 1,
    notebooks: [
      { id: defaultId, name: "备忘录", createdAt: now },
      { id: crypto.randomUUID(), name: "学习", createdAt: now },
    ],
    notes: [
      {
        id: crypto.randomUUID(),
        notebookId: defaultId,
        title: "欢迎使用你的备忘录",
        body: [
          "这是一个只属于你的备忘录，支持 **Markdown** 和 **LaTeX**，编辑会自动保存并同步到其他设备。",
          "",
          "## Markdown 示例",
          "",
          "- [x] 新建记事本",
          "- [ ] 写下第一篇笔记",
          "- 支持表格、引用、代码块、任务列表",
          "",
          "> 生活从未失去色彩，只是我们忘记了如何看见它。",
          "",
          "## LaTeX 示例",
          "",
          "行内公式：$E = mc^2$，以及 $\\int_0^1 x^2 \\, dx = \\frac{1}{3}$。",
          "",
          "独立公式：",
          "",
          "$$",
          "x = \\frac{-b \\pm \\sqrt{b^2 - 4ac}}{2a}",
          "$$",
          "",
          "## 洛谷扩展语法",
          "",
          "::::info[折叠框示例]{open}",
          "",
          "折叠框支持 info / success / warning / error，标题里也能写公式 $\\sum_{i=1}^n i$。",
          "",
          "::::",
          "",
          ":::align{center}",
          "",
          "居中排版",
          "",
          ":::",
          "",
          ":::epigraph[——佚名]",
          "",
          "引言示例。",
          "",
          ":::",
          "",
          "| 测试点 | $n \\le$ | 特殊性质 |",
          "| :-: | :-: | :-: |",
          "| $1, 2$ | $6$ | C |",
          "| $3 \\sim 5$ | $10^3$ | ^ |",
          "",
          "```cpp line-numbers lines=2-3",
          "#include <bits/stdc++.h>",
          "using namespace std;",
          "int main() { cout << \"hello\"; }",
          "```",
        ].join("\n"),
        pinned: true,
        createdAt: now,
        updatedAt: now,
        deletedAt: null,
      },
    ],
  };
}
async function saveData(env, data, key = DATA_KEY) {
  data.rev = (data.rev || 0) + 1;
  await env.NOTES.put(key, JSON.stringify(data));
  return data;
}
function publicState(data) {
  return { rev: data.rev, notebooks: data.notebooks, notes: data.notes };
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}
function cleanString(v, max) {
  if (typeof v !== "string") return null;
  return v.slice(0, max);
}

async function rateLimitCheck(env, request) {
  const ip = request.headers.get("CF-Connecting-IP") || "local";
  const key = "rl:" + b64url(await sha256(ip));
  const raw = await env.NOTES.get(key);
  if (!raw) return { key, count: 0, locked: false };
  try {
    const rec = JSON.parse(raw);
    if (rec.until && rec.until > Date.now()) return { key, count: rec.count, locked: true };
    if (rec.until) return { key, count: 0, locked: false };
    return { key, count: rec.count || 0, locked: false };
  } catch {
    return { key, count: 0, locked: false };
  }
}
async function rateLimitFail(env, key, count) {
  const next = count + 1;
  const rec = { count: next, until: next >= 5 ? Date.now() + 5 * 60 * 1000 : 0 };
  await env.NOTES.put(key, JSON.stringify(rec), { expirationTtl: 3600 });
}
async function rateLimitClear(env, key) {
  await env.NOTES.delete(key);
}


// ---- WebAuthn (passkey) ----
const WA_KEY = "config:webauthn";
async function waLoad(env,key=WA_KEY){ const raw=await env.NOTES.get(key); return raw?JSON.parse(raw):{credentials:[]}; }
async function waSave(env,d,key=WA_KEY){ await env.NOTES.put(key,JSON.stringify(d)); }
async function waChallenge(env,type){
  const c=crypto.getRandomValues(new Uint8Array(32));
  const key="wa:chal:"+b64url(await sha256(b64url(c)));
  await env.NOTES.put(key,JSON.stringify({type,exp:Date.now()+300000}),{expirationTtl:300});
  return b64url(c);
}
async function waConsumeChallenge(env,challenge,type){
  const key="wa:chal:"+b64url(await sha256(String(challenge||"")));
  const raw=await env.NOTES.get(key);
  if(!raw) return false;
  await env.NOTES.delete(key);
  try{ const r=JSON.parse(raw); return r.type===type&&r.exp>Date.now(); }catch{ return false; }
}
function cborDecode(bytes){
  let pos=0;
  function read(n){ let v=0; for(let i=0;i<n;i++) v=v*256+bytes[pos++]; return v; }
  function item(){
    const ib=bytes[pos++], major=ib>>5; let ai=ib&31, len;
    if(ai<24) len=ai; else if(ai===24) len=read(1); else if(ai===25) len=read(2);
    else if(ai===26) len=read(4); else if(ai===27) len=read(8); else throw new Error("cbor");
    if(major===0) return len;
    if(major===1) return -1-len;
    if(major===2){ const v=bytes.slice(pos,pos+len); pos+=len; return v; }
    if(major===3){ const v=dec.decode(bytes.slice(pos,pos+len)); pos+=len; return v; }
    if(major===4){ const a=[]; for(let i=0;i<len;i++) a.push(item()); return a; }
    if(major===5){ const m=new Map(); for(let i=0;i<len;i++){ const k=item(); m.set(k,item()); } return m; }
    if(major===7){ if(ai===20) return false; if(ai===21) return true; if(ai===22) return null; return len; }
    throw new Error("cbor");
  }
  return item();
}
function waParseClientData(b64,expectType,origin){
  let cd; try{ cd=JSON.parse(dec.decode(unb64url(b64))); }catch{ return null; }
  if(cd.type!==expectType||cd.origin!==origin) return null;
  return cd;
}
async function waCheckAuthData(authData,rpId){
  if(authData.length<37) return null;
  const hash=await sha256(rpId);
  if(!timingSafeEqual(authData.slice(0,32),hash)) return null;
  const flags=authData[32];
  if(!(flags&1)) return null;
  const counter=(authData[33]<<24)|(authData[34]<<16)|(authData[35]<<8)|authData[36];
  return {flags,counter:counter>>>0};
}
function derToRaw(sig){
  if(sig[0]!==0x30) return null;
  let pos=2; if(sig[1]&0x80) pos=2+(sig[1]&0x7f);
  const out=new Uint8Array(64);
  for(const off of [0,32]){
    if(sig[pos]!==0x02) return null;
    const len=sig[pos+1]; let v=sig.slice(pos+2,pos+2+len); pos+=2+len;
    while(v.length>32&&v[0]===0) v=v.slice(1);
    if(v.length>32) return null;
    out.set(v,off+32-v.length);
  }
  return out;
}

// ---- Multi-user accounts ----
// The original single password becomes the owner account (data:v1 unchanged).
// Registered users get their own data/settings/passkey keys.
const USERS_KEY = "config:users";
const OWNER_NAME_KEY = "config:owner-name";
const WA_INDEX_KEY = "config:wa-index";
const MAX_USERS = 200;
function validUsername(name) {
  return typeof name === "string" && /^[A-Za-z0-9_\-一-鿿]{2,20}$/.test(name) &&
    !["owner", "admin", "root", "system"].includes(name.toLowerCase());
}
async function loadUsers(env) {
  const raw = await env.NOTES.get(USERS_KEY);
  return raw ? JSON.parse(raw) : { byName: {} };
}
function userCtx(id, username, pass) {
  const own = id === "owner";
  return { id, username: username || "", pass,
    dataKey: own ? DATA_KEY : "data:user:" + id,
    settingsKey: own ? SETTINGS_KEY : "settings:user:" + id,
    bgKey: own ? BG_IMAGE_KEY : "bgimage:user:" + id,
    waKey: own ? WA_KEY : "webauthn:user:" + id };
}
async function resolveUser(env, id, passRecord) {
  if (!id || id === "owner") {
    const name = await env.NOTES.get(OWNER_NAME_KEY);
    return userCtx("owner", name || "", passRecord);
  }
  const raw = await env.NOTES.get("user:" + id);
  if (!raw) return null;
  const rec = JSON.parse(raw);
  return userCtx(id, rec.username, rec.pass);
}
async function findUserByName(env, name, passRecord) {
  const lower = String(name || "").trim().toLowerCase();
  if (!lower) return resolveUser(env, "owner", passRecord);
  const ownerName = await env.NOTES.get(OWNER_NAME_KEY);
  if (ownerName && ownerName.toLowerCase() === lower) return resolveUser(env, "owner", passRecord);
  const users = await loadUsers(env);
  const id = users.byName[lower];
  return id ? resolveUser(env, id, passRecord) : null;
}
async function sessionUser(env, request, passRecord) {
  if ((await env.NOTES.get("config:open")) === "1") {
    const ctx = userCtx("owner", "", passRecord);
    ctx.openMode = true;
    return ctx;
  }
  const sess = await verifySession(env, getCookie(request, "session"), null);
  if (!sess) return null;
  if (sess.userId !== "owner") return null;
  if (sess.version !== (passRecord.version || 1)) return null;
  return userCtx("owner", "", passRecord);
}

async function handleFetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!env.NOTES) return err("存储未绑定（NOTES KV）", 500);

    if (path === "/" || path === "/index.html") {
      return new Response(HTML, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
          "X-Frame-Options": "DENY",
          "Content-Security-Policy":
            "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; " +
            "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; " +
            "font-src 'self' https://cdn.jsdelivr.net data:; img-src 'self' data: blob: https:; " +
            "connect-src 'self'; frame-src https://player.bilibili.com; " +
            "frame-ancestors 'none'; base-uri 'self'",
        },
      });
    }
    if (path === "/favicon.ico") return new Response(null, { status: 204 });
    if (!path.startsWith("/api/")) return err("not found", 404);

    const passRaw = await env.NOTES.get(PASS_KEY);
    const passRecord = passRaw ? JSON.parse(passRaw) : null;

    if (path === "/api/me" && request.method === "GET") {
      const me = passRecord ? await sessionUser(env, request, passRecord) : null;
      const wa = passRecord ? await waLoad(env) : { credentials: [] };
      return json({ authenticated: !!me, needsSetup: !passRecord,
        hasPasskey: wa.credentials.length > 0 });
    }

    if (path === "/api/setup" && request.method === "POST") {
      if (passRecord) return err("已经设置过密码了", 409);
      if (!env.SESSION_SECRET || !env.SETUP_CODE) return err("服务器尚未完成配置", 500);
      const body = await readJson(request);
      if (!body) return err("请求格式不对");
      if (!timingSafeEqual(String(body.setupCode || ""), env.SETUP_CODE)) {
        return err("设置码不对", 403);
      }
      const password = String(body.password || "");
      if (password.length < 8) return err("密码至少 8 位");
      const record = await makePasswordRecord(password, 1);
      await env.NOTES.put(PASS_KEY, JSON.stringify(record));
  
    let data = await loadData(env);
      if (!data) {
        data = seedData();
        await env.NOTES.put(DATA_KEY, JSON.stringify(data));
      }
      const token = await signSession(env, 1);
      return json({ ok: true, state: publicState(data) }, 200, { "Set-Cookie": sessionCookie(token) });
    }

    if (path === "/api/login" && request.method === "POST") {
      if (!passRecord) return err("还没有设置密码", 409);
      if (!env.SESSION_SECRET) return err("服务器尚未完成配置", 500);
      const rl = await rateLimitCheck(env, request);
      if (rl.locked) return err("尝试次数太多，请 5 分钟后再试", 429);
      const body = await readJson(request);
      if (!body) return err("请求格式不对");
      const me = userCtx("owner", "", passRecord);
      const ok = await verifyPassword(String(body.password || ""), passRecord);
      if (!ok) {
        await rateLimitFail(env, rl.key, rl.count);
        return err("密码不对", 401);
      }
      await rateLimitClear(env, rl.key);
      const token = await signSession(env, me.pass.version || 1, me.id);
      const data = (await loadData(env, me.dataKey)) || seedData();
      return json({ ok: true, state: publicState(data), username: me.username,
        isOwner: me.id === "owner" }, 200, { "Set-Cookie": sessionCookie(token) });
    }



    if (path === "/api/webauthn/login/options" && request.method === "POST") {
      if (!passRecord) return err("还没有设置密码", 409);
      const wa = await waLoad(env);
      if (!wa.credentials.length)
        return err("还没有添加通行密钥，先用密码登录后在设置里添加", 404);
      const allow = wa.credentials;
      const challenge = await waChallenge(env, "login");
      return json({ challenge, rpId: url.hostname, timeout: 120000,
        allowCredentials: allow.map(c => ({ type: "public-key", id: c.id })),
        userVerification: "preferred" });
    }
    if (path === "/api/webauthn/login/verify" && request.method === "POST") {
      if (!passRecord || !env.SESSION_SECRET) return err("服务器尚未完成配置", 500);
      const rl = await rateLimitCheck(env, request);
      if (rl.locked) return err("尝试次数太多，请 5 分钟后再试", 429);
      const body = await readJson(request);
      if (!body) return err("请求格式不对");
      const fail = async () => { await rateLimitFail(env, rl.key, rl.count); return err("通行密钥验证失败", 401); };
      const cd = waParseClientData(String(body.clientDataJSON || ""), "webauthn.get", url.origin);
      if (!cd || !(await waConsumeChallenge(env, cd.challenge, "login"))) return fail();
      const me = userCtx("owner", "", passRecord);
      const wa = await waLoad(env, me.waKey);
      const cred = wa.credentials.find(c => c.id === body.id);
      if (!cred) return fail();
      let authData, sig;
      try { authData = unb64url(String(body.authenticatorData || "")); sig = unb64url(String(body.signature || "")); }
      catch { return fail(); }
      const ad = await waCheckAuthData(authData, url.hostname);
      if (!ad) return fail();
      const raw = derToRaw(sig);
      if (!raw) return fail();
      const key = await crypto.subtle.importKey("jwk",
        { kty: "EC", crv: "P-256", x: cred.x, y: cred.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const clientHash = await crypto.subtle.digest("SHA-256", unb64url(String(body.clientDataJSON)));
      const signed = new Uint8Array(authData.length + 32);
      signed.set(authData); signed.set(new Uint8Array(clientHash), authData.length);
      const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, signed);
      if (!ok) return fail();
      cred.counter = ad.counter; cred.lastUsedAt = Date.now();
      await waSave(env, wa, me.waKey);
      await rateLimitClear(env, rl.key);
      const token = await signSession(env, me.pass.version || 1, me.id);
      const data = (await loadData(env, me.dataKey)) || seedData();
      return json({ ok: true, state: publicState(data), username: me.username,
        isOwner: me.id === "owner" }, 200, { "Set-Cookie": sessionCookie(token) });
    }

    if (path === "/api/logout" && request.method === "POST") {
      return json({ ok: true }, 200, { "Set-Cookie": clearCookie() });
    }

    // Everything below requires a valid session.
    if (!passRecord) return err("还没有设置密码", 409);
    const me = await sessionUser(env, request, passRecord);
    if (!me) return err("请先登录", 401);
    if (me.openMode && (path.startsWith("/api/webauthn/") || path === "/api/change-password"))
      return err("密码关闭期间不能修改账号设置", 403);


    if (path === "/api/webauthn/register/options" && request.method === "POST") {
      const wa = await waLoad(env, me.waKey);
      const challenge = await waChallenge(env, "register");
      return json({ challenge, rp: { id: url.hostname, name: "备忘录" },
        user: { id: b64url(enc.encode(me.id)), name: me.username || "owner",
          displayName: me.username || "备忘录" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        timeout: 120000, attestation: "none",
        excludeCredentials: wa.credentials.map(c => ({ type: "public-key", id: c.id })),
        authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" } });
    }
    if (path === "/api/webauthn/register/verify" && request.method === "POST") {
      const body = await readJson(request);
      if (!body) return err("请求格式不对");
      const cd = waParseClientData(String(body.clientDataJSON || ""), "webauthn.create", url.origin);
      if (!cd || !(await waConsumeChallenge(env, cd.challenge, "register")))
        return err("通行密钥验证失败，请重试", 401);
      let att;
      try { att = cborDecode(unb64url(String(body.attestationObject || ""))); } catch { return err("通行密钥数据不对", 400); }
      const authData = att.get("authData");
      if (!authData) return err("通行密钥数据不对", 400);
      const ad = await waCheckAuthData(authData, url.hostname);
      if (!ad || !(ad.flags & 64)) return err("通行密钥验证失败", 401);
      const credIdLen = (authData[53] << 8) | authData[54];
      const credId = b64url(authData.slice(55, 55 + credIdLen));
      let cose;
      try { cose = cborDecode(authData.slice(55 + credIdLen)); } catch { return err("通行密钥数据不对", 400); }
      if (cose.get(3) !== -7 || cose.get(-1) !== 1) return err("不支持的通行密钥类型", 400);
      const wa = await waLoad(env, me.waKey);
      if (!wa.credentials.some(c => c.id === credId)) {
        wa.credentials.push({ id: credId, x: b64url(cose.get(-2)), y: b64url(cose.get(-3)),
          counter: ad.counter, createdAt: Date.now(), lastUsedAt: 0,
          label: String(body.label || "通行密钥").slice(0, 40) });
        await waSave(env, wa, me.waKey);
        const idxRaw = await env.NOTES.get(WA_INDEX_KEY);
        const idx = idxRaw ? JSON.parse(idxRaw) : {};
        idx[credId] = me.id;
        await env.NOTES.put(WA_INDEX_KEY, JSON.stringify(idx));
      }
      return json({ ok: true, credentials: wa.credentials.map(c =>
        ({ id: c.id, label: c.label, createdAt: c.createdAt, lastUsedAt: c.lastUsedAt })) });
    }
    if (path === "/api/webauthn/credentials" && request.method === "GET") {
      const wa = await waLoad(env, me.waKey);
      return json({ credentials: wa.credentials.map(c =>
        ({ id: c.id, label: c.label, createdAt: c.createdAt, lastUsedAt: c.lastUsedAt })) });
    }
    if (path === "/api/webauthn/credentials" && request.method === "DELETE") {
      const body = await readJson(request);
      const wa = await waLoad(env, me.waKey);
      wa.credentials = wa.credentials.filter(c => c.id !== (body && body.id));
      await waSave(env, wa, me.waKey);
      const idxRaw = await env.NOTES.get(WA_INDEX_KEY);
      if (idxRaw && body) {
        const idx = JSON.parse(idxRaw);
        if (idx[body.id] === me.id) { delete idx[body.id];
          await env.NOTES.put(WA_INDEX_KEY, JSON.stringify(idx)); }
      }
      return json({ ok: true, credentials: wa.credentials.map(c =>
        ({ id: c.id, label: c.label, createdAt: c.createdAt, lastUsedAt: c.lastUsedAt })) });
    }

    if (path === "/api/change-password" && request.method === "POST") {
      const body = await readJson(request);
      if (!body) return err("请求格式不对");
      const ok = await verifyPassword(String(body.current || ""), me.pass);
      if (!ok) return err("当前密码不对", 401);
      const next = String(body.next || "");
      if (next.length < 8) return err("新密码至少 8 位");
      const version = (me.pass.version || 1) + 1;
      const record = await makePasswordRecord(next, version);
      await env.NOTES.put(PASS_KEY, JSON.stringify(record));
      const token = await signSession(env, version, me.id);
      return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token) });
    }

    if (path === "/api/settings" && request.method === "GET") {
      const raw = await env.NOTES.get(me.settingsKey);
      const settings = raw ? JSON.parse(raw) : {};
      return json({ settings: {
        backgroundUrl: settings.backgroundUrl || "",
        hasUpload: !!settings.hasUpload,
        opacity: settings.opacity != null ? settings.opacity : 0.55,
        blur: settings.blur || 0,
        glass: settings.glass != null ? settings.glass : 0.55,
        updatedAt: settings.updatedAt || 0,
      }});
    }
    if (path === "/api/settings" && request.method === "PUT") {
      const body = await readJson(request);
      if (!body) return err("请求格式不对");
      const raw = await env.NOTES.get(me.settingsKey);
      const settings = raw ? JSON.parse(raw) : {};
      if (body.backgroundUrl !== undefined) {
        const url = String(body.backgroundUrl || "").trim();
        if (url && !/^https?:\/\//i.test(url)) return err("背景图链接要以 http:// 或 https:// 开头");
        if (url.length > 2000) return err("背景图链接太长了");
        settings.backgroundUrl = url;
        if (url) settings.hasUpload = false;
      }
      if (body.imageDataUrl !== undefined) {
        const dataUrl = String(body.imageDataUrl || "");
        const m = dataUrl.match(/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/);
        if (!m) return err("图片格式不对，请上传 png/jpg/webp/gif 图片");
        if (dataUrl.length > 2800000) return err("图片太大了，请换一张小一点的");
        await env.NOTES.put(me.bgKey, dataUrl);
        settings.hasUpload = true;
        settings.backgroundUrl = "";
      }
      if (body.clearImage) {
        await env.NOTES.delete(me.bgKey);
        settings.hasUpload = false;
        settings.backgroundUrl = "";
      }
      if (body.opacity !== undefined) {
        const v = Number(body.opacity);
        settings.opacity = isFinite(v) ? Math.min(1, Math.max(0, v)) : 0.55;
      }
      if (body.blur !== undefined) {
        const v = Number(body.blur);
        settings.blur = isFinite(v) ? Math.min(20, Math.max(0, Math.round(v))) : 0;
      }
      if (body.glass !== undefined) {
        const v = Number(body.glass);
        settings.glass = isFinite(v) ? Math.min(1, Math.max(0.01, v)) : 0.55;
      }
      settings.updatedAt = Date.now();
      await env.NOTES.put(me.settingsKey, JSON.stringify(settings));
      return json({ settings: {
        backgroundUrl: settings.backgroundUrl || "",
        hasUpload: !!settings.hasUpload,
        opacity: settings.opacity != null ? settings.opacity : 0.55,
        blur: settings.blur || 0,
        glass: settings.glass != null ? settings.glass : 0.55,
        updatedAt: settings.updatedAt,
      }});
    }
    if (path === "/api/background-image" && request.method === "GET") {
      const dataUrl = await env.NOTES.get(me.bgKey);
      if (!dataUrl) return err("没有上传的背景图", 404);
      const m = dataUrl.match(/^data:(image\/(?:png|jpeg|webp|gif));base64,(.+)$/);
      if (!m) return err("背景图数据损坏", 500);
      return new Response(unb64(m[2]), {
        headers: {
          "Content-Type": m[1],
          "Cache-Control": "private, max-age=86400",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }


    let data = await loadData(env, me.dataKey);
    if (!data) {
      data = seedData();
      await env.NOTES.put(me.dataKey, JSON.stringify(data));
    }

    if (path === "/api/chat" && request.method === "POST") {
      if (!env.DEEPSEEK_API_KEY)
        return err("还没配置 DeepSeek Key，请在 Cloudflare 后台给 Worker 添加 DEEPSEEK_API_KEY 密钥", 503);
      const body = await readJson(request);
      const msgs = body && Array.isArray(body.messages) ? body.messages : null;
      if (!msgs || !msgs.length || msgs.length > 40) return err("消息格式不对");
      const clean = [];
      for (const m of msgs) {
        if (!m || (m.role !== "user" && m.role !== "assistant")) return err("消息格式不对");
        const content = String(m.content || "").slice(0, 8000);
        if (!content) return err("消息不能为空");
        clean.push({ role: m.role, content });
      }
      const model = ["deepseek-chat", "deepseek-reasoner"].includes(body.model)
        ? body.model : "deepseek-chat";
      const upstream = await fetch("https://api.deepseek.com/chat/completions", {
        method: "POST",
        headers: { "Content-Type": "application/json",
          Authorization: "Bearer " + env.DEEPSEEK_API_KEY },
        body: JSON.stringify({ model, stream: true, messages: [
          { role: "system", content: "你是一个乐于助人的 AI 助手，用中文回答，公式用 LaTeX（$...$ 或 $$...$$）。" },
          ...clean ] })
      });
      if (!upstream.ok) {
        let msg = "DeepSeek 请求失败（" + upstream.status + "）";
        try { const e = await upstream.json(); if (e.error && e.error.message) msg = e.error.message; } catch {}
        return err(msg, 502);
      }
      return new Response(upstream.body, { status: 200, headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store" } });
    }
    if (path === "/api/state" && request.method === "GET") {
      return json({ state: publicState(data) });
    }

    if (path === "/api/notebooks" && request.method === "POST") {
      const body = await readJson(request);
      const name = cleanString(body && body.name, MAX_NAME);
      if (!name || !name.trim()) return err("记事本名称不能为空");
      if (data.notebooks.length >= MAX_NOTEBOOKS) return err("记事本太多了", 409);
      const notebook = { id: crypto.randomUUID(), name: name.trim(), createdAt: new Date().toISOString() };
      data.notebooks.push(notebook);
      await saveData(env, data, me.dataKey);
      return json({ notebook, rev: data.rev }, 201);
    }

    const notebookMatch = path.match(/^\/api\/notebooks\/([^/]+)$/);
    if (notebookMatch) {
      const id = decodeURIComponent(notebookMatch[1]);
      const idx = data.notebooks.findIndex((n) => n.id === id);
      if (idx < 0) return err("记事本不存在", 404);
      if (request.method === "PATCH") {
        const body = await readJson(request);
        const name = cleanString(body && body.name, MAX_NAME);
        if (!name || !name.trim()) return err("记事本名称不能为空");
        data.notebooks[idx].name = name.trim();
        await saveData(env, data, me.dataKey);
        return json({ notebook: data.notebooks[idx], rev: data.rev });
      }
      if (request.method === "DELETE") {
        if (id === "default") return err("默认记事本不能删除", 409);
        data.notebooks.splice(idx, 1);
        const now = new Date().toISOString();
        for (const note of data.notes) {
          if (note.notebookId === id) {
            note.notebookId = "default";
            note.updatedAt = now;
          }
        }
        await saveData(env, data, me.dataKey);
        return json({ ok: true, rev: data.rev });
      }
    }

    if (path === "/api/notes" && request.method === "POST") {
      const body = (await readJson(request)) || {};
      if (data.notes.length >= MAX_NOTES) return err("笔记太多了", 409);
      const notebookId = data.notebooks.some((n) => n.id === body.notebookId)
        ? body.notebookId
        : "default";
      const now = new Date().toISOString();
      const note = {
        id: crypto.randomUUID(),
        notebookId,
        title: cleanString(body.title, MAX_TITLE) || "",
        body: cleanString(body.body, MAX_BODY) || "",
        pinned: false,
        createdAt: now,
        updatedAt: now,
        deletedAt: null,
      };
      data.notes.push(note);
      await saveData(env, data, me.dataKey);
      return json({ note, rev: data.rev }, 201);
    }

    const noteMatch = path.match(/^\/api\/notes\/([^/]+)$/);
    if (noteMatch) {
      const id = decodeURIComponent(noteMatch[1]);
      const idx = data.notes.findIndex((n) => n.id === id);
      if (idx < 0) return err("笔记不存在", 404);
      if (request.method === "PATCH") {
        const body = await readJson(request);
        if (!body) return err("请求格式不对");
        const note = data.notes[idx];
        if (body.title !== undefined) note.title = cleanString(body.title, MAX_TITLE) ?? note.title;
        if (body.body !== undefined) {
          const v = cleanString(body.body, MAX_BODY);
          if (v === null) return err("内容格式不对");
          if (typeof body.body === "string" && body.body.length > MAX_BODY) {
            return err("这篇笔记太长了（上限 20 万字）", 413);
          }
          note.body = v;
        }
        if (body.notebookId !== undefined && data.notebooks.some((n) => n.id === body.notebookId)) {
          note.notebookId = body.notebookId;
        }
        if (body.pinned !== undefined) note.pinned = !!body.pinned;
        if (body.deleted !== undefined) {
          note.deletedAt = body.deleted ? new Date().toISOString() : null;
        }
        note.updatedAt = new Date().toISOString();
        await saveData(env, data, me.dataKey);
        return json({ note, rev: data.rev });
      }
      if (request.method === "DELETE") {
        data.notes.splice(idx, 1);
        await saveData(env, data, me.dataKey);
        return json({ ok: true, rev: data.rev });
      }
    }

    return err("not found", 404);
}

export default {
  fetch(request, env) {
    return handleFetch(request, env).catch((e) => {
      console.error("unhandled error:", e && e.message);
      return err("服务器出错了，请稍后再试", 500);
    });
  },
};


const HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>备忘录</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A//www.w3.org/2000/svg%22%20viewBox%3D%220%200%20180%20180%22%3E%3Cdefs%3E%3ClinearGradient%20id%3D%22y%22%20x1%3D%220%22%20y1%3D%220%22%20x2%3D%220%22%20y2%3D%221%22%3E%3Cstop%20offset%3D%220%22%20stop-color%3D%22%23ffe14d%22/%3E%3Cstop%20offset%3D%221%22%20stop-color%3D%22%23ffc400%22/%3E%3C/linearGradient%3E%3CclipPath%20id%3D%22r%22%3E%3Crect%20width%3D%22180%22%20height%3D%22180%22%20rx%3D%2240%22/%3E%3C/clipPath%3E%3C/defs%3E%3Cg%20clip-path%3D%22url%28%23r%29%22%3E%3Crect%20width%3D%22180%22%20height%3D%22180%22%20fill%3D%22%23f7f7f5%22/%3E%3Crect%20width%3D%22180%22%20height%3D%2258%22%20fill%3D%22url%28%23y%29%22/%3E%3Cline%20x1%3D%2210%22%20y1%3D%2250%22%20x2%3D%22170%22%20y2%3D%2250%22%20stroke%3D%22%23fff%22%20stroke-width%3D%223%22%20stroke-dasharray%3D%227%206%22%20stroke-linecap%3D%22round%22/%3E%3Cg%20stroke%3D%22%23b9b9be%22%20stroke-width%3D%222.4%22%20stroke-linecap%3D%22round%22%3E%3Cline%20x1%3D%2222%22%20y1%3D%2288%22%20x2%3D%22158%22%20y2%3D%2288%22/%3E%3Cline%20x1%3D%2222%22%20y1%3D%22118%22%20x2%3D%22158%22%20y2%3D%22118%22/%3E%3Cline%20x1%3D%2222%22%20y1%3D%22148%22%20x2%3D%22158%22%20y2%3D%22148%22/%3E%3C/g%3E%3C/g%3E%3C/svg%3E">
<link rel="apple-touch-icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A//www.w3.org/2000/svg%22%20viewBox%3D%220%200%20180%20180%22%3E%3Cdefs%3E%3ClinearGradient%20id%3D%22y%22%20x1%3D%220%22%20y1%3D%220%22%20x2%3D%220%22%20y2%3D%221%22%3E%3Cstop%20offset%3D%220%22%20stop-color%3D%22%23ffe14d%22/%3E%3Cstop%20offset%3D%221%22%20stop-color%3D%22%23ffc400%22/%3E%3C/linearGradient%3E%3CclipPath%20id%3D%22r%22%3E%3Crect%20width%3D%22180%22%20height%3D%22180%22%20rx%3D%2240%22/%3E%3C/clipPath%3E%3C/defs%3E%3Cg%20clip-path%3D%22url%28%23r%29%22%3E%3Crect%20width%3D%22180%22%20height%3D%22180%22%20fill%3D%22%23f7f7f5%22/%3E%3Crect%20width%3D%22180%22%20height%3D%2258%22%20fill%3D%22url%28%23y%29%22/%3E%3Cline%20x1%3D%2210%22%20y1%3D%2250%22%20x2%3D%22170%22%20y2%3D%2250%22%20stroke%3D%22%23fff%22%20stroke-width%3D%223%22%20stroke-dasharray%3D%227%206%22%20stroke-linecap%3D%22round%22/%3E%3Cg%20stroke%3D%22%23b9b9be%22%20stroke-width%3D%222.4%22%20stroke-linecap%3D%22round%22%3E%3Cline%20x1%3D%2222%22%20y1%3D%2288%22%20x2%3D%22158%22%20y2%3D%2288%22/%3E%3Cline%20x1%3D%2222%22%20y1%3D%22118%22%20x2%3D%22158%22%20y2%3D%22118%22/%3E%3Cline%20x1%3D%2222%22%20y1%3D%22148%22%20x2%3D%22158%22%20y2%3D%22148%22/%3E%3C/g%3E%3C/g%3E%3C/svg%3E">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f2f2f7">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#000000">
<meta name="apple-mobile-web-app-title" content="备忘录">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/katex@0.16.11/dist/katex.min.css">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/gh/highlightjs/cdn-release@11.9.0/build/styles/github.min.css">
<link rel="stylesheet" media="(prefers-color-scheme: dark)" href="https://cdn.jsdelivr.net/gh/highlightjs/cdn-release@11.9.0/build/styles/github-dark-dimmed.min.css">
<style>:root{--accent:#e8a200;--accent-dark:#c98a00;--accent-soft:rgba(245,179,1,.14);--page:#f2f2f7;--card:#fff;--glass-alpha:.55;--card-alpha:rgba(255,255,255,calc(var(--glass-alpha) + .2));--glass:rgba(255,255,255,var(--glass-alpha));--glass-border:rgba(255,255,255,.55);--text:#000;--muted:#8e8e93;--border:rgba(60,60,67,.14);--hover:rgba(120,120,128,.08);--selected:rgba(245,179,1,.16);--danger:#ff3b30;--shadow:0 8px 30px rgba(0,0,0,.06)}@media (prefers-color-scheme:dark){:root{--accent:#f5b301;--accent-dark:#e8a200;--accent-soft:rgba(245,179,1,.18);--page:#000;--card:#1c1c1e;--card-alpha:rgba(28,28,30,calc(var(--glass-alpha) + .2));--glass:rgba(44,44,46,var(--glass-alpha));--glass-border:rgba(255,255,255,.22);--text:#fff;--muted:#98989f;--border:rgba(84,84,88,.4);--hover:rgba(120,120,128,.18);--selected:rgba(245,179,1,.2);--danger:#ff453a;--shadow:0 8px 30px rgba(0,0,0,.4)}}*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}html,body{height:100%;margin:0}body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Microsoft YaHei",sans-serif;background:var(--page);color:var(--text);overflow:hidden;font-size:15px}button{font:inherit;color:inherit;background:none;border:0;cursor:pointer}input,textarea,select{font:inherit;color:inherit}.hidden{display:none !important}#bg-layer{position:fixed;inset:-60px;background-size:cover;background-position:center;z-index:0;pointer-events:none}#bg-overlay{position:fixed;inset:-60px;background:var(--page);opacity:0;z-index:0;pointer-events:none}#auth,#app{position:relative;z-index:1}#auth{height:100dvh;display:flex;align-items:center;justify-content:center;padding:20px}.auth-card{width:min(380px,100%);background:var(--card);border-radius:28px;box-shadow:var(--shadow);padding:36px 32px 28px;text-align:center}body.has-bg .auth-card{background:var(--card-alpha);backdrop-filter:blur(18px)}.auth-icon{width:64px;height:64px;margin:0 auto 14px;border-radius:16px;overflow:hidden;box-shadow:0 4px 14px rgba(0,0,0,.12)}.auth-card h1{font-size:24px;margin:0 0 6px;font-weight:700}.auth-card p{color:var(--muted);font-size:14px;margin:0 0 20px;line-height:1.6}.auth-card input{width:100%;height:48px;padding:0 16px;margin-bottom:12px;border:0;border-radius:14px;background:var(--hover);outline:none;font-size:16px}.auth-card input:focus{box-shadow:0 0 0 2px var(--accent)}.btn-primary{width:100%;height:48px;border-radius:999px;background:var(--accent);color:#fff;font-size:16px;font-weight:600}.btn-primary:active{transform:scale(.98)}.auth-error{color:var(--danger);font-size:13px;min-height:18px;margin:10px 0 0}#app{display:flex;flex-direction:column;height:100dvh}#topbar{height:66px;flex:none;display:flex;align-items:center;gap:12px;padding:10px 20px 4px}.brand{display:flex;align-items:center;gap:9px;font-size:20px;font-weight:700;white-space:nowrap}.brand .brand-sub{font-size:13px;font-weight:400;color:var(--muted)}#topbar .search-box{flex:0 1 360px;margin-left:14px}.top-spacer{flex:1}.top-btn{height:40px;padding:0 18px;border-radius:999px;font-size:15px;white-space:nowrap;background:var(--glass);backdrop-filter:blur(16px);border:1px solid var(--glass-border);box-shadow:0 4px 16px rgba(0,0,0,.06)}.top-btn:active{transform:scale(.96)}.top-btn.primary{background:linear-gradient(180deg,#f5b301,#e8a200);color:#fff;font-weight:700;border:0;padding:0 22px}.search-box{display:flex;align-items:center;gap:7px;background:var(--glass);backdrop-filter:blur(16px);border:1px solid var(--glass-border);box-shadow:0 4px 16px rgba(0,0,0,.06);border-radius:999px;padding:0 16px;height:44px;color:var(--muted)}.search-box input{border:0;background:none;outline:none;flex:1;font-size:16px;min-width:0;color:var(--text)}#main-grid{flex:1;min-height:0;width:100%;max-width:1460px;margin:0 auto;display:grid;grid-template-columns:350px 1fr;gap:16px;padding:10px 18px 18px}#list-pane{display:none !important}.card{background:var(--card);border-radius:26px;box-shadow:var(--shadow);display:flex;flex-direction:column;min-height:0;min-width:0;overflow:hidden}body.has-bg .card{background:var(--card-alpha);backdrop-filter:blur(18px)}#sidebar{padding:22px 16px 14px;background:transparent;box-shadow:none;overflow:visible}body.has-bg #sidebar{background:transparent;backdrop-filter:none}.side-title{font-size:32px;font-weight:800;letter-spacing:.5px;padding:2px 6px 16px}#notebook-list{overflow-y:auto;flex:1;min-height:0;background:var(--card);border-radius:26px;box-shadow:var(--shadow);padding:8px 0;align-content:start}body.has-bg #notebook-list{background:var(--card-alpha);backdrop-filter:blur(18px)}.nb-item{display:flex;align-items:center;gap:13px;flex-wrap:nowrap;width:calc(100% - 20px);text-align:left;margin:2px 10px;padding:13px 12px;font-size:16px;border-radius:18px}.nb-item:last-child{border-bottom:0}.nb-item.active .nb-name{font-weight:700}.nb-item.active .nb-icon{color:var(--accent)}.nb-item .nb-icon{color:var(--accent);flex:none;display:flex}.nb-item .nb-name{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.nb-item .nb-count,.nb-item .nb-chevron,.nb-item .nb-actions{flex:none}.nb-item .nb-count{color:var(--muted);font-size:15px}.nb-item .nb-chevron{color:#c7c7cc;font-size:17px;font-weight:600;transition:transform .18s}.nb-item.open .nb-chevron{transform:rotate(90deg)}.nb-item{cursor:pointer}.tree-notes{margin:4px 10px 8px;padding-left:22px;display:flex;flex-direction:column;gap:6px}.tree-note{display:flex;gap:9px;align-items:flex-start;padding:10px 12px;border-radius:18px;cursor:pointer}.tree-note:hover{background:var(--hover)}.tree-note.active{background:var(--selected)}.tree-note-icon{font-size:15px;line-height:1.5;flex:none}.tree-note-main{flex:1;min-width:0;display:flex;flex-direction:column}.tree-note-title{font-weight:600;font-size:15px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tree-note-meta{color:var(--muted);font-size:12px;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tree-empty{color:var(--muted);font-size:13px;padding:8px 10px}#ctx-menu{position:fixed;z-index:80;width:210px;padding:6px;border-radius:16px;background:var(--glass);backdrop-filter:blur(22px);border:1px solid var(--glass-border);box-shadow:0 16px 44px rgba(0,0,0,.2)}.ctx-item{display:flex;width:100%;align-items:center;height:44px;padding:0 14px;border-radius:11px;font-size:15px;text-align:left}.ctx-item:hover{background:var(--hover)}.ctx-item.danger{color:var(--danger)}@keyframes fadeUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}@keyframes popIn{from{opacity:0;transform:scale(.92) translateY(-4px)}to{opacity:1;transform:none}}@keyframes expandIn{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:none}}.tree-notes{animation:expandIn .22s ease both}#ctx-menu{animation:popIn .16s ease both;transform-origin:top left}.modal{animation:popIn .2s ease both}#editor-inner.open-anim{animation:fadeUp .28s ease both}button{transition:transform .12s ease,background .15s ease,color .15s ease}button:active{transform:scale(.96)}.tree-note,.nb-item{transition:background .15s ease,transform .12s ease}.tree-note:active,.nb-item:active{transform:scale(.985)}.side-foot button{white-space:nowrap;font-size:14px;padding:0 6px}#new-notebook-btn{flex:1.35}#trash-panel{flex:1;overflow-y:auto;min-height:0;padding:34px 40px 60px;animation:fadeUp .3s ease both}.trash-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:22px}.trash-head h1{font-size:32px;font-weight:800;margin:0}.trash-head p{color:var(--muted);margin:8px 0 0;font-size:14px}.trash-empty-btn{flex:none;height:42px;padding:0 18px;border-radius:999px;background:rgba(255,59,48,.12);color:var(--danger);font-weight:600;font-size:14px}.trash-grid{display:grid;grid-template-columns:repeat(auto-fill,260px);gap:16px;justify-content:start}.trash-card{background:var(--hover);border-radius:20px;padding:18px;cursor:pointer;width:260px;height:200px;box-sizing:border-box;display:flex;flex-direction:column;animation:fadeUp .35s ease both;transition:transform .18s ease,box-shadow .18s ease}.trash-card:hover{transform:translateY(-3px);box-shadow:0 12px 28px rgba(0,0,0,.1)}.trash-card:active{transform:scale(.98)}.trash-card-title{font-weight:700;font-size:16px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.trash-card-meta{color:var(--muted);font-size:12px;margin-top:6px}.trash-card-preview{color:var(--muted);font-size:13px;line-height:1.6;margin-top:10px;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden;flex:1}.trash-card-btns{display:flex;gap:10px;margin-top:14px;flex:none}.trash-btn{flex:1;height:38px;border-radius:999px;font-size:14px;font-weight:600;background:var(--card);box-shadow:0 3px 10px rgba(0,0,0,.06)}.trash-btn.restore{color:var(--accent-dark)}.trash-btn.danger{color:var(--danger)}.trash-none{text-align:center;color:var(--muted);font-size:40px;padding:70px 0}.trash-none div{font-size:15px;margin-top:12px}@media (max-width:820px){#trash-panel{padding:24px 20px 110px}.trash-head h1{font-size:28px}.trash-grid{grid-template-columns:1fr}.trash-card{width:100%}.trash-back-btn{display:inline-block !important}}.trash-back-btn{display:none;color:var(--accent-dark);font-size:16px;padding:0 0 14px}.top-btn:not(.primary),.search-box,.side-foot button,#toolbar,#format-bar,#ctx-menu,#mobile-compose,#new-note-btn,.modal,.card,#notebook-list,.auth-card{background:linear-gradient(135deg,rgba(255,255,255,.5),rgba(255,255,255,.08) 42%,rgba(255,255,255,.24) 78%,rgba(255,255,255,.05)),var(--glass);-webkit-backdrop-filter:blur(20px) saturate(190%);backdrop-filter:blur(20px) saturate(190%);border:1px solid var(--glass-border);box-shadow:inset 0 1px 0 rgba(255,255,255,.8),inset 0 -1px 0 rgba(255,255,255,.28),inset 1px 0 0 rgba(255,255,255,.35),0 12px 34px rgba(0,0,0,.13)}.card,#notebook-list,.auth-card,.modal{background:linear-gradient(135deg,rgba(255,255,255,.42),rgba(255,255,255,.06) 42%,rgba(255,255,255,.2) 78%,rgba(255,255,255,.04)),var(--card-alpha)}#sidebar{background:transparent;box-shadow:none;border:0;-webkit-backdrop-filter:none;backdrop-filter:none}@media (prefers-color-scheme:dark){.top-btn:not(.primary),.search-box,.side-foot button,#toolbar,#format-bar,#ctx-menu,#mobile-compose,#new-note-btn,.modal,.card,#notebook-list,.auth-card{background:linear-gradient(135deg,rgba(255,255,255,.16),rgba(255,255,255,.03) 42%,rgba(255,255,255,.09) 78%,rgba(255,255,255,.02)),var(--glass);box-shadow:inset 0 1px 0 rgba(255,255,255,.32),inset 0 -1px 0 rgba(255,255,255,.1),0 12px 34px rgba(0,0,0,.45)}.card,#notebook-list,.auth-card,.modal{background:linear-gradient(135deg,rgba(255,255,255,.13),rgba(255,255,255,.02) 42%,rgba(255,255,255,.07) 78%,rgba(255,255,255,.01)),var(--card-alpha)}}button,.tool-btn,.ctx-item,.trash-btn,.btn-ghost,.btn-accent,.btn-danger,.btn-primary,.top-btn.primary,.upload-btn,.trash-empty-btn,#move-select,.modal input[type="text"],.modal input[type="password"],.modal input[type="url"],.auth-card input,.trash-card,#preview details.fold,#preview pre,#sync-banner{-webkit-backdrop-filter:blur(16px) saturate(190%);backdrop-filter:blur(16px) saturate(190%);border:1px solid var(--glass-border);box-shadow:inset 0 1px 0 rgba(255,255,255,.75),inset 0 -1px 0 rgba(255,255,255,.25),0 6px 20px rgba(0,0,0,.1)}.btn-ghost,.trash-btn,.ctx-item,.tool-btn,#move-select,.trash-card,.modal input[type="text"],.modal input[type="password"],.modal input[type="url"],.auth-card input{background:linear-gradient(135deg,rgba(255,255,255,.5),rgba(255,255,255,.08) 45%,rgba(255,255,255,.24)),var(--glass)}.btn-accent,.btn-primary,.top-btn.primary,.upload-btn,.tool-btn.on{background:linear-gradient(135deg,rgba(255,255,255,.55),rgba(255,255,255,.05) 45%,rgba(255,255,255,.28)),linear-gradient(180deg,rgba(245,179,1,.88),rgba(232,162,0,.82));color:#fff;border-color:rgba(255,255,255,.6)}.btn-danger,.trash-empty-btn{background:linear-gradient(135deg,rgba(255,255,255,.45),rgba(255,255,255,.05) 45%,rgba(255,255,255,.22)),linear-gradient(180deg,rgba(255,69,58,.85),rgba(255,59,48,.8));color:#fff;border-color:rgba(255,255,255,.55)}.trash-btn.danger{background:linear-gradient(135deg,rgba(255,255,255,.5),rgba(255,255,255,.08) 45%,rgba(255,255,255,.24)),var(--glass);color:var(--danger)}.nb-item:hover,.tree-note:hover,.ctx-item:hover,.tool-btn:hover{background:linear-gradient(135deg,rgba(255,255,255,.55),rgba(255,255,255,.1) 50%,rgba(255,255,255,.28)),var(--glass);box-shadow:inset 0 1px 0 rgba(255,255,255,.8),0 4px 14px rgba(0,0,0,.08)}.tree-note.active,.nb-item.active{background:linear-gradient(135deg,rgba(255,255,255,.5),rgba(255,255,255,.08) 45%,rgba(255,255,255,.24)),linear-gradient(180deg,rgba(245,179,1,.34),rgba(245,179,1,.22));border:1px solid rgba(255,255,255,.5);box-shadow:inset 0 1px 0 rgba(255,255,255,.75),0 4px 14px rgba(0,0,0,.07)}#preview details.fold,#preview pre{background:linear-gradient(135deg,rgba(255,255,255,.4),rgba(255,255,255,.06) 45%,rgba(255,255,255,.18)),var(--glass)}#sync-banner{background:linear-gradient(135deg,rgba(255,255,255,.45),rgba(255,255,255,.08)),rgba(245,179,1,.25)}.modal input[type="range"]{-webkit-appearance:none;appearance:none;height:8px;border-radius:999px;background:linear-gradient(90deg,rgba(245,179,1,.85),rgba(245,179,1,.45));border:1px solid var(--glass-border);box-shadow:inset 0 1px 2px rgba(0,0,0,.15),inset 0 -1px 0 rgba(255,255,255,.6)}.modal input[type="range"]::-webkit-slider-thumb{-webkit-appearance:none;width:26px;height:26px;border-radius:50%;background:linear-gradient(135deg,rgba(255,255,255,.95),rgba(255,255,255,.35) 55%,rgba(255,255,255,.7)),linear-gradient(180deg,rgba(245,179,1,.9),rgba(232,162,0,.85));border:1px solid rgba(255,255,255,.8);box-shadow:inset 0 1px 0 rgba(255,255,255,.95),0 4px 12px rgba(0,0,0,.22);cursor:pointer}.modal input[type="range"]::-moz-range-thumb{width:26px;height:26px;border-radius:50%;background:linear-gradient(180deg,rgba(245,179,1,.9),rgba(232,162,0,.85));border:1px solid rgba(255,255,255,.8);box-shadow:0 4px 12px rgba(0,0,0,.22);cursor:pointer}@media (prefers-color-scheme:dark){.btn-ghost,.trash-btn,.ctx-item,.tool-btn,#move-select,.trash-card,.modal input[type="text"],.modal input[type="password"],.modal input[type="url"],.auth-card input,.nb-item:hover,.tree-note:hover,.ctx-item:hover,.tool-btn:hover,#preview details.fold,#preview pre{background:linear-gradient(135deg,rgba(255,255,255,.16),rgba(255,255,255,.03) 45%,rgba(255,255,255,.09)),var(--glass)}}.nb-item .nb-actions{display:none;gap:2px}@media (hover:hover){.nb-item:hover .nb-actions{display:flex}}body.editing-folders .nb-item .nb-actions{display:flex}.icon-btn{padding:4px 6px;border-radius:999px;color:var(--muted);font-size:13px;line-height:1}.icon-btn:hover{background:var(--hover);color:var(--accent)}.side-foot{display:flex;gap:10px;padding-top:14px}.side-foot button{flex:1;height:44px;border-radius:999px;font-size:15px;background:var(--glass);backdrop-filter:blur(16px);border:1px solid var(--glass-border);box-shadow:0 4px 16px rgba(0,0,0,.06);display:flex;align-items:center;justify-content:center;gap:6px}.side-foot button:active{transform:scale(.97)}#new-notebook-btn{color:var(--text);font-weight:600}.side-foot .small{font-size:14px;color:var(--text)}#list-head{padding:22px 22px 12px}#list-title{font-size:30px;font-weight:800;margin:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}#note-list{overflow-y:auto;flex:1;min-height:0;padding:0 8px}.note-item{width:100%;text-align:left;padding:13px 14px;display:block;border-radius:18px}.note-item:hover{background:var(--hover)}.note-item.active{background:var(--selected)}.note-item .n-title{font-weight:700;font-size:16px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.note-item .n-meta{color:var(--muted);font-size:13px;margin-top:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.note-item .n-meta b{font-weight:400;color:var(--text)}.pin-mark{color:var(--accent);font-size:11px;margin-right:4px}.list-empty{color:var(--muted);text-align:center;padding:48px 20px;font-size:14px;line-height:1.7}#new-note-bar{padding:12px 20px 16px;display:flex;justify-content:space-between;align-items:center}#note-count{color:var(--muted);font-size:13px}#new-note-btn{width:48px;height:48px;border-radius:50%;background:var(--glass);backdrop-filter:blur(16px);border:1px solid var(--glass-border);box-shadow:0 6px 20px rgba(0,0,0,.1);font-size:17px;display:flex;align-items:center;justify-content:center}#new-note-btn:active{transform:scale(.94)}#back-folders{display:none}#editor-pane{position:relative}#toolbar{position:absolute;left:50%;transform:translateX(-50%);top:14px;z-index:5;display:flex;align-items:center;gap:2px;padding:6px 10px;max-width:calc(100% - 24px);overflow-x:auto;scrollbar-width:none;background:var(--glass);backdrop-filter:blur(20px);border:1px solid var(--glass-border);border-radius:999px;box-shadow:0 10px 32px rgba(0,0,0,.14)}#toolbar::-webkit-scrollbar,#format-bar::-webkit-scrollbar{display:none}#format-bar{position:absolute;left:50%;transform:translateX(-50%);bottom:16px;z-index:5;display:flex;align-items:center;gap:2px;padding:6px 10px;max-width:calc(100% - 24px);overflow-x:auto;scrollbar-width:none;border-radius:999px}#toolbar .spacer{display:none}.tool-btn{height:38px;min-width:38px;padding:0 10px;border-radius:999px;font-size:14px;color:var(--text);display:inline-flex;align-items:center;justify-content:center;flex:none}.tool-btn:active{transform:scale(.93)}.tool-btn.on{color:#fff;background:var(--accent);font-weight:700}#save-status{color:var(--muted);font-size:12px;padding:0 6px;white-space:nowrap;flex:none}#move-select{height:34px;border:0;background:var(--hover);border-radius:999px;padding:0 10px;font-size:13px;max-width:120px;flex:none}#sync-banner{background:var(--accent-soft);padding:10px 20px;font-size:14px;display:flex;gap:10px;align-items:center}#sync-banner button{color:var(--accent-dark);font-weight:700}#editor-scroll{flex:1;overflow-y:auto;min-height:0}#editor-inner{max-width:860px;margin:0 auto;padding:96px 44px 110px}#note-title{width:100%;border:0;outline:none;background:none;font-size:28px;font-weight:800;padding:0;caret-color:var(--accent)}#note-date{color:var(--muted);font-size:13px;margin:10px 0 20px;text-align:center}#edit-area{display:grid;grid-template-columns:1fr;gap:28px}#edit-area.split{grid-template-columns:1fr 1fr}#note-body{width:100%;min-height:56dvh;border:0;outline:none;background:none;resize:none;font-size:16px;line-height:1.75;caret-color:var(--accent);font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}#preview{font-size:16px;line-height:1.8;min-width:0;overflow-wrap:break-word}#preview h1{font-size:27px}#preview h2{font-size:22px}#preview h3{font-size:18px}#preview h1,#preview h2,#preview h3{line-height:1.4;margin:1em 0 .5em;font-weight:700}#preview p{margin:.6em 0}#preview a{color:var(--accent-dark);text-decoration:none}@media (prefers-color-scheme:dark){#preview a{color:var(--accent)}}#preview blockquote{border-left:3px solid var(--accent);margin:.8em 0;padding:.1em 0 .1em 14px;color:var(--muted)}#preview code{background:var(--hover);border-radius:6px;padding:1px 6px;font-size:.92em;font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace}#preview pre{background:linear-gradient(135deg,rgba(255,255,255,var(--sheen,.28)),rgba(255,255,255,var(--sheen2,.07)) 45%,rgba(255,255,255,var(--sheen3,.14))),rgba(246,248,250,calc(var(--glass-alpha,.55)*.85));-webkit-backdrop-filter:blur(calc(var(--glass-alpha,.55)*14px)) saturate(180%);backdrop-filter:blur(calc(var(--glass-alpha,.55)*14px)) saturate(180%);border:1px solid var(--glass-border);border-radius:16px;padding:14px 18px;overflow-x:auto}@media (prefers-color-scheme:dark){#preview pre{background:linear-gradient(135deg,rgba(255,255,255,var(--sheen2,.07)),transparent 50%),rgba(20,21,26,calc(var(--glass-alpha,.55)*.85))}}#preview pre code{background:none;padding:0}#preview table{border-collapse:collapse;margin:.8em 0;display:block;overflow-x:auto}#preview th,#preview td{border:1px solid var(--border);padding:7px 13px;text-align:left}#preview img{max-width:100%;border-radius:14px}#preview ul{padding-left:1.4em}#preview li{margin:.25em 0}#preview li.task{list-style:none;margin-left:-1.4em}#preview hr{border:0;border-top:1px solid var(--border);margin:1.4em 0}#preview .math-display{overflow-x:auto;padding:.4em 0;text-align:center}#preview .align-center{text-align:center}#preview .align-right{text-align:right}#preview .epigraph{font-style:italic}#preview .epigraph-author{text-align:right;font-style:normal;color:var(--muted);margin-top:.4em}#preview details.fold{border-radius:16px;padding:12px 16px;margin:.8em 0;background:rgba(52,152,219,.1)}#preview details.fold-success{background:rgba(26,158,84,.12)}#preview details.fold-warning{background:rgba(255,204,0,.16)}#preview details.fold-error{background:rgba(215,0,21,.09)}#preview details.fold summary{cursor:pointer;font-weight:600}#preview .fold-body{margin-top:.5em}#preview table.cute-table{margin:.8em auto}#preview table.cute-table th,#preview table.cute-table td{text-align:center}#preview table.cute-table thead th{background:var(--hover)}#preview pre.code-block{padding:14px 18px}#preview pre code.hljs{background:transparent;padding:0}#preview .cl{display:block;min-height:1.35em;border-radius:4px}#preview .cl-hl{background:rgba(255,204,0,.25)}#preview .ln{display:inline-block;width:2.4em;margin-right:1em;text-align:right;color:var(--muted);user-select:none}#preview .bili-wrap{aspect-ratio:16/9;margin:.8em 0}#preview .bili-wrap iframe{width:100%;height:100%;border:0;border-radius:14px}#editor-empty{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--muted);gap:10px;padding:30px;text-align:center;font-size:14px}#editor-empty .big{font-size:19px;color:var(--text);font-weight:700}#back-btn{display:inline-flex;font-weight:700;color:var(--accent-dark)}#modal-back{position:fixed;inset:0;background:rgba(0,0,0,.32);display:flex;align-items:center;justify-content:center;padding:20px;z-index:50}.modal{background:var(--card);border-radius:26px;width:min(430px,100%);padding:26px;max-height:90dvh;overflow-y:auto;box-shadow:0 24px 60px rgba(0,0,0,.22)}.modal h2{font-size:20px;margin:0 0 8px;font-weight:700}.modal p{color:var(--muted);font-size:14px;line-height:1.6;margin:0 0 14px}.modal input[type="text"],.modal input[type="password"],.modal input[type="url"]{width:100%;height:46px;padding:0 15px;margin-bottom:12px;border:0;border-radius:14px;background:var(--hover);outline:none;font-size:15px}.modal input:focus{box-shadow:0 0 0 2px var(--accent)}.modal label{display:block;font-size:13px;color:var(--muted);margin:14px 0 7px}.modal input[type="range"]{width:100%;accent-color:var(--accent)}.modal input[type="file"]{font-size:14px}.modal-btns{display:flex;gap:10px;justify-content:flex-end;margin-top:18px;flex-wrap:wrap}.modal-btns button{height:42px;padding:0 20px;border-radius:999px;font-size:15px}.btn-ghost{background:var(--hover)}.btn-accent{background:var(--accent);color:#fff;font-weight:600}.btn-danger{background:var(--danger);color:#fff}.modal .auth-error{margin:0 0 10px}#bg-preview{height:120px;border-radius:18px;background-size:cover;background-position:center;background-color:var(--hover);display:flex;align-items:center;justify-content:center;color:var(--muted);font-size:14px}.settings-row{display:flex;gap:10px;align-items:center}.settings-row button{height:42px;padding:0 18px;border-radius:999px;font-size:15px}.settings-sep{border-top:1px solid var(--border);margin:20px 0 4px}.upload-btn{width:100%;height:50px;border-radius:16px;font-size:16px;font-weight:600;margin-top:14px}.upload-btn:active{transform:scale(.98)}.upload-status{color:var(--muted);font-size:13px;margin:8px 0 0;min-height:16px;text-align:center}@media (max-width:1080px){#main-grid{grid-template-columns:300px 1fr}}@media (max-width:820px){#topbar{padding:calc(8px + env(safe-area-inset-top)) 16px 2px;gap:10px;height:calc(58px + env(safe-area-inset-top))}.brand{display:none}#topbar .search-box{display:none}#top-new-note{display:none}.top-btn{height:42px;padding:0 20px;font-size:16px}#main-grid{grid-template-columns:1fr;padding:4px 16px calc(96px + env(safe-area-inset-bottom));gap:0}#sidebar{padding:10px 0 0}.side-title{padding:6px 4px 18px}#notebook-list{border-radius:28px;padding:4px 0;flex:0 1 auto;max-height:100%}.nb-item{padding:16px 2px;font-size:17px}.side-foot{padding-top:16px}.side-foot button{height:50px;font-size:16px}#list-pane{border-radius:28px}#editor-pane{border-radius:28px}#sidebar,#list-pane,#editor-pane{display:none}body[data-pane="folders"] #sidebar{display:flex}body[data-pane="list"] #list-pane{display:flex}body[data-pane="editor"] #editor-pane{display:flex}.side-title{font-size:36px}#back-folders{display:inline-block;color:var(--accent-dark);font-size:16px;padding:0 0 10px}@media (prefers-color-scheme:dark){#back-folders{color:var(--accent)}}#editor-inner{padding:92px 22px 110px}#edit-area.split{grid-template-columns:1fr}.mode-btn[data-mode="split"]{display:none}#note-body{min-height:46dvh}.auth-card{padding:32px 24px 24px}#mobile-bar{display:flex !important}}#mobile-bar{display:none;position:fixed;left:16px;right:16px;bottom:calc(16px + env(safe-area-inset-bottom));z-index:6;gap:12px;align-items:center}#mobile-bar .search-box{flex:1;height:54px}#mobile-compose{width:54px;height:54px;flex:none;border-radius:50%;background:var(--glass);backdrop-filter:blur(18px);border:1px solid var(--glass-border);box-shadow:0 8px 24px rgba(0,0,0,.12);font-size:20px;display:flex;align-items:center;justify-content:center}body[data-pane="editor"] #mobile-bar{display:none !important}:root{--card-alpha:rgba(255,255,255,calc(var(--glass-alpha)*.94 + .02));--sheen:calc(var(--glass-alpha)*.5);--sheen2:calc(var(--glass-alpha)*.12);--sheen3:calc(var(--glass-alpha)*.26)}.top-btn:not(.primary),.search-box,.side-foot button,#toolbar,#format-bar,#ctx-menu,#mobile-compose,#new-note-btn,.modal,.card,#notebook-list,.auth-card,.btn-ghost,.trash-btn,.ctx-item,.tool-btn,#move-select,.trash-card,.modal input[type="text"],.modal input[type="password"],.modal input[type="url"],.auth-card input{background:linear-gradient(135deg,rgba(255,255,255,var(--sheen)),rgba(255,255,255,var(--sheen2)) 45%,rgba(255,255,255,var(--sheen3))),var(--glass);-webkit-backdrop-filter:blur(calc(var(--glass-alpha)*18px)) saturate(190%);backdrop-filter:blur(calc(var(--glass-alpha)*18px)) saturate(190%)}.card,#notebook-list,.auth-card,.modal{background:linear-gradient(135deg,rgba(255,255,255,var(--sheen)),rgba(255,255,255,var(--sheen2)) 45%,rgba(255,255,255,var(--sheen3))),var(--card-alpha)}#sidebar{background:transparent;box-shadow:none;border:0;-webkit-backdrop-filter:none;backdrop-filter:none}@media (prefers-color-scheme:dark){:root{--card-alpha:rgba(28,28,30,calc(var(--glass-alpha)*.94 + .02))}}.modal input[type="range"]{-webkit-appearance:none;appearance:none;width:100%;height:34px;background:transparent;border:0;box-shadow:none;cursor:pointer;--p:50%}.modal input[type="range"]::-webkit-slider-runnable-track{height:7px;border-radius:999px;background:linear-gradient(90deg,#f5b301 var(--p),rgba(120,120,128,.28) var(--p));box-shadow:inset 0 1px 2px rgba(0,0,0,.12)}.modal input[type="range"]::-webkit-slider-thumb{-webkit-appearance:none;width:38px;height:26px;margin-top:-9.5px;border-radius:999px;background:rgba(255,255,255,.96);border:1px solid rgba(255,255,255,.9);box-shadow:inset 0 1px 0 #fff,0 3px 10px rgba(0,0,0,.2);transition:transform .38s cubic-bezier(.34,1.56,.64,1),background .12s ease,box-shadow .2s ease}.modal input[type="range"].dragging::-webkit-slider-thumb{transform:scale(1.6);background:rgba(255,255,255,.03);-webkit-backdrop-filter:saturate(230%) brightness(1.06);backdrop-filter:saturate(230%) brightness(1.06);border-color:rgba(255,255,255,.32);box-shadow:inset 0 1px 0 rgba(255,255,255,.55),inset 0 -1px 0 rgba(255,255,255,.3),inset 1px 0 0 rgba(255,255,255,.35),inset -1px 0 0 rgba(255,255,255,.35),0 8px 22px rgba(0,0,0,.14)}.modal input[type="range"]::-moz-range-track{height:7px;border-radius:999px;background:rgba(120,120,128,.28)}.modal input[type="range"]::-moz-range-progress{height:7px;border-radius:999px;background:#f5b301}.modal input[type="range"]::-moz-range-thumb{width:38px;height:26px;border-radius:999px;background:rgba(255,255,255,.96);border:1px solid rgba(255,255,255,.9);box-shadow:0 3px 10px rgba(0,0,0,.2);transition:transform .38s cubic-bezier(.34,1.56,.64,1),background .25s ease}.modal input[type="range"].dragging::-moz-range-thumb{transform:scale(1.6);background:rgba(255,255,255,.06)}button,.tree-note,.nb-item,.trash-card{transition:transform .42s cubic-bezier(.34,1.56,.64,1),background .2s ease,box-shadow .25s ease,color .2s ease}button:active{transform:scale(.9)}.tool-btn:active,.ctx-item:active{transform:scale(.88)}.top-btn:active,.side-foot button:active,.modal-btns button:active,.settings-row button:active,.trash-btn:active{transform:scale(.93)}#mobile-compose:active,#new-note-btn:active{transform:scale(.86)}.tree-note:active,.nb-item:active{transform:scale(.97)}.modal{background:linear-gradient(135deg,rgba(255,255,255,.35),rgba(255,255,255,.08) 45%,rgba(255,255,255,.2)),rgba(255,255,255,max(calc(var(--glass-alpha)*.94 + .02),.78));-webkit-backdrop-filter:blur(22px) saturate(180%);backdrop-filter:blur(22px) saturate(180%)}@media (prefers-color-scheme:dark){.modal{background:linear-gradient(135deg,rgba(255,255,255,.14),transparent 50%),rgba(28,28,30,max(calc(var(--glass-alpha)*.94 + .02),.82))}}*{scrollbar-width:none;-ms-overflow-style:none}*::-webkit-scrollbar{width:0;height:0;display:none}#format-bar{transition:transform .5s cubic-bezier(.34,1.4,.64,1),opacity .35s ease}#format-hover{position:absolute;left:0;right:0;bottom:0;height:96px;z-index:4;display:none}body[data-mode="preview"] #format-hover{display:block}body[data-mode="preview"] #format-bar{transform:translate(-50%,calc(100% + 28px));opacity:0;pointer-events:none}body[data-mode="preview"] #editor-pane:has(#format-hover:hover) #format-bar,body[data-mode="preview"] #format-bar:hover{transform:translate(-50%,0);opacity:1;pointer-events:auto}
/* Apple HIG polish (dickwu/apple-design-skill): semantic labels, type scale,
   contrast floors, scroll-edge, reduced motion/transparency. */
:root{color-scheme:light dark;--muted:rgba(60,60,67,.73);--accent-dark:#946200;--border:rgba(60,60,67,.18);--separator:rgba(60,60,67,.29);--ease-sheet:cubic-bezier(.32,.72,0,1)}
@media (prefers-color-scheme:dark){:root{--muted:rgba(235,235,245,.62);--accent-dark:#f5b301;--border:rgba(84,84,88,.45);--separator:rgba(84,84,88,.65)}}
body{font-size:15px;line-height:1.45;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
::selection{background:rgba(245,179,1,.35)}
input::placeholder,textarea::placeholder{color:rgba(60,60,67,.55)}
@media (prefers-color-scheme:dark){input::placeholder,textarea::placeholder{color:rgba(235,235,245,.45)}}
.side-title,.trash-head h1{font-size:34px;font-weight:700;letter-spacing:-.4px;line-height:1.2}
.brand{letter-spacing:-.3px}
.auth-card h1{font-size:28px;letter-spacing:-.3px}
.modal h2{font-size:22px;letter-spacing:-.2px}
#note-title{font-size:28px;font-weight:700;letter-spacing:-.3px;line-height:1.25}
#note-body{font-size:17px;line-height:1.65}
#preview{font-size:17px;line-height:1.65}
#preview h1{font-size:28px;letter-spacing:-.3px}
#preview h2{font-size:22px;letter-spacing:-.2px}
#preview h3{font-size:20px}
.tree-note-title{font-size:16px;font-weight:600}
.nb-item{font-size:17px}
button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
#editor-scroll,#notebook-list{mask-image:linear-gradient(180deg,transparent 0,#000 14px,#000 calc(100% - 14px),transparent 100%);-webkit-mask-image:linear-gradient(180deg,transparent 0,#000 14px,#000 calc(100% - 14px),transparent 100%)}
.modal{border-radius:28px}
#ctx-menu{border-radius:18px;padding:6px}
.ctx-item{border-radius:12px}
@media (pointer:coarse){.tool-btn{height:44px;min-width:44px}.ctx-item{height:48px}.trash-btn{height:44px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms !important;transition-duration:.01ms !important}}
@media (prefers-reduced-transparency:reduce){.card,#notebook-list,.auth-card,.modal,#toolbar,#format-bar,#ctx-menu,.top-btn,.search-box,.side-foot button,.btn-ghost,.trash-card{background:var(--card) !important;-webkit-backdrop-filter:none !important;backdrop-filter:none !important}}
@media (prefers-contrast:more){:root{--muted:rgba(60,60,67,.9);--border:rgba(60,60,67,.45)}}

#chat-fab{position:fixed;right:22px;bottom:96px;width:54px;height:54px;border-radius:50%;z-index:60;font-size:24px;color:#fff;background:linear-gradient(180deg,#ffcf3f,#f5a623);box-shadow:0 10px 28px rgba(245,166,35,.45),inset 0 1px 0 rgba(255,255,255,.6);transition:transform .35s cubic-bezier(.34,1.56,.64,1)}
#chat-fab:active{transform:scale(.88)}
#chat-panel{position:fixed;right:18px;bottom:18px;width:min(430px,calc(100vw - 24px));height:min(640px,calc(100dvh - 40px));z-index:61;display:flex;flex-direction:column;border-radius:26px;overflow:hidden;background:linear-gradient(165deg,rgba(255,255,255,calc(var(--glass-alpha)*.92)),rgba(255,255,255,calc(var(--glass-alpha)*.75)));-webkit-backdrop-filter:blur(calc(var(--glass-alpha)*22px)) saturate(1.7);backdrop-filter:blur(calc(var(--glass-alpha)*22px)) saturate(1.7);border:1px solid rgba(255,255,255,.65);box-shadow:0 24px 60px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.8);animation:chatIn .45s cubic-bezier(.34,1.4,.64,1)}
@keyframes chatIn{from{opacity:0;transform:translateY(26px) scale(.96)}to{opacity:1;transform:none}}
#chat-head{display:flex;align-items:center;gap:8px;padding:14px 16px 10px}
#chat-head b{font-size:17px;margin-right:auto}
#chat-model{border-radius:999px;padding:6px 10px;font-size:13px;background:rgba(255,255,255,.55);border:1px solid rgba(0,0,0,.06);color:inherit}
#chat-msgs{flex:1;overflow-y:auto;padding:6px 16px 12px;display:flex;flex-direction:column;gap:10px;scrollbar-width:none}
#chat-msgs::-webkit-scrollbar{display:none}
.chat-msg{max-width:88%;padding:10px 14px;border-radius:20px;font-size:15.5px;line-height:1.6;word-break:break-word;animation:chatIn .35s cubic-bezier(.34,1.4,.64,1)}
.chat-msg.user{align-self:flex-end;background:linear-gradient(180deg,#ffd34d,#f7b731);color:#3a2a00;border-bottom-right-radius:6px;white-space:pre-wrap}
.chat-msg.ai{align-self:flex-start;background:rgba(255,255,255,.72);border:1px solid rgba(255,255,255,.8);border-bottom-left-radius:6px;box-shadow:0 4px 16px rgba(0,0,0,.05)}
.chat-msg.ai p{margin:.35em 0}
.chat-msg.ai pre{overflow-x:auto;border-radius:12px;padding:10px;font-size:13px}
#chat-input-row{display:flex;gap:10px;padding:12px 14px calc(12px + env(safe-area-inset-bottom))}
#chat-input{flex:1;resize:none;border-radius:20px;padding:11px 16px;font-size:16px;background:rgba(255,255,255,.7);border:1px solid rgba(255,255,255,.85);color:inherit;max-height:120px}
#chat-send{flex:none;padding:0 20px;border-radius:999px;font-weight:600;color:#fff;background:linear-gradient(180deg,#ffcf3f,#f5a623);box-shadow:0 6px 18px rgba(245,166,35,.4)}
#chat-send:disabled{opacity:.5}
@media (prefers-color-scheme:dark){#chat-panel{background:linear-gradient(165deg,rgba(44,44,52,calc(var(--glass-alpha)*.94)),rgba(30,30,38,calc(var(--glass-alpha)*.85)));border-color:rgba(255,255,255,.16)}#chat-model,#chat-input{background:rgba(255,255,255,.12);border-color:rgba(255,255,255,.14)}.chat-msg.ai{background:rgba(255,255,255,.1);border-color:rgba(255,255,255,.14)}}
@media (max-width:760px){#chat-fab{right:16px;bottom:104px}#chat-panel{right:12px;bottom:12px}}

#chat-panel{background:linear-gradient(165deg,rgba(255,255,255,.94),rgba(250,250,252,.88))}
.chat-msg.ai{background:rgba(255,255,255,.92)}
#chat-input{background:rgba(255,255,255,.95)}
#chat-model{background:rgba(255,255,255,.85)}
@media (prefers-color-scheme:dark){#chat-panel{background:linear-gradient(165deg,rgba(44,44,52,.96),rgba(30,30,38,.92))}.chat-msg.ai{background:rgba(255,255,255,.14)}#chat-input{background:rgba(255,255,255,.16)}}

#chat-panel{max-height:calc(100dvh - 36px);color:#1c1c1e}
#chat-head{flex:none;border-bottom:1px solid rgba(0,0,0,.07);background:rgba(255,255,255,.55)}
#chat-head b{color:#1c1c1e}
#chat-head .tool-btn{background:rgba(255,255,255,.85);color:#1c1c1e;border:1px solid rgba(0,0,0,.06);border-radius:999px;padding:6px 12px;font-size:13px}
#chat-model{color:#1c1c1e}
@media (prefers-color-scheme:dark){#chat-panel{color:#f2f2f7}#chat-head{background:rgba(255,255,255,.06);border-bottom-color:rgba(255,255,255,.1)}#chat-head b{color:#f2f2f7}#chat-head .tool-btn{background:rgba(255,255,255,.14);color:#f2f2f7}#chat-model{color:#f2f2f7}}

#chat-head{cursor:move;touch-action:none;user-select:none;-webkit-user-select:none}
#chat-resize{position:absolute;left:0;top:0;width:34px;height:34px;cursor:nwse-resize;touch-action:none;z-index:2;border-top-left-radius:26px}
#chat-resize::after{content:"";position:absolute;left:9px;top:9px;width:12px;height:12px;border-left:2.5px solid rgba(0,0,0,.28);border-top:2.5px solid rgba(0,0,0,.28);border-top-left-radius:8px}
@media (prefers-color-scheme:dark){#chat-resize::after{border-color:rgba(255,255,255,.4)}}

#chat-grip{font-size:18px;opacity:.45;cursor:move;padding:2px 2px 2px 14px}
#chat-head{padding-left:4px}
</style>
</head>
<body data-pane="list">
<div id="bg-layer"></div>
<div id="bg-overlay"></div>

<div id="auth" class="hidden">
  <div class="auth-card">
    <div class="auth-icon">
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 180 180" width="64" height="64"><defs><linearGradient id="y" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffe14d"/><stop offset="1" stop-color="#ffc400"/></linearGradient><clipPath id="r"><rect width="180" height="180" rx="40"/></clipPath></defs><g clip-path="url(#r)"><rect width="180" height="180" fill="#f7f7f5"/><rect width="180" height="58" fill="url(#y)"/><line x1="10" y1="50" x2="170" y2="50" stroke="#fff" stroke-width="3" stroke-dasharray="7 6" stroke-linecap="round"/><g stroke="#b9b9be" stroke-width="2.4" stroke-linecap="round"><line x1="22" y1="88" x2="158" y2="88"/><line x1="22" y1="118" x2="158" y2="118"/><line x1="22" y1="148" x2="158" y2="148"/></g></g></svg>
    </div>
    <h1 id="auth-title">备忘录</h1>
    <p id="auth-desc">输入密码继续</p>
    <div id="setup-fields" class="hidden">
      <input id="setup-code" type="text" placeholder="设置码（首次设置时需要）" autocomplete="off">
    </div>
    <input id="auth-password" type="password" placeholder="密码" autocomplete="current-password">
    <div id="setup-confirm" class="hidden">
      <input id="auth-password2" type="password" placeholder="再输入一次新密码" autocomplete="new-password">
    </div>
    <button id="auth-btn" class="btn-primary">解锁</button>
    <button id="auth-passkey" class="btn-ghost hidden" style="width:100%;height:48px;border-radius:999px;margin-top:12px;font-size:16px;font-weight:600">使用通行密钥解锁</button>
    <p id="auth-error" class="auth-error"></p>
  </div>
</div>

<div id="app" class="hidden">
  <header id="topbar">
    <div class="brand"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 180 180" width="30" height="30"><defs><linearGradient id="y2" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffe14d"/><stop offset="1" stop-color="#ffc400"/></linearGradient><clipPath id="r2"><rect width="180" height="180" rx="40"/></clipPath></defs><g clip-path="url(#r2)"><rect width="180" height="180" fill="#f7f7f5"/><rect width="180" height="58" fill="url(#y2)"/><line x1="10" y1="50" x2="170" y2="50" stroke="#fff" stroke-width="3" stroke-dasharray="7 6" stroke-linecap="round"/><g stroke="#b9b9be" stroke-width="2.4" stroke-linecap="round"><line x1="22" y1="88" x2="158" y2="88"/><line x1="22" y1="118" x2="158" y2="118"/><line x1="22" y1="148" x2="158" y2="148"/></g></g></svg>备忘录<span class="brand-sub">note.qaqfl.xyz</span></div>
    <div class="search-box"><span style="display:flex"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="16.5" y1="16.5" x2="21" y2="21"/></svg></span><input id="search" type="search" placeholder="搜索备忘录"></div>
    <span class="top-spacer"></span>
    <button id="top-new-note" class="top-btn primary">新建</button>
    <button id="top-settings-btn" class="top-btn ghost"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px;margin-right:5px"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v2.6M12 18.6v2.6M2.8 12h2.6M18.6 12h2.6M5.2 5.2l1.8 1.8M17 17l1.8 1.8M18.8 5.2L17 7M7 17l-1.8 1.8"/></svg>设置</button>
  </header>
  <div id="main-grid">
  <aside id="sidebar" class="card">
    <div class="side-title">文件夹</div>
    <div id="notebook-list"></div>
    <div class="side-foot">
      <button id="new-notebook-btn"><span>＋</span>新建文件夹</button>
      <button id="settings-btn" class="small"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px;margin-right:5px"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v2.6M12 18.6v2.6M2.8 12h2.6M18.6 12h2.6M5.2 5.2l1.8 1.8M17 17l1.8 1.8M18.8 5.2L17 7M7 17l-1.8 1.8"/></svg>设置</button>
    </div>
  </aside>

  <section id="list-pane" class="card">
    <div id="list-head">
      <button id="back-folders">‹ 记事本</button>
      <h1 id="list-title">备忘录</h1>
    </div>
    <div id="note-list"></div>
    <div id="new-note-bar">
      <span id="note-count"></span>
      <button id="new-note-btn" title="新建备忘录"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg></button>
    </div>
  </section>

  <main id="editor-pane" class="card">
    <div id="toolbar">
      <button id="back-btn" class="tool-btn" title="返回">‹ 返回</button>
      <span class="spacer"></span>
      <span id="save-status"></span>
      <button class="tool-btn mode-btn" data-mode="edit">编辑</button>
      <button class="tool-btn mode-btn" data-mode="split">分栏</button>
      <button class="tool-btn mode-btn" data-mode="preview">预览</button>
      <button id="pin-btn" class="tool-btn" title="置顶">📌</button>
      <select id="move-select" title="移动到记事本"></select>
      <button id="export-btn" class="tool-btn" title="导出 Markdown">⬇</button>
      <button id="restore-btn" class="tool-btn hidden" title="恢复这篇备忘录">↩ 恢复</button>
      <button id="delete-btn" class="tool-btn" title="删除">🗑</button>
    </div>
    <div id="format-bar">
      <button class="tool-btn fmt" data-fmt="bold" title="粗体"><b>B</b></button>
      <button class="tool-btn fmt" data-fmt="italic" title="斜体"><i>I</i></button>
      <button class="tool-btn fmt" data-fmt="strike" title="删除线"><s>S</s></button>
      <button class="tool-btn fmt" data-fmt="h2" title="标题">H</button>
      <button class="tool-btn fmt" data-fmt="check" title="清单">☑</button>
      <button class="tool-btn fmt" data-fmt="code" title="代码">&lt;/&gt;</button>
      <button class="tool-btn fmt" data-fmt="math" title="公式">∑</button>
      <button class="tool-btn fmt" data-fmt="table" title="表格">▦</button>
      <button class="tool-btn fmt" data-fmt="fold" title="折叠框（洛谷）">折叠</button>
      <button class="tool-btn fmt" data-fmt="align" title="居中排版（洛谷）">居中</button>
    </div>
    <div id="format-hover"></div>
    <div id="sync-banner" class="hidden">
      <span>其他设备上有更新。</span>
      <button id="sync-refresh">立即同步</button>
    </div>
    <button id="chat-fab" class="hidden" title="AI 聊天">✦</button>
    <div id="chat-panel" class="hidden">
      <div id="chat-resize" title="拖动缩放"></div>
      <div id="chat-head">
        <span id="chat-grip" title="拖动移动">⠿</span><b>DeepSeek</b>
        <select id="chat-model">
          <option value="deepseek-chat">快速模式</option>
          <option value="deepseek-reasoner">深度思考（理科）</option>
        </select>
        <button id="chat-clear" class="tool-btn" title="清空对话">清空</button>
        <button id="chat-close" class="tool-btn" title="关闭">✕</button>
      </div>
      <div id="chat-msgs"></div>
      <div id="chat-input-row">
        <textarea id="chat-input" rows="1" placeholder="问点什么…（Enter 发送）"></textarea>
        <button id="chat-send">发送</button>
      </div>
    </div>
    <div id="trash-panel" class="hidden"></div>
    <div id="editor-empty" class="hidden">
      <div class="big">没有选中的备忘录</div>
      <div>从左侧选一篇，或者新建一篇开始写。<br>支持 Markdown 与 LaTeX 公式。</div>
    </div>
    <div id="editor-scroll">
      <div id="editor-inner">
        <input id="note-title" type="text" placeholder="标题">
        <div id="note-date"></div>
        <div id="edit-area">
          <textarea id="note-body" placeholder="开始写吧…&#10;&#10;Markdown：**粗体**、# 标题、- [ ] 清单&#10;LaTeX：$E=mc^2$ 或 $$ 独立公式 $$"></textarea>
          <div id="preview"></div>
        </div>
      </div>
    </div>
  </main>
  </div>
  <div id="mobile-bar">
    <div class="search-box"><span style="display:flex"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="16.5" y1="16.5" x2="21" y2="21"/></svg></span><input id="mobile-search" type="search" placeholder="搜索"></div>
    <button id="mobile-compose" title="新建备忘录"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg></button>
  </div>
</div>

<div id="ctx-menu" class="hidden"></div>
<div id="modal-back" class="hidden"><div class="modal" id="modal-box"></div></div>

<script src="https://cdn.jsdelivr.net/npm/marked@12.0.2/marked.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/dompurify@3.1.6/dist/purify.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/katex@0.16.11/dist/katex.min.js"></script>
<script src="https://cdn.jsdelivr.net/gh/highlightjs/cdn-release@11.9.0/build/highlight.min.js"></script>
<script>
"use strict";
var state = { rev: 0, notebooks: [], notes: [] };
var view = "all"; // all | trash | notebookId
var selectedId = null;
var mode = window.innerWidth > 820 ? "split" : "edit";
var dirty = false, saving = false, saveTimer = null, lastInputAt = 0;
var needsSetup = false;
var hasPasskey = false;

function $(id){ return document.getElementById(id); }
function esc(s){ return String(s == null ? "" : s).replace(/[&<>"']/g, function(c){
  return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]; }); }
function api(path, opts){
  opts = opts || {};
  return fetch(path, {
    method: opts.method || "GET",
    headers: { "Content-Type": "application/json" },
    body: opts.body ? JSON.stringify(opts.body) : undefined
  }).then(function(res){
    return res.json().catch(function(){ return {}; }).then(function(data){
      if (!res.ok) throw new Error(data.error || ("请求失败 " + res.status));
      return data;
    });
  });
}
function fmtDate(iso){
  var d = new Date(iso), now = new Date();
  function pad(n){ return (n < 10 ? "0" : "") + n; }
  var time = pad(d.getHours()) + ":" + pad(d.getMinutes());
  if (d.toDateString() === now.toDateString()) return time;
  var y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return "昨天 " + time;
  if (d.getFullYear() === now.getFullYear())
    return (d.getMonth() + 1) + "月" + d.getDate() + "日 " + time;
  return d.getFullYear() + "年" + (d.getMonth() + 1) + "月" + d.getDate() + "日";
}
function noteTitle(n){
  if (n.title && n.title.trim()) return n.title.trim();
  var lines = (n.body || "").split("\\n");
  for (var i = 0; i < lines.length; i++){
    var t = lines[i].replace(/^#+\\s*/, "").trim();
    if (t) return t;
  }
  return "新建备忘录";
}
function notePreview(n){
  var lines = (n.body || "").split("\\n"), out = [];
  for (var i = 0; i < lines.length; i++){
    var t = lines[i].replace(/[#>*\\x60\\-]/g, "").trim();
    if (t) out.push(t);
    if (out.length >= 2) break;
  }
  var s = out.join(" ");
  if (n.title && s.indexOf(n.title.trim()) === 0) s = s.slice(n.title.trim().length).trim();
  return s || "无附加文本";
}
function visibleNotes(){
  var q = $("search").value.trim().toLowerCase();
  var list = state.notes.filter(function(n){
    if (view === "trash") { if (!n.deletedAt) return false; }
    else {
      if (n.deletedAt) return false;
      if (view !== "all" && n.notebookId !== view) return false;
    }
    if (q && (noteTitle(n) + " " + (n.body || "")).toLowerCase().indexOf(q) < 0) return false;
    return true;
  });
  list.sort(function(a, b){
    if (!!a.pinned !== !!b.pinned) return a.pinned ? -1 : 1;
    return new Date(b.updatedAt) - new Date(a.updatedAt);
  });
  return list;
}
function currentNote(){
  for (var i = 0; i < state.notes.length; i++)
    if (state.notes[i].id === selectedId) return state.notes[i];
  return null;
}
function setPane(p){ document.body.setAttribute("data-pane", p); }
function setSaveStatus(t){ $("save-status").textContent = t; }

var folderSvg = '<svg width="27" height="27" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>';
var trashSvg = '<svg width="27" height="27" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M4 7h16M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2m3 0-1 13a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1L6 7m4 4v6m4-6v6"/></svg>';
var expandedViews = { all: true };
function notesForView(id){
  var q = $("search").value.trim().toLowerCase();
  var list = state.notes.filter(function(n){
    if (id === "trash") { if (!n.deletedAt) return false; }
    else {
      if (n.deletedAt) return false;
      if (id !== "all" && n.notebookId !== id) return false;
    }
    if (q && (noteTitle(n) + " " + (n.body || "")).toLowerCase().indexOf(q) < 0) return false;
    return true;
  });
  list.sort(function(a, b){
    if (!!a.pinned !== !!b.pinned) return a.pinned ? -1 : 1;
    return new Date(b.updatedAt) - new Date(a.updatedAt);
  });
  return list;
}
function renderSidebar(){
  var counts = { all: 0, trash: 0 };
  state.notebooks.forEach(function(nb){ counts[nb.id] = 0; });
  state.notes.forEach(function(n){
    if (n.deletedAt) counts.trash++;
    else { counts.all++; if (counts[n.notebookId] != null) counts[n.notebookId]++; }
  });
  var searching = !!$("search").value.trim();
  var html = "";
  html += treeFolder("all", "全部备忘录", counts.all, false, searching);
  state.notebooks.forEach(function(nb){
    html += treeFolder(nb.id, nb.name, counts[nb.id] || 0, true, searching);
  });
  html += treeFolder("trash", "最近删除", counts.trash, false, searching);
  $("notebook-list").innerHTML = html;
  $("notebook-list").querySelectorAll(".nb-item").forEach(function(el){
    el.addEventListener("click", function(e){
      if (e.target.closest(".nb-actions")) return;
      var id = el.getAttribute("data-view");
      view = id;
      if (id === "trash") {
        selectedId = null;
        renderAll();
        setPane("editor");
        return;
      }
      expandedViews[id] = !expandedViews[id];
      renderAll();
    });
    el.addEventListener("contextmenu", function(e){
      e.preventDefault();
      folderMenu(el.getAttribute("data-view"), e.clientX, e.clientY);
    });
    addLongPress(el, function(x, y){
      folderMenu(el.getAttribute("data-view"), x, y);
    });
  });
  $("notebook-list").querySelectorAll(".tree-note").forEach(function(el){
    el.addEventListener("click", function(){
      selectNote(el.getAttribute("data-id"));
    });
    el.addEventListener("contextmenu", function(e){
      e.preventDefault();
      noteMenu(el.getAttribute("data-id"), e.clientX, e.clientY);
    });
    addLongPress(el, function(x, y){
      noteMenu(el.getAttribute("data-id"), x, y);
    });
  });
  $("notebook-list").querySelectorAll("[data-act]").forEach(function(btn){
    btn.addEventListener("click", function(e){
      e.stopPropagation();
      var id = btn.getAttribute("data-id"), act = btn.getAttribute("data-act");
      var nb = state.notebooks.find(function(x){ return x.id === id; });
      if (!nb) return;
      if (act === "rename") renameNotebook(nb);
      if (act === "delete") deleteNotebook(nb);
    });
  });
  var sel = $("move-select"), cur = currentNote();
  sel.innerHTML = state.notebooks.map(function(nb){
    return '<option value="' + esc(nb.id) + '">' + esc(nb.name) + "</option>";
  }).join("");
  if (cur) sel.value = cur.notebookId;
}
function treeFolder(id, name, count, editable, searching){
  var notes = notesForView(id);
  var open = id === "trash" ? false : (searching ? notes.length > 0 : !!expandedViews[id]);
  var actions = "";
  if (editable) {
    actions = '<span class="nb-actions">' +
      '<button class="icon-btn" data-act="rename" data-id="' + esc(id) + '" title="重命名">✎</button>' +
      (id !== "default"
        ? '<button class="icon-btn" data-act="delete" data-id="' + esc(id) + '" title="删除文件夹">✕</button>'
        : "") +
      "</span>";
  }
  var html = '<div class="nb-item' + (view === id ? " active" : "") + (open ? " open" : "") +
    '" data-view="' + esc(id) + '" role="button">' +
    '<span class="nb-icon">' + (id === "trash" ? trashSvg : folderSvg) + "</span>" +
    '<span class="nb-name">' + esc(name) + "</span>" + actions +
    '<span class="nb-count">' + count + '</span><span class="nb-chevron">›</span></div>';
  if (open) {
    html += '<div class="tree-notes">';
    if (!notes.length) {
      html += '<div class="tree-empty">' +
        (id === "trash" ? "最近删除里没有备忘录" : "这里还没有备忘录") + "</div>";
    } else {
      html += notes.map(function(n){
        return '<div class="tree-note' + (n.id === selectedId ? " active" : "") +
          '" data-id="' + esc(n.id) + '" role="button">' +
          '<span class="tree-note-icon">📄</span>' +
          '<span class="tree-note-main"><span class="tree-note-title">' +
          (n.pinned ? '<span class="pin-mark">📌</span>' : "") + esc(noteTitle(n)) +
          '</span><span class="tree-note-meta">' + esc(fmtDate(n.updatedAt)) + "　" +
          esc(notePreview(n)) + "</span></span></div>";
      }).join("");
    }
    html += "</div>";
  }
  return html;
}
function addLongPress(el, fn){
  var timer = null, sx = 0, sy = 0;
  el.addEventListener("touchstart", function(e){
    var t = e.touches[0]; sx = t.clientX; sy = t.clientY;
    timer = setTimeout(function(){ fn(sx, sy); }, 550);
  }, { passive: true });
  ["touchend", "touchmove", "touchcancel"].forEach(function(ev){
    el.addEventListener(ev, function(){ clearTimeout(timer); }, { passive: true });
  });
}
function showCtxMenu(x, y, items){
  var menu = $("ctx-menu");
  menu.innerHTML = items.map(function(it, i){
    return '<button class="ctx-item' + (it.danger ? " danger" : "") +
      '" data-i="' + i + '">' + esc(it.label) + "</button>";
  }).join("");
  menu.classList.remove("hidden");
  var w = 210, h = items.length * 44 + 12;
  menu.style.left = Math.min(x, window.innerWidth - w - 10) + "px";
  menu.style.top = Math.min(y, window.innerHeight - h - 10) + "px";
  menu.querySelectorAll(".ctx-item").forEach(function(btn){
    btn.addEventListener("click", function(){
      hideCtxMenu();
      items[Number(btn.getAttribute("data-i"))].fn();
    });
  });
}
function hideCtxMenu(){ $("ctx-menu").classList.add("hidden"); }
document.addEventListener("click", function(e){
  if (!e.target.closest("#ctx-menu")) hideCtxMenu();
});
document.addEventListener("keydown", function(e){
  if (e.key === "Escape") hideCtxMenu();
});
function noteMenu(id, x, y){
  var n = state.notes.find(function(v){ return v.id === id; });
  if (!n) return;
  if (n.deletedAt) {
    showCtxMenu(x, y, [
      { label: "打开", fn: function(){ selectNote(id); } },
      { label: "恢复", fn: function(){ restoreNote(n); } },
      { label: "彻底删除", danger: true, fn: function(){ permanentDeleteNote(n); } }
    ]);
    return;
  }
  showCtxMenu(x, y, [
    { label: "打开", fn: function(){ selectNote(id); } },
    { label: n.pinned ? "取消置顶" : "置顶", fn: function(){ togglePin(n); } },
    { label: "重命名", fn: function(){ renameNote(n); } },
    { label: "删除", danger: true, fn: function(){ trashNote(n); } }
  ]);
}
function folderMenu(id, x, y){
  var nb = state.notebooks.find(function(v){ return v.id === id; });
  var items = [];
  if (id !== "trash") {
    items.push({ label: "新建备忘录", fn: function(){
      view = id; expandedViews[id] = true; newNote();
    }});
  }
  if (nb) {
    items.push({ label: "重命名", fn: function(){ renameNotebook(nb); } });
    if (id !== "default") {
      items.push({ label: "删除文件夹", danger: true,
        fn: function(){ deleteNotebook(nb); } });
    }
  }
  if (items.length) showCtxMenu(x, y, items);
}
function togglePin(n){
  api("/api/notes/" + encodeURIComponent(n.id),
    { method: "PATCH", body: { pinned: !n.pinned } })
    .then(function(data){
      state.rev = data.rev;
      n.pinned = data.note.pinned;
      renderAll();
    }).catch(function(e){ showModal("操作失败", e.message); });
}
function renameNote(n){
  showModal("重命名备忘录", "", {
    okText: "保存",
    fields: [{ placeholder: "标题", value: n.title || "" }],
    onOk: function(values){
      var title = values[0].trim();
      return api("/api/notes/" + encodeURIComponent(n.id),
        { method: "PATCH", body: { title: title } })
        .then(function(data){
          state.rev = data.rev;
          n.title = data.note.title;
          n.updatedAt = data.note.updatedAt;
          renderAll();
        });
    }
  });
}
function trashNote(n){
  showModal("删除备忘录", "这篇备忘录会移到「最近删除」，之后可以恢复。", {
    okText: "删除", danger: true,
    onOk: function(){
      return flushSave().then(function(){
        return api("/api/notes/" + encodeURIComponent(n.id),
          { method: "PATCH", body: { deleted: true } });
      }).then(function(data){
        state.rev = data.rev;
        var i = state.notes.findIndex(function(v){ return v.id === n.id; });
        if (i >= 0) state.notes[i] = data.note;
        if (selectedId === n.id) selectedId = null;
        renderAll();
      });
    }
  });
}
function restoreNote(n){
  api("/api/notes/" + encodeURIComponent(n.id),
    { method: "PATCH", body: { deleted: false } })
    .then(function(data){
      state.rev = data.rev;
      var i = state.notes.findIndex(function(v){ return v.id === n.id; });
      if (i >= 0) state.notes[i] = data.note;
      renderAll();
    }).catch(function(e){ showModal("操作失败", e.message); });
}
function permanentDeleteNote(n){
  showModal("彻底删除", "这篇备忘录会被永久删除，无法恢复。", {
    okText: "彻底删除", danger: true,
    onOk: function(){
      return api("/api/notes/" + encodeURIComponent(n.id), { method: "DELETE" })
        .then(function(data){
          state.rev = data.rev;
          state.notes = state.notes.filter(function(v){ return v.id !== n.id; });
          if (selectedId === n.id) selectedId = null;
          renderAll();
        });
    }
  });
}
function renderList(){
  var title = "全部备忘录";
  if (view === "trash") title = "最近删除";
  else if (view !== "all") {
    var nb = state.notebooks.find(function(x){ return x.id === view; });
    title = nb ? nb.name : "备忘录";
  }
  $("list-title").textContent = title;
  var list = visibleNotes();
  $("note-count").textContent = list.length + " 篇备忘录";
  if (!list.length) {
    $("note-list").innerHTML = '<div class="list-empty">' +
      (view === "trash" ? "最近删除里没有备忘录" : "这里还没有备忘录<br>点右下角新建一篇") + "</div>";
    return;
  }
  $("note-list").innerHTML = list.map(function(n){
    return '<button class="note-item' + (n.id === selectedId ? " active" : "") +
      '" data-id="' + esc(n.id) + '">' +
      '<div class="n-title">' + (n.pinned ? '<span class="pin-mark">📌</span>' : "") +
      esc(noteTitle(n)) + "</div>" +
      '<div class="n-meta"><b>' + esc(fmtDate(n.updatedAt)) + "</b>　" +
      esc(notePreview(n)) + "</div></button>";
  }).join("");
  $("note-list").querySelectorAll(".note-item").forEach(function(el){
    el.addEventListener("click", function(){ selectNote(el.getAttribute("data-id")); });
  });
}
function renderTrashPanel(){
  var panel = $("trash-panel");
  var show = view === "trash" && !currentNote();
  panel.classList.toggle("hidden", !show);
  $("toolbar").classList.toggle("hidden", show);
  if (show) {
    $("editor-empty").classList.add("hidden");
    $("editor-scroll").classList.add("hidden");
  }
  if (!show) return;
  var notes = notesForView("trash");
  var html = '<button id="trash-back" class="trash-back-btn">‹ 文件夹</button>' +
    '<div class="trash-head"><div><h1>最近删除</h1>' +
    '<p>' + notes.length + ' 篇备忘录，点开可以查看，恢复后回到原来的文件夹。</p></div>' +
    (notes.length
      ? '<button id="empty-trash-btn" class="trash-empty-btn">清空最近删除</button>'
      : "") +
    "</div>";
  if (!notes.length) {
    html += '<div class="trash-none">🗑<div>最近删除是空的</div></div>';
  } else {
    html += '<div class="trash-grid">' + notes.map(function(n, i){
      var nb = state.notebooks.find(function(v){ return v.id === n.notebookId; });
      return '<div class="trash-card" data-id="' + esc(n.id) +
        '" style="animation-delay:' + (i * 45) + 'ms" role="button">' +
        '<div class="trash-card-title">📄 ' + esc(noteTitle(n)) + "</div>" +
        '<div class="trash-card-meta">' + esc(fmtDate(n.deletedAt || n.updatedAt)) +
        " 删除" + (nb ? " · 原在「" + esc(nb.name) + "」" : "") + "</div>" +
        '<div class="trash-card-preview">' + esc(notePreview(n) || "（无内容）") + "</div>" +
        '<div class="trash-card-btns">' +
        '<button class="trash-btn restore" data-act="restore" data-id="' + esc(n.id) + '">↩ 恢复</button>' +
        '<button class="trash-btn danger" data-act="purge" data-id="' + esc(n.id) + '">彻底删除</button>' +
        "</div></div>";
    }).join("") + "</div>";
  }
  panel.innerHTML = html;
  panel.querySelectorAll(".trash-card").forEach(function(el){
    el.addEventListener("click", function(e){
      if (e.target.closest(".trash-btn")) return;
      selectNote(el.getAttribute("data-id"));
    });
    el.addEventListener("contextmenu", function(e){
      e.preventDefault();
      noteMenu(el.getAttribute("data-id"), e.clientX, e.clientY);
    });
  });
  panel.querySelectorAll(".trash-btn").forEach(function(btn){
    btn.addEventListener("click", function(e){
      e.stopPropagation();
      var n = state.notes.find(function(v){ return v.id === btn.getAttribute("data-id"); });
      if (!n) return;
      if (btn.getAttribute("data-act") === "restore") restoreNote(n);
      else permanentDeleteNote(n);
    });
  });
  $("trash-back").addEventListener("click", function(){ setPane("folders"); });
  var emptyBtn = $("empty-trash-btn");
  if (emptyBtn) emptyBtn.addEventListener("click", function(){
    showModal("清空最近删除",
      "最近删除里的 " + notes.length + " 篇备忘录会被永久删除，无法恢复。",
      { okText: "全部彻底删除", danger: true, onOk: function(){
        var chain = Promise.resolve();
        notes.forEach(function(n){
          chain = chain.then(function(){
            return api("/api/notes/" + encodeURIComponent(n.id), { method: "DELETE" })
              .then(function(data){
                state.rev = data.rev;
                state.notes = state.notes.filter(function(v){ return v.id !== n.id; });
              });
          });
        });
        return chain.then(function(){ renderAll(); });
      }});
  });
}
function renderEditor(){
  renderTrashPanel();
  var n = currentNote();
  document.querySelectorAll(".mode-btn").forEach(function(b){
    b.classList.toggle("on", b.getAttribute("data-mode") === mode);
  });
  if (!n) {
    $("editor-empty").classList.toggle("hidden", view === "trash");
    $("editor-scroll").classList.add("hidden");
    $("pin-btn").classList.remove("on");
    return;
  }
  $("editor-empty").classList.add("hidden");
  $("editor-scroll").classList.remove("hidden");
  if (document.activeElement !== $("note-title")) $("note-title").value = n.title || "";
  if (document.activeElement !== $("note-body")) $("note-body").value = n.body || "";
  var readOnly = !!n.deletedAt;
  $("note-title").readOnly = readOnly;
  $("note-body").readOnly = readOnly;
  $("note-date").textContent = fmtDate(n.updatedAt) +
    (readOnly ? " · 已删除，可在最近删除中恢复" : "");
  $("pin-btn").classList.toggle("on", !!n.pinned);
  $("restore-btn").classList.toggle("hidden", !readOnly);
  $("delete-btn").title = readOnly ? "彻底删除" : "移到最近删除";
  var area = $("edit-area");
  area.className = mode === "split" ? "split" : "";
  document.body.setAttribute("data-mode", mode);
  $("note-body").classList.toggle("hidden", mode === "preview");
  $("preview").classList.toggle("hidden", mode === "edit");
  if (mode !== "edit") renderPreview();
  renderSidebarMoveOnly();
}
function renderSidebarMoveOnly(){
  var cur = currentNote();
  if (cur) $("move-select").value = cur.notebookId;
}
function renderAll(){ renderSidebar(); renderEditor(); }

// === Luogu render start ===
var markedReady = false;
function setupMarked(){
  if (markedReady || !window.marked) return;
  markedReady = true;
  marked.setOptions({ breaks: false, gfm: true });
  var renderer = new marked.Renderer();
  // Luogu does not parse raw HTML.
  renderer.html = function(htmlText){ return esc(htmlText); };
  renderer.code = function(code, infostring){
    var info = (infostring || "").trim().split(/\\s+/).filter(Boolean);
    var lang = "", lineNumbers = false, hlStart = -1, hlEnd = -1;
    info.forEach(function(tok){
      if (tok === "line-numbers") lineNumbers = true;
      else if (tok.indexOf("lines=") === 0) {
        var range = tok.slice(6).split("-");
        hlStart = parseInt(range[0], 10);
        hlEnd = range.length > 1 ? parseInt(range[1], 10) : hlStart;
      } else if (!lang) lang = tok;
    });
    lang = (lang || "cpp").toLowerCase();
    var aliases = { "c++": "cpp", "py": "python", "js": "javascript",
      "ts": "typescript", "sh": "bash", "shell": "bash" };
    if (aliases[lang]) lang = aliases[lang];
    function highlight(text){
      if (window.hljs && hljs.getLanguage(lang)) {
        try { return hljs.highlight(text, { language: lang }).value; }
        catch (e) { /* fall through */ }
      }
      return esc(text);
    }
    var body;
    if (lineNumbers || hlStart > 0) {
      var lines = code.replace(/\\n$/, "").split("\\n");
      body = lines.map(function(line, i){
        var n = i + 1;
        var cls = "cl" + (n >= hlStart && n <= hlEnd ? " cl-hl" : "");
        var gutter = lineNumbers ? '<span class="ln">' + n + "</span>" : "";
        return '<span class="' + cls + '">' + gutter +
          (line ? highlight(line) : " ") + "</span>";
      }).join("");
    } else {
      body = highlight(code.replace(/\\n$/, ""));
    }
    return '<pre class="code-block"><code class="hljs language-' + esc(lang) +
      '">' + body + "</code></pre>\\n";
  };
  marked.use({ renderer: renderer });
}
function restoreCode(text, codes){
  return text.replace(/@@CODE(\\d+)@@/g, function(m, i){
    return codes[Number(i)] != null ? codes[Number(i)] : m;
  });
}
function markedChunk(text, codes){
  text = restoreCode(text, codes);
  if (!text.trim()) return "";
  setupMarked();
  if (window.marked) return marked.parse(text);
  return "<p>" + esc(text).replace(/\\n/g, "<br>") + "</p>";
}
function renderBlocks(src, codes){
  var lines = src.split("\\n");
  var out = [], buffer = [];
  function flush(){
    if (buffer.length) {
      out.push(markedChunk(buffer.join("\\n"), codes));
      buffer = [];
    }
  }
  var openRe = /^(:{3,})(align|epigraph|info|success|warning|error)(?:\\[([\\s\\S]*)\\])?(?:\\{([^}]*)\\})?[ \\t]*$/;
  var i = 0;
  while (i < lines.length) {
    var line = lines[i];
    if (/^::cute-table\\{tuack\\}[ \\t]*$/.test(line)) {
      flush();
      out.push("<p>@@CUTETABLE@@</p>");
      i++;
      continue;
    }
    var m = line.match(openRe);
    if (!m) { buffer.push(line); i++; continue; }
    flush();
    var colons = m[1].length, type = m[2], title = m[3] || "", param = m[4] || "";
    var inner = [], depth = 1;
    i++;
    while (i < lines.length) {
      var l = lines[i];
      var closeMatch = l.match(/^(:{3,})[ \\t]*$/);
      if (closeMatch && closeMatch[1].length === colons) { depth--; i++; break; }
      inner.push(l);
      i++;
    }
    var innerHtml = renderBlocks(inner.join("\\n"), codes);
    setupMarked();
    var titleHtml = title && window.marked
      ? marked.parseInline(restoreCode(title, codes)) : esc(title);
    if (type === "align") {
      var align = param === "right" || title === "right" ? "right" : "center";
      out.push('<div class="align-' + align + '">' + innerHtml + "</div>");
    } else if (type === "epigraph") {
      out.push('<blockquote class="epigraph">' + innerHtml +
        (titleHtml ? '<footer class="epigraph-author">' + titleHtml + "</footer>" : "") +
        "</blockquote>");
    } else {
      var defaults = { info: "提示", success: "成功", warning: "警告", error: "错误" };
      var open = /(^|\\s)open(\\s|$)/.test(param) ? " open" : "";
      out.push('<details class="fold fold-' + type + '"' + open + "><summary>" +
        (titleHtml || defaults[type]) + "</summary>" +
        '<div class="fold-body">' + innerHtml + "</div></details>");
    }
  }
  flush();
  return out.join("\\n");
}
function postProcessPreview(){
  var preview = $("preview");
  preview.querySelectorAll("table").forEach(function(table){
    var rows = Array.prototype.slice.call(table.rows);
    var grid = rows.map(function(r){ return Array.prototype.slice.call(r.cells); });
    var owner = grid.map(function(r){ return r.slice(); });
    for (var r = grid.length - 1; r >= 0; r--) {
      for (var c = grid[r].length - 1; c >= 0; c--) {
        var cell = grid[r][c];
        var text = cell.textContent.trim();
        if (text === "^" && r > 0 && owner[r - 1][c]) {
          var above = owner[r - 1][c];
          above.rowSpan = (above.rowSpan || 1) + 1;
          owner[r][c] = above;
          cell.remove();
        } else if (text === "<" && c > 0 && owner[r][c - 1]) {
          var left = owner[r][c - 1];
          left.colSpan = (left.colSpan || 1) + 1;
          owner[r][c] = left;
          cell.remove();
        }
      }
    }
  });
  preview.querySelectorAll("img").forEach(function(img){
    var src = img.getAttribute("src") || "";
    var bv = src.match(/bilibili\\.com\\/video\\/(BV[0-9A-Za-z]+)/);
    var av = src.match(/bilibili\\.com\\/video\\/av(\\d+)/);
    if (!bv && !av) return;
    var wrap = document.createElement("div");
    wrap.className = "bili-wrap";
    var frame = document.createElement("iframe");
    frame.src = "https://player.bilibili.com/player.html?" +
      (bv ? "bvid=" + bv[1] : "aid=" + av[1]) + "&autoplay=0";
    frame.setAttribute("allowfullscreen", "true");
    frame.setAttribute("scrolling", "no");
    frame.setAttribute("frameborder", "0");
    wrap.appendChild(frame);
    img.replaceWith(wrap);
  });
  preview.querySelectorAll("a").forEach(function(a){
    a.setAttribute("target", "_blank");
    a.setAttribute("rel", "noopener noreferrer");
  });
}
// === Luogu render end ===

function renderMarkdownText(src){
  src = src || "";
  var maths = [], codes = [];
  function stashMath(tex, display){
    maths.push({ tex: tex, display: display });
    return "@@MATH" + (maths.length - 1) + "@@";
  }
  function stashCode(raw){
    codes.push(raw);
    return "@@CODE" + (codes.length - 1) + "@@";
  }
  // Protect code first so $...$ and ::: inside code stay literal (Luogu rules).
  src = src.replace(/^(\x60{3,}|~{3,})[^\\n]*\\n[\\s\\S]*?^\\1[ \\t]*$/gm,
    function(m){ return stashCode(m); });
  src = src.replace(/(\x60+)([^\x60\\n]+?)\\1/g,
    function(m){ return stashCode(m); });
  src = src.replace(/\\$\\$([\\s\\S]+?)\\$\\$/g,
    function(m, tex){ return "\\n\\n" + stashMath(tex, true) + "\\n\\n"; });
  src = src.replace(/\\\\\\[([\\s\\S]+?)\\\\\\]/g,
    function(m, tex){ return "\\n\\n" + stashMath(tex, true) + "\\n\\n"; });
  src = src.replace(/\\\\\\((.+?)\\\\\\)/g,
    function(m, tex){ return stashMath(tex, false); });
  src = src.replace(/\\$([^\\s$][^$\\n]*?[^\\s$]|[^\\s$])\\$/g,
    function(m, tex){ return stashMath(tex, false); });
  var html = renderBlocks(src, codes);
  if (window.DOMPurify) html = DOMPurify.sanitize(html);
  html = html.replace(/<li><input([^>]*type="checkbox"[^>]*)>/g,
    '<li class="task"><input$1 disabled>');
  html = html.replace(/<p>@@CUTETABLE@@<\\/p>\\s*<table/g,
    '<table class="cute-table"');
  html = html.replace(/@@MATH(\\d+)@@/g, function(m, i){
    var item = maths[Number(i)];
    if (!item) return m;
    if (window.katex) {
      try {
        var rendered = katex.renderToString(item.tex, {
          displayMode: item.display, throwOnError: false, strict: false
        });
        return item.display
          ? '<div class="math-display">' + rendered + "</div>" : rendered;
      } catch (e) { /* fall through */ }
    }
    return "<code>" + esc(item.tex) + "</code>";
  });
  return html;
}
function renderPreview(){
  $("preview").innerHTML = renderMarkdownText($("note-body").value) ||
    '<p style="color:var(--muted)">预览会显示在这里。写点 Markdown 或公式试试：$E=mc^2$</p>';
  postProcessPreview();
}

function markDirty(){
  dirty = true; lastInputAt = Date.now();
  setSaveStatus("编辑中…");
  if (mode !== "edit") renderPreview();
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveCurrent, 700);
}
function saveCurrent(){
  var n = currentNote();
  if (!n || !dirty || saving) return Promise.resolve();
  saving = true;
  var payload = { title: $("note-title").value, body: $("note-body").value };
  setSaveStatus("保存中…");
  return api("/api/notes/" + encodeURIComponent(n.id), { method: "PATCH", body: payload })
    .then(function(data){
      state.rev = data.rev;
      var idx = state.notes.findIndex(function(x){ return x.id === n.id; });
      var stillTyping = $("note-title").value !== payload.title ||
        $("note-body").value !== payload.body;
      if (idx >= 0) {
        var keepTitle = $("note-title").value, keepBody = $("note-body").value;
        state.notes[idx] = data.note;
        if (stillTyping) { state.notes[idx].title = keepTitle; state.notes[idx].body = keepBody; }
      }
      dirty = stillTyping;
      saving = false;
      setSaveStatus(dirty ? "编辑中…" : "已保存 · " + fmtDate(new Date().toISOString()));
      renderList(); renderSidebar();
      if (dirty) { clearTimeout(saveTimer); saveTimer = setTimeout(saveCurrent, 700); }
    })
    .catch(function(e){
      saving = false;
      setSaveStatus("保存失败，稍后重试");
      clearTimeout(saveTimer); saveTimer = setTimeout(saveCurrent, 4000);
    });
}
function flushSave(){ clearTimeout(saveTimer); return saveCurrent(); }

function selectNote(id){
  var prev = currentNote();
  flushSave().then(function(){
    if (prev && prev.id !== id && !prev.deletedAt &&
        !(prev.title || "").trim() && !(prev.body || "").trim()) {
      api("/api/notes/" + encodeURIComponent(prev.id), { method: "DELETE" })
        .then(function(data){
          state.rev = data.rev;
          state.notes = state.notes.filter(function(x){ return x.id !== prev.id; });
          renderAll();
        }).catch(function(){});
    }
  });
  selectedId = id;
  dirty = false;
  setSaveStatus("");
  renderAll();
  var inner = $("editor-inner");
  inner.classList.remove("open-anim");
  void inner.offsetWidth;
  inner.classList.add("open-anim");
  $("editor-scroll").scrollTop = 0;
  setPane("editor");
}
function newNote(){
  var notebookId = (view !== "all" && view !== "trash") ? view : "default";
  flushSave().then(function(){
    return api("/api/notes", { method: "POST", body: { notebookId: notebookId } });
  }).then(function(data){
    state.rev = data.rev;
    state.notes.push(data.note);
    if (view === "trash") view = "all";
    expandedViews[notebookId] = true;
    if (view === "all") expandedViews.all = true;
    selectedId = data.note.id;
    renderAll();
    setPane("editor");
    setTimeout(function(){ $("note-title").focus(); }, 50);
  }).catch(function(e){ showModal("新建失败", e.message); });
}

function showModal(title, text, opts){
  opts = opts || {};
  var box = $("modal-box");
  var fields = (opts.fields || []).map(function(f, i){
    return '<input id="modal-f' + i + '" type="' + (f.type || "text") +
      '" placeholder="' + esc(f.placeholder || "") + '" value="' + esc(f.value || "") + '">';
  }).join("");
  box.innerHTML = "<h2>" + esc(title) + "</h2>" +
    (text ? "<p>" + esc(text) + "</p>" : "") + fields +
    '<p class="auth-error" id="modal-error"></p>' +
    '<div class="modal-btns"><button class="btn-ghost" id="modal-cancel">取消</button>' +
    '<button class="' + (opts.danger ? "btn-danger" : "btn-accent") + '" id="modal-ok">' +
    esc(opts.okText || "确定") + "</button></div>";
  $("modal-back").classList.remove("hidden");
  var first = box.querySelector("input");
  if (first) setTimeout(function(){ first.focus(); first.select(); }, 50);
  function close(){ $("modal-back").classList.add("hidden"); }
  $("modal-cancel").onclick = close;
  $("modal-back").onclick = function(e){ if (e.target === $("modal-back")) close(); };
  function submit(){
    var values = (opts.fields || []).map(function(f, i){ return $("modal-f" + i).value; });
    var result = opts.onOk ? opts.onOk(values) : null;
    if (result && result.then) {
      result.then(close).catch(function(e){ $("modal-error").textContent = e.message; });
    } else if (result !== false) close();
  }
  $("modal-ok").onclick = submit;
  box.querySelectorAll("input").forEach(function(inp){
    inp.addEventListener("keydown", function(e){ if (e.key === "Enter") submit(); });
  });
}
function newNotebook(){
  showModal("新建记事本", "", {
    fields: [{ placeholder: "记事本名称" }], okText: "创建",
    onOk: function(values){
      var name = values[0].trim();
      if (!name) throw new Error("名称不能为空");
      return api("/api/notebooks", { method: "POST", body: { name: name } })
        .then(function(data){
          state.rev = data.rev;
          state.notebooks.push(data.notebook);
          view = data.notebook.id; selectedId = null;
          renderAll(); setPane("folders");
        });
    }
  });
}
function renameNotebook(nb){
  showModal("重命名记事本", "", {
    fields: [{ placeholder: "记事本名称", value: nb.name }], okText: "保存",
    onOk: function(values){
      var name = values[0].trim();
      if (!name) throw new Error("名称不能为空");
      return api("/api/notebooks/" + encodeURIComponent(nb.id),
        { method: "PATCH", body: { name: name } })
        .then(function(data){
          state.rev = data.rev;
          var i = state.notebooks.findIndex(function(x){ return x.id === nb.id; });
          if (i >= 0) state.notebooks[i] = data.notebook;
          renderAll();
        });
    }
  });
}
function deleteNotebook(nb){
  showModal("删除记事本", "「" + nb.name + "」会被删除，里面的备忘录会移到默认记事本，不会丢失。", {
    okText: "删除", danger: true,
    onOk: function(){
      return api("/api/notebooks/" + encodeURIComponent(nb.id), { method: "DELETE" })
        .then(function(data){
          state.rev = data.rev;
          state.notebooks = state.notebooks.filter(function(x){ return x.id !== nb.id; });
          state.notes.forEach(function(n){ if (n.notebookId === nb.id) n.notebookId = "default"; });
          if (view === nb.id) view = "all";
          renderAll();
        });
    }
  });
}

function insertFormat(kind){
  var ta = $("note-body");
  var start = ta.selectionStart, end = ta.selectionEnd;
  var sel = ta.value.slice(start, end);
  var before = "", after = "", text = sel, cursor = null;
  if (kind === "bold") { before = "**"; after = "**"; text = sel || "粗体"; }
  else if (kind === "italic") { before = "*"; after = "*"; text = sel || "斜体"; }
  else if (kind === "strike") { before = "~~"; after = "~~"; text = sel || "删除线"; }
  else if (kind === "h2") { before = "\\n## "; text = sel || "标题"; after = "\\n"; }
  else if (kind === "check") { before = "\\n- [ ] "; text = sel || "待办事项"; after = "\\n"; }
  else if (kind === "code") { before = "\\n\\x60\\x60\\x60\\n"; text = sel || "code"; after = "\\n\\x60\\x60\\x60\\n"; }
  else if (kind === "math") { before = "$"; text = sel || "E = mc^2"; after = "$"; }
  else if (kind === "table") {
    before = "\\n| 列一 | 列二 |\\n| --- | --- |\\n| ";
    text = sel || "内容"; after = " | 内容 |\\n";
  }
  else if (kind === "fold") { before = "\\n::::info[标题]\\n"; text = sel || "折叠内容"; after = "\\n::::\\n"; }
  else if (kind === "align") { before = "\\n:::align{center}\\n"; text = sel || "居中内容"; after = "\\n:::\\n"; }
  ta.value = ta.value.slice(0, start) + before + text + after + ta.value.slice(end);
  cursor = start + before.length + text.length;
  ta.focus(); ta.setSelectionRange(cursor, cursor);
  var n = currentNote(); if (n) n.body = ta.value;
  markDirty();
}

function applyState(newState, keepSelection){
  state = newState;
  if (!keepSelection || !currentNote()) {
    var list = visibleNotes();
    selectedId = list.length ? list[0].id : null;
  }
  dirty = false;
  $("sync-banner").classList.add("hidden");
  renderAll();
}
function pollSync(){
  if ($("app").classList.contains("hidden")) return;
  api("/api/state").then(function(data){
    if (data.state.rev === state.rev) return;
    var idle = !dirty && !saving && Date.now() - lastInputAt > 3000;
    if (idle) applyState(data.state, true);
    else $("sync-banner").classList.remove("hidden");
  }).catch(function(){});
}

// === Settings + custom background ===
var appSettings = { backgroundUrl: "", imageDataUrl: "", opacity: 0.55, blur: 0, glass: 0.55, updatedAt: 0 };
var pendingBgImage = null; // data URL waiting to be saved
var BG_LOCAL_KEY = "qaqfl-notes-bg-v1"; // background is per-device, not synced
function readLocalBg(){
  try {
    var raw = localStorage.getItem(BG_LOCAL_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (e) { return null; }
}
function writeLocalBg(bg){
  localStorage.setItem(BG_LOCAL_KEY, JSON.stringify(bg));
}
function bgImageSrc(s){
  return s.imageDataUrl || s.backgroundUrl || "";
}
function applyBackground(s){
  var src = bgImageSrc(s);
  var layer = $("bg-layer"), overlay = $("bg-overlay");
  if (src) {
    layer.style.backgroundImage = 'url("' + src.replace(/"/g, "%22") + '")';
    document.documentElement.style.backgroundImage =
      'url("' + src.replace(/"/g, "%22") + '")';
    document.documentElement.style.backgroundSize = "cover";
    document.documentElement.style.backgroundPosition = "center";
    document.body.style.backgroundImage =
      'url("' + src.replace(/"/g, "%22") + '")';
    document.body.style.backgroundSize = "cover";
    document.body.style.backgroundPosition = "center";
    layer.style.filter = s.blur > 0 ? "blur(" + s.blur + "px)" : "";
    overlay.style.opacity = String(s.opacity != null ? s.opacity : 0.55);
    document.body.classList.add("has-bg");
  } else {
    layer.style.backgroundImage = "";
    document.documentElement.style.backgroundImage = "";
    document.body.style.backgroundImage = "";
    layer.style.filter = "";
    overlay.style.opacity = "0";
    document.body.classList.remove("has-bg");
  }
}
function applyGlass(v){
  var g = v != null ? v : 0.55;
  document.documentElement.style.setProperty("--glass-alpha", String(g));
}
function loadSettings(){
  var local = readLocalBg();
  if (local) {
    appSettings.backgroundUrl = local.backgroundUrl || "";
    appSettings.imageDataUrl = local.imageDataUrl || "";
    appSettings.opacity = local.opacity != null ? local.opacity : 0.55;
    appSettings.blur = local.blur || 0;
    applyBackground(appSettings);
  }
  return api("/api/settings").then(function(data){
    appSettings.glass = data.settings.glass;
    applyGlass(appSettings.glass);
    if (!local && (data.settings.backgroundUrl || data.settings.hasUpload)) {
      // One-time migration of the old synced background to this device.
      appSettings.opacity = data.settings.opacity;
      appSettings.blur = data.settings.blur;
      if (data.settings.backgroundUrl) {
        appSettings.backgroundUrl = data.settings.backgroundUrl;
        writeLocalBg({ backgroundUrl: appSettings.backgroundUrl, imageDataUrl: "",
          opacity: appSettings.opacity, blur: appSettings.blur });
        applyBackground(appSettings);
      } else {
        fetch("/api/background-image").then(function(r){ return r.blob(); })
          .then(function(blob){
            var reader = new FileReader();
            reader.onload = function(){
              appSettings.imageDataUrl = reader.result;
              try {
                writeLocalBg({ backgroundUrl: "", imageDataUrl: reader.result,
                  opacity: appSettings.opacity, blur: appSettings.blur });
              } catch (e) { /* too large for local storage; keep for session */ }
              applyBackground(appSettings);
            };
            reader.readAsDataURL(blob);
          }).catch(function(){});
      }
    }
  }).catch(function(){ /* keep local background */ });
}
function openSettings(){
  pendingBgImage = null;
  var box = $("modal-box");
  var src = bgImageSrc(appSettings);
  box.innerHTML =
    "<h2>设置</h2>" +
    "<p>背景图只保存在这台设备上，不同步到其他设备，每台设备可以单独设置。</p>" +
    '<div id="bg-preview">' + (src ? "" : "暂无背景图") + "</div>" +
    '<button id="set-bg-upload" class="btn-accent upload-btn">🖼 从相册选择图片上传</button>' +
    '<input id="set-bg-file" type="file" accept="image/*" class="hidden">' +
    '<p id="set-bg-status" class="upload-status"></p>' +
    '<label>或填背景图链接</label>' +
    '<input id="set-bg-url" type="url" placeholder="https://example.com/bg.jpg" value="' +
      esc(appSettings.backgroundUrl || "") + '">' +
    '<label>遮罩强度 <span id="set-opacity-val"></span></label>' +
    '<input id="set-bg-opacity" type="range" min="0" max="1" step="0.01">' +
    '<label>背景模糊 <span id="set-blur-val"></span></label>' +
    '<input id="set-bg-blur" type="range" min="0" max="20" step="0.5">' +
    '<label>液态玻璃浓度 <span id="set-glass-val"></span>（越低越透明）</label>' +
    '<input id="set-glass" type="range" min="0.01" max="1" step="0.01">' +
    '<p class="auth-error" id="modal-error"></p>' +
    '<div class="modal-btns">' +
    '<button class="btn-ghost" id="set-bg-clear">清除背景</button>' +
    '<button class="btn-ghost" id="set-cancel">取消</button>' +
    '<button class="btn-accent" id="set-save">保存</button></div>' +
    '<div class="settings-sep"></div>' +
    '<label>账号</label>' +
    '<div id="set-passkey-list" style="font-size:14px"></div>' +
    '<div class="settings-row" style="margin:10px 0">' +
    '<button class="btn-ghost" id="set-add-passkey">添加通行密钥（Face ID）</button></div>' +
    '<div class="settings-row">' +
    '<button class="btn-ghost" id="set-change-pass">修改密码</button>' +
    '<button class="btn-ghost" id="set-logout">锁定 / 退出</button></div>';
  $("modal-back").classList.remove("hidden");
  var preview = $("bg-preview");
  function refreshPreview(){
    var url = $("set-bg-url").value.trim();
    var img = pendingBgImage || url || src;
    preview.style.backgroundImage = img ? 'url("' + img.replace(/"/g, "%22") + '")' : "";
    preview.textContent = img ? "" : "暂无背景图";
    $("set-opacity-val").textContent =
      Math.round(Number($("set-bg-opacity").value) * 100) + "%";
    $("set-blur-val").textContent = $("set-bg-blur").value + "px";
    $("set-glass-val").textContent =
      Math.round(Number($("set-glass").value) * 100) + "%";
    applyGlass(Number($("set-glass").value));
    // Live-apply so the user sees the effect behind the dialog.
    applyBackground({
      backgroundUrl: pendingBgImage ? "" : url,
      imageDataUrl: pendingBgImage || (!url ? appSettings.imageDataUrl : ""),
      opacity: Number($("set-bg-opacity").value),
      blur: Number($("set-bg-blur").value)
    });
  }
  $("set-bg-opacity").value = appSettings.opacity != null ? appSettings.opacity : 0.55;
  $("set-bg-blur").value = appSettings.blur || 0;
  $("set-glass").value = appSettings.glass != null ? appSettings.glass : 0.55;
  refreshPreview();
  ["set-bg-url", "set-bg-opacity", "set-bg-blur", "set-glass"].forEach(function(id){
    $(id).addEventListener("input", refreshPreview);
  });
  ["set-bg-opacity", "set-bg-blur", "set-glass"].forEach(function(id){
    var input = $(id);
    function paint(){
      var min = Number(input.min), max = Number(input.max);
      var pct = (Number(input.value) - min) / (max - min) * 100;
      input.style.setProperty("--p", pct + "%");
    }
    paint();
    input.addEventListener("input", paint);
    input.addEventListener("pointerdown", function(){
      input.classList.add("dragging");
    });
    ["pointerup", "pointercancel", "blur"].forEach(function(ev){
      input.addEventListener(ev, function(){
        input.classList.remove("dragging");
      });
    });
  });
  $("set-bg-upload").onclick = function(){ $("set-bg-file").click(); };
  $("set-bg-file").addEventListener("change", function(){
    var file = $("set-bg-file").files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function(){
      var img = new Image();
      img.onload = function(){
        var maxSide = 1920;
        var scale = Math.min(1, maxSide / Math.max(img.width, img.height));
        var canvas = document.createElement("canvas");
        canvas.width = Math.round(img.width * scale);
        canvas.height = Math.round(img.height * scale);
        canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height);
        pendingBgImage = canvas.toDataURL("image/jpeg", 0.82);
        $("set-bg-url").value = "";
        refreshPreview();
        try {
          writeLocalBg({ backgroundUrl: "", imageDataUrl: pendingBgImage,
            opacity: Number($("set-bg-opacity").value),
            blur: Number($("set-bg-blur").value) });
          appSettings.imageDataUrl = pendingBgImage;
          appSettings.backgroundUrl = "";
          appSettings.opacity = Number($("set-bg-opacity").value);
          appSettings.blur = Number($("set-bg-blur").value);
          pendingBgImage = null;
          src = bgImageSrc(appSettings);
          applyBackground(appSettings);
          refreshPreview();
          $("set-bg-status").textContent = "✓ 背景图已保存到这台设备";
        } catch (e) {
          $("set-bg-status").textContent = "";
          $("modal-error").textContent = "图片太大了，这台设备存不下，请换一张小一点的";
        }
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  });
  function close(restore){
    $("modal-back").classList.add("hidden");
    if (restore) { applyBackground(appSettings); applyGlass(appSettings.glass); }
  }
  $("set-cancel").onclick = function(){ close(true); };
  $("modal-back").onclick = function(e){ if (e.target === $("modal-back")) close(true); };
  $("set-bg-clear").onclick = function(){
    try { localStorage.removeItem(BG_LOCAL_KEY); } catch (e) {}
    appSettings.backgroundUrl = "";
    appSettings.imageDataUrl = "";
    pendingBgImage = null;
    applyBackground(appSettings);
    api("/api/settings", { method: "PUT",
      body: { glass: Number($("set-glass").value) } })
      .then(function(data){ appSettings.glass = data.settings.glass; })
      .catch(function(){});
    close(false);
  };
  $("set-save").onclick = function(){
    var url = $("set-bg-url").value.trim();
    if (url && !/^https?:\\/\\//i.test(url)) {
      $("modal-error").textContent = "背景图链接要以 http:// 或 https:// 开头";
      return;
    }
    var bg = {
      backgroundUrl: pendingBgImage ? "" : url,
      imageDataUrl: pendingBgImage || (url ? "" : appSettings.imageDataUrl || ""),
      opacity: Number($("set-bg-opacity").value),
      blur: Number($("set-bg-blur").value)
    };
    try {
      writeLocalBg(bg);
    } catch (e) {
      $("modal-error").textContent = "图片太大了，这台设备存不下，请换一张小一点的";
      return;
    }
    appSettings.backgroundUrl = bg.backgroundUrl;
    appSettings.imageDataUrl = bg.imageDataUrl;
    appSettings.opacity = bg.opacity;
    appSettings.blur = bg.blur;
    pendingBgImage = null;
    applyBackground(appSettings);
    api("/api/settings", { method: "PUT",
      body: { glass: Number($("set-glass").value) } })
      .then(function(data){ appSettings.glass = data.settings.glass; })
      .catch(function(){});
    close(false);
  };
  $("set-change-pass").onclick = function(){
    $("modal-back").classList.add("hidden");
    applyBackground(appSettings);
    applyGlass(appSettings.glass);
    openChangePassword();
  };
  $("set-add-passkey").onclick = addPasskey;
  refreshPasskeys();
  $("set-logout").onclick = function(){
    $("modal-back").classList.add("hidden");
    doLogout();
  };
}
// === Settings end ===

function enterApp(newState){
  $("auth").classList.add("hidden");
  $("app").classList.remove("hidden");
  view = "all"; selectedId = null; expandedViews = { all: true };
  applyState(newState, false);
  setPane(window.innerWidth > 820 ? "list" : "folders");
  setSaveStatus("已同步");
  loadSettings();
  $("chat-fab").classList.remove("hidden");
}
function showAuth(){
  applyBackground({ backgroundUrl: "", hasUpload: false, opacity: 0, blur: 0 });
  $("app").classList.add("hidden");
  $("auth").classList.remove("hidden");
  $("setup-fields").classList.toggle("hidden", !needsSetup);
  $("setup-confirm").classList.toggle("hidden", !needsSetup);
  $("auth-title").textContent = needsSetup ? "设置访问密码" : "备忘录";
  $("auth-desc").textContent = needsSetup
    ? "第一次访问：输入设置码，并为这个备忘录设置一个访问密码（至少 8 位）。以后在任何设备打开，都用这个密码解锁。"
    : "输入密码继续";
  $("auth-btn").textContent = needsSetup ? "设置并进入" : "解锁";
  $("auth-passkey").classList.toggle("hidden", needsSetup || !hasPasskey || !window.PublicKeyCredential);
  $("auth-password").placeholder = needsSetup ? "新密码（至少 8 位）" : "密码";
  setTimeout(function(){
    (needsSetup ? $("setup-code") : $("auth-password")).focus();
  }, 50);
}
function submitAuth(){
  $("auth-error").textContent = "";
  var password = $("auth-password").value;
  var req;
  if (needsSetup) {
    if (password.length < 8) { $("auth-error").textContent = "密码至少 8 位"; return; }
    if (password !== $("auth-password2").value) {
      $("auth-error").textContent = "两次输入的密码不一样"; return;
    }
    req = api("/api/setup", { method: "POST",
      body: { setupCode: $("setup-code").value.trim(), password: password } });
  } else {
    req = api("/api/login", { method: "POST", body: { password: password } });
  }
  $("auth-btn").disabled = true;
  req.then(function(data){
    $("auth-password").value = ""; $("auth-password2").value = "";
    enterApp(data.state);
  }).catch(function(e){
    $("auth-error").textContent = e.message;
  }).then(function(){ $("auth-btn").disabled = false; });
}

$("auth-btn").addEventListener("click", submitAuth);
["auth-password", "auth-password2", "setup-code"].forEach(function(id){
  $(id).addEventListener("keydown", function(e){ if (e.key === "Enter") submitAuth(); });
});
$("new-notebook-btn").addEventListener("click", newNotebook);
$("new-note-btn").addEventListener("click", newNote);
$("search").addEventListener("input", renderSidebar);
$("mobile-search").addEventListener("input", function(){
  $("search").value = $("mobile-search").value;
  renderSidebar();
  if ($("mobile-search").value) setPane("folders");
});
$("mobile-compose").addEventListener("click", newNote);
$("back-folders").addEventListener("click", function(){ setPane("folders"); });
$("back-btn").addEventListener("click", function(){
    flushSave();
    var n = currentNote();
    if (n && n.deletedAt) { selectedId = null; view = "trash"; renderAll(); }
    else if (window.innerWidth > 820) {
      selectedId = null; view = "all"; renderAll();
    }
    setPane(window.innerWidth > 820 ? "editor" : "folders");
    if (window.innerWidth <= 820 && view === "trash" && !currentNote()) setPane("editor");
  });
$("note-title").addEventListener("input", function(){
  var n = currentNote(); if (n) n.title = $("note-title").value;
  markDirty(); renderSidebar();
});
$("note-body").addEventListener("input", function(){
  var n = currentNote(); if (n) n.body = $("note-body").value;
  markDirty();
});
$("note-body").addEventListener("keydown", function(e){
  if (e.key === "Tab") {
    e.preventDefault();
    var ta = e.target, s = ta.selectionStart;
    ta.value = ta.value.slice(0, s) + "  " + ta.value.slice(ta.selectionEnd);
    ta.setSelectionRange(s + 2, s + 2);
    ta.dispatchEvent(new Event("input"));
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
    e.preventDefault(); flushSave();
  }
});
document.querySelectorAll(".mode-btn").forEach(function(b){
  b.addEventListener("click", function(){ mode = b.getAttribute("data-mode"); renderEditor(); });
});
document.querySelectorAll(".fmt").forEach(function(b){
  b.addEventListener("click", function(){ insertFormat(b.getAttribute("data-fmt")); });
});
$("pin-btn").addEventListener("click", function(){
  var n = currentNote(); if (!n) return;
  api("/api/notes/" + encodeURIComponent(n.id),
    { method: "PATCH", body: { pinned: !n.pinned } })
    .then(function(data){
      state.rev = data.rev;
      var i = state.notes.findIndex(function(x){ return x.id === n.id; });
      if (i >= 0) state.notes[i].pinned = data.note.pinned;
      renderAll();
    }).catch(function(e){ showModal("操作失败", e.message); });
});
$("move-select").addEventListener("change", function(){
  var n = currentNote(); if (!n) return;
  api("/api/notes/" + encodeURIComponent(n.id),
    { method: "PATCH", body: { notebookId: $("move-select").value } })
    .then(function(data){
      state.rev = data.rev;
      var i = state.notes.findIndex(function(x){ return x.id === n.id; });
      if (i >= 0) state.notes[i].notebookId = data.note.notebookId;
      renderAll();
    }).catch(function(e){ showModal("移动失败", e.message); });
});
$("delete-btn").addEventListener("click", function(){
  var n = currentNote(); if (!n) return;
  if (n.deletedAt) {
    showModal("彻底删除", "这篇备忘录会被永久删除，无法恢复。", {
      okText: "彻底删除", danger: true,
      onOk: function(){
        return api("/api/notes/" + encodeURIComponent(n.id), { method: "DELETE" })
          .then(function(data){
            state.rev = data.rev;
            state.notes = state.notes.filter(function(x){ return x.id !== n.id; });
            selectedId = null; renderAll(); setPane("folders");
          });
      }
    });
    return;
  }
  showModal("删除备忘录", "这篇备忘录会移到「最近删除」，之后可以恢复。", {
    okText: "删除", danger: true,
    onOk: function(){
      return flushSave().then(function(){
        return api("/api/notes/" + encodeURIComponent(n.id),
          { method: "PATCH", body: { deleted: true } });
      }).then(function(data){
        state.rev = data.rev;
        var i = state.notes.findIndex(function(x){ return x.id === n.id; });
        if (i >= 0) state.notes[i] = data.note;
        selectedId = null; renderAll(); setPane("folders");
      });
    }
  });
});
$("restore-btn").addEventListener("click", function(){
  var n = currentNote(); if (!n) return;
  api("/api/notes/" + encodeURIComponent(n.id),
    { method: "PATCH", body: { deleted: false } })
    .then(function(data){
      state.rev = data.rev;
      var i = state.notes.findIndex(function(x){ return x.id === n.id; });
      if (i >= 0) state.notes[i] = data.note;
      view = data.note.notebookId;
      renderAll();
    }).catch(function(e){ showModal("恢复失败", e.message); });
});
$("export-btn").addEventListener("click", function(){
  var n = currentNote(); if (!n) return;
  var content = "# " + noteTitle(n) + "\\n\\n" + (n.body || "") + "\\n";
  var blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
  var a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = noteTitle(n).replace(/[\\\\/:*?"<>|]/g, "_") + ".md";
  a.click();
  setTimeout(function(){ URL.revokeObjectURL(a.href); }, 2000);
});
$("sync-refresh").addEventListener("click", function(){
  flushSave().then(function(){ return api("/api/state"); })
    .then(function(data){ applyState(data.state, true); setSaveStatus("已同步"); })
    .catch(function(e){ showModal("同步失败", e.message); });
});
function openChangePassword(){
  showModal("修改密码", "修改后，其他设备上已登录的会话会失效，需要用新密码重新解锁。", {
    fields: [
      { placeholder: "当前密码", type: "password" },
      { placeholder: "新密码（至少 8 位）", type: "password" },
      { placeholder: "再输入一次新密码", type: "password" }
    ],
    okText: "修改",
    onOk: function(values){
      if (values[1].length < 8) throw new Error("新密码至少 8 位");
      if (values[1] !== values[2]) throw new Error("两次输入的新密码不一样");
      return api("/api/change-password", { method: "POST",
        body: { current: values[0], next: values[1] } })
        .then(function(){ setTimeout(function(){ showModal("已修改", "密码已经更新。"); }, 50); });
    }
  });
}
function doLogout(){
  flushSave().then(function(){ return api("/api/logout", { method: "POST" }); })
    .then(function(){ needsSetup = false; showAuth(); })
    .catch(function(){ needsSetup = false; showAuth(); });
}
$("settings-btn").addEventListener("click", openSettings);
$("top-settings-btn").addEventListener("click", openSettings);
$("top-new-note").addEventListener("click", newNote);
document.addEventListener("visibilitychange", function(){
  if (!document.hidden) pollSync();
});
window.addEventListener("focus", pollSync);
window.addEventListener("beforeunload", function(){
  if (dirty) {
    var n = currentNote();
    if (n) {
      fetch("/api/notes/" + encodeURIComponent(n.id), {
        method: "PATCH", keepalive: true,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: $("note-title").value, body: $("note-body").value })
      });
    }
  }
});
setInterval(pollSync, 20000);


// ---- Passkey (WebAuthn) ----
function b64uToBuf(str){
  var b = atob(str.replace(/-/g, "+").replace(/_/g, "/"));
  var out = new Uint8Array(b.length);
  for (var i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out.buffer;
}
function bufToB64u(buf){
  var bytes = new Uint8Array(buf), s = "";
  for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
}
function passkeyLogin(){
  $("auth-error").textContent = "";
  api("/api/webauthn/login/options", { method: "POST", body: {} }).then(function(opts){
    return navigator.credentials.get({ publicKey: {
      challenge: b64uToBuf(opts.challenge), rpId: opts.rpId, timeout: opts.timeout,
      userVerification: opts.userVerification,
      allowCredentials: opts.allowCredentials.map(function(c){
        return { type: "public-key", id: b64uToBuf(c.id) }; })
    }});
  }).then(function(cred){
    return api("/api/webauthn/login/verify", { method: "POST", body: {
      id: cred.id,
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      signature: bufToB64u(cred.response.signature)
    }});
  }).then(function(data){ enterApp(data.state); })
  .catch(function(e){
    $("auth-error").textContent = e && e.name === "NotAllowedError"
      ? "已取消，或这台设备上没有可用的通行密钥" : (e.message || "通行密钥登录失败");
  });
}
$("auth-passkey").addEventListener("click", passkeyLogin);
function refreshPasskeys(){
  var list = $("set-passkey-list");
  if (!list) return;
  api("/api/webauthn/credentials").then(function(data){
    if (!data.credentials.length) {
      list.innerHTML = '<p style="margin:6px 0">还没有通行密钥。添加后，登录时可以用指纹 / 面容 / 设备密码解锁，不用输密码。</p>';
      return;
    }
    list.innerHTML = data.credentials.map(function(c){
      var d = new Date(c.createdAt);
      return '<div class="settings-row" style="justify-content:space-between;margin:6px 0">' +
        '<span>🔑 ' + esc(c.label || "通行密钥") + ' <span style="color:var(--muted);font-size:12px">' +
        d.getFullYear() + "-" + (d.getMonth() + 1) + "-" + d.getDate() + '</span></span>' +
        '<button class="btn-ghost" data-del-passkey="' + esc(c.id) + '">删除</button></div>';
    }).join("");
    list.querySelectorAll("[data-del-passkey]").forEach(function(btn){
      btn.onclick = function(){
        api("/api/webauthn/credentials", { method: "DELETE", body: { id: btn.getAttribute("data-del-passkey") } })
          .then(refreshPasskeys).catch(function(e){ $("modal-error").textContent = e.message; });
      };
    });
  }).catch(function(){});
}
function addPasskey(){
  if (!window.PublicKeyCredential) { $("modal-error").textContent = "这个浏览器不支持通行密钥"; return; }
  $("modal-error").textContent = "";
  api("/api/webauthn/register/options", { method: "POST", body: {} }).then(function(opts){
    return navigator.credentials.create({ publicKey: {
      challenge: b64uToBuf(opts.challenge), rp: opts.rp,
      user: { id: b64uToBuf(opts.user.id), name: opts.user.name, displayName: opts.user.displayName },
      pubKeyCredParams: opts.pubKeyCredParams, timeout: opts.timeout, attestation: opts.attestation,
      excludeCredentials: opts.excludeCredentials.map(function(c){
        return { type: "public-key", id: b64uToBuf(c.id) }; }),
      authenticatorSelection: opts.authenticatorSelection
    }});
  }).then(function(cred){
    var label = /iPhone|iPad/.test(navigator.userAgent) ? "iPhone / iPad" :
      /Android/.test(navigator.userAgent) ? "Android" :
      /Mac/.test(navigator.userAgent) ? "Mac" : /Windows/.test(navigator.userAgent) ? "Windows" : "通行密钥";
    return api("/api/webauthn/register/verify", { method: "POST", body: {
      id: cred.id, label: label,
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      attestationObject: bufToB64u(cred.response.attestationObject)
    }});
  }).then(function(){ hasPasskey = true; refreshPasskeys(); })
  .catch(function(e){
    $("modal-error").textContent = e && e.name === "NotAllowedError"
      ? "已取消，或这台设备已经添加过通行密钥" : (e.message || "添加失败");
  });
}

// ---- AI chat (DeepSeek via server proxy) ----
var chatHistory = [];
try { chatHistory = JSON.parse(localStorage.getItem("qaqfl-chat-v1") || "[]"); } catch (e) { chatHistory = []; }
var chatBusy = false;
function chatSave(){ try { localStorage.setItem("qaqfl-chat-v1", JSON.stringify(chatHistory.slice(-40))); } catch (e) {} }
function chatBubble(role, text){
  var div = document.createElement("div");
  div.className = "chat-msg " + (role === "user" ? "user" : "ai");
  if (role === "user") div.textContent = text;
  else div.innerHTML = renderMarkdownText(text) || "…";
  $("chat-msgs").appendChild(div);
  $("chat-msgs").scrollTop = $("chat-msgs").scrollHeight;
  return div;
}
function chatRenderAll(){
  $("chat-msgs").innerHTML = "";
  if (!chatHistory.length) chatBubble("assistant", "你好，我是 DeepSeek。问我题目、作文、代码都行，公式也能渲染。");
  chatHistory.forEach(function(m){ chatBubble(m.role, m.content); });
}
$("chat-fab").addEventListener("click", function(){
  $("chat-panel").classList.remove("hidden");
  $("chat-fab").classList.add("hidden");
  chatRenderAll();
  $("chat-input").focus();
});
$("chat-close").addEventListener("click", function(){
  $("chat-panel").classList.add("hidden");
  $("chat-fab").classList.remove("hidden");
});
$("chat-clear").addEventListener("click", function(){
  chatHistory = []; chatSave(); chatRenderAll();
});
$("chat-input").addEventListener("keydown", function(e){
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); chatSend(); }
});
$("chat-send").addEventListener("click", chatSend);
function chatSend(){
  if (chatBusy) return;
  var text = $("chat-input").value.trim();
  if (!text) return;
  $("chat-input").value = "";
  chatHistory.push({ role: "user", content: text });
  chatBubble("user", text);
  chatBusy = true; $("chat-send").disabled = true;
  var bubble = chatBubble("assistant", "");
  var answer = "";
  fetch("/api/chat", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: $("chat-model").value, messages: chatHistory.slice(-20) }) })
  .then(function(resp){
    if (!resp.ok) return resp.json().then(function(d){ throw new Error(d.error || ("请求失败 " + resp.status)); });
    var reader = resp.body.getReader(), decoder = new TextDecoder(), buf = "";
    function pump(){
      return reader.read().then(function(r){
        if (r.done) return;
        buf += decoder.decode(r.value, { stream: true });
        var lines = buf.split("\\n"); buf = lines.pop();
        lines.forEach(function(line){
          if (line.indexOf("data:") !== 0) return;
          var data = line.slice(5).trim();
          if (!data || data === "[DONE]") return;
          try {
            var j = JSON.parse(data);
            var delta = j.choices && j.choices[0] && j.choices[0].delta && j.choices[0].delta.content;
            if (delta) { answer += delta; bubble.innerHTML = renderMarkdownText(answer); $("chat-msgs").scrollTop = $("chat-msgs").scrollHeight; }
          } catch (e) {}
        });
        return pump();
      });
    }
    return pump();
  })
  .then(function(){
    if (answer) { chatHistory.push({ role: "assistant", content: answer }); chatSave(); }
    else bubble.innerHTML = renderMarkdownText("（没有收到回复）");
  })
  .catch(function(e){ bubble.innerHTML = renderMarkdownText("⚠️ " + (e.message || "请求失败")); })
  .then(function(){ chatBusy = false; $("chat-send").disabled = false; });
}

// drag + resize chat panel, remember rect
(function(){
  var panel = $("chat-panel"), head = $("chat-head"), grip = $("chat-resize");
  document.body.appendChild(panel);
  document.body.appendChild($("chat-fab"));
  function saveRect(){
    var r = panel.getBoundingClientRect();
    try { localStorage.setItem("qaqfl-chat-rect", JSON.stringify(
      { left: r.left, top: r.top, width: r.width, height: r.height })); } catch (e) {}
  }
  function restoreRect(){
    try {
      var saved = JSON.parse(localStorage.getItem("qaqfl-chat-rect") || "null");
      if (!saved) return;
      var w = Math.min(Math.max(saved.width, 300), window.innerWidth - 16);
      var h = Math.min(Math.max(saved.height, 360), window.innerHeight - 16);
      panel.style.width = w + "px"; panel.style.height = h + "px";
      panel.style.left = Math.min(Math.max(saved.left, 8), window.innerWidth - w - 8) + "px";
      panel.style.top = Math.min(Math.max(saved.top, 8), window.innerHeight - h - 8) + "px";
      panel.style.right = "auto"; panel.style.bottom = "auto";
    } catch (e) {}
  }
  $("chat-fab").addEventListener("click", restoreRect);
  function dragify(el, mode){
    function start(e){
      if (mode === "move" && e.target.closest && e.target.closest("button,select")) return;
      var pt = e.touches ? e.touches[0] : e;
      var r = panel.getBoundingClientRect();
      panel.style.position = "fixed";
      panel.style.left = r.left + "px"; panel.style.top = r.top + "px";
      panel.style.width = r.width + "px"; panel.style.height = r.height + "px";
      panel.style.right = "auto"; panel.style.bottom = "auto";
      panel.style.margin = "0";
      var sx = pt.clientX, sy = pt.clientY;
      function onMove(ev){
        var p2 = ev.touches ? ev.touches[0] : ev;
        var dx = p2.clientX - sx, dy = p2.clientY - sy;
        if (mode === "move") {
          panel.style.left = Math.min(Math.max(r.left + dx, 4), window.innerWidth - 80) + "px";
          panel.style.top = Math.min(Math.max(r.top + dy, 4), window.innerHeight - 60) + "px";
        } else {
          var w = Math.min(Math.max(r.width - dx, 300), window.innerWidth - 16);
          var h = Math.min(Math.max(r.height - dy, 360), window.innerHeight - 16);
          panel.style.width = w + "px"; panel.style.height = h + "px";
          panel.style.left = (r.left + r.width - w) + "px";
          panel.style.top = (r.top + r.height - h) + "px";
        }
        if (ev.cancelable) ev.preventDefault();
      }
      function onUp(){
        document.removeEventListener("mousemove", onMove);
        document.removeEventListener("mouseup", onUp);
        document.removeEventListener("touchmove", onMove);
        document.removeEventListener("touchend", onUp);
        saveRect();
      }
      document.addEventListener("mousemove", onMove);
      document.addEventListener("mouseup", onUp);
      document.addEventListener("touchmove", onMove, { passive: false });
      document.addEventListener("touchend", onUp);
      if (e.cancelable) e.preventDefault();
    }
    el.addEventListener("mousedown", start);
    el.addEventListener("touchstart", start, { passive: false });
  }
  dragify(head, "move");
  dragify(grip, "resize");
})();

api("/api/me").then(function(me){
  needsSetup = me.needsSetup;
  hasPasskey = !!me.hasPasskey;
  if (me.authenticated) {
    return api("/api/state").then(function(data){ enterApp(data.state); });
  }
  showAuth();
}).catch(function(){
  needsSetup = false; showAuth();
  $("auth-error").textContent = "连接服务器失败，请刷新重试";
});
</script>
</body>
</html>`;
