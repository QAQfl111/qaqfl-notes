// Local tests with a mock KV. Run: node test/worker.test.mjs
import worker from "../src/worker.js";

const store = new Map();
const env = {
  SESSION_SECRET: "test-secret-for-local-tests-only",
  SETUP_CODE: "setup-123456",
  NOTES: {
    async get(k) { return store.has(k) ? store.get(k) : null; },
    async put(k, v) { store.set(k, v); },
    async delete(k) { store.delete(k); },
  },
};

let cookie = "";
let failures = 0;
function check(name, cond) {
  console.log((cond ? "PASS " : "FAIL ") + name);
  if (!cond) failures++;
}
async function call(method, path, body, useCookie = true) {
  const res = await worker.fetch(
    new Request("https://note.example" + path, {
      method,
      headers: {
        "Content-Type": "application/json",
        ...(useCookie && cookie ? { Cookie: cookie } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    }),
    env
  );
  const setCookie = res.headers.get("Set-Cookie");
  if (setCookie && setCookie.startsWith("session=") && !setCookie.startsWith("session=;")) {
    cookie = setCookie.split(";")[0];
  }
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* html */ }
  return { status: res.status, data, text };
}

// HTML shell loads and client script parses
const home = await call("GET", "/", null, false);
check("home 200", home.status === 200);
check("home has markdown+latex UI", home.text.includes("note-body") && home.text.includes("katex"));
const scriptMatch = home.text.match(/<script>\n"use strict";([\s\S]*?)<\/script>/);
check("client script present", !!scriptMatch);
if (scriptMatch) {
  let parses = true;
  try { new Function('"use strict";' + scriptMatch[1]); } catch (e) {
    parses = false; console.log("  client parse error:", e.message);
  }
  check("client script parses", parses);
  check("client math regex intact", scriptMatch[1].includes(String.raw`/\$\$([\s\S]+?)\$\$/g`));
  check("highlight.js loaded", home.text.includes("highlight.min.js"));
  // Luogu container rendering, exercised with a minimal marked stub.
  const luogu = scriptMatch[1].match(
    /\/\/ === Luogu render start ===([\s\S]*?)\/\/ === Luogu render end ===/);
  check("luogu render section present", !!luogu);
  if (luogu) {
    const escStub = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;");
    const markedStub = {
      Renderer: function () {},
      setOptions() {},
      use() {},
      parse: (t) => "<p>" + t.trim() + "</p>",
      parseInline: (t) => t,
    };
    const factory = new Function("esc", "marked", "window", "$",
      luogu[1] + "\nreturn { renderBlocks };");
    const { renderBlocks } = factory(escStub, markedStub, { marked: markedStub },
      () => ({ querySelectorAll: () => [] }));
    const sample = [
      "::::info[标题]{open}", "", "折叠内容", "", "::::", "",
      ":::align{center}", "", "居中", "", ":::", "",
      ":::epigraph[——作者]", "", "引言", "", ":::", "",
      "::cute-table{tuack}", "", "| a |", "| - |", "| ^ |",
    ].join("\n");
    const out = renderBlocks(sample, []);
    check("fold box renders open details",
      out.includes('<details class="fold fold-info" open>') && out.includes("<summary>标题</summary>"));
    check("align center renders", out.includes('<div class="align-center">'));
    check("epigraph renders author",
      out.includes('class="epigraph"') && out.includes("——作者"));
    check("cute-table marker emitted", out.includes("@@CUTETABLE@@"));
    const nested = renderBlocks(
      ":::::warning[外层]\n\n::::info[内层]\n\n里面\n\n::::\n\n:::::", []);
    check("nested fold boxes render",
      nested.includes("fold-warning") && nested.includes("fold-info"));
  }
}

// setup flow
let r = await call("GET", "/api/me", null, false);
check("needs setup initially", r.data.needsSetup === true && r.data.authenticated === false);
r = await call("GET", "/api/state", null, false);
check("state blocked before setup", r.status === 409);
r = await call("POST", "/api/setup", { setupCode: "wrong", password: "password123" }, false);
check("wrong setup code rejected", r.status === 403);
r = await call("POST", "/api/setup", { setupCode: "setup-123456", password: "short" }, false);
check("short password rejected", r.status === 400);
r = await call("POST", "/api/setup", { setupCode: "setup-123456", password: "password123" }, false);
check("setup ok + seed data", r.status === 200 && r.data.state.notes.length === 1 &&
  r.data.state.notebooks.length === 2);
check("session cookie issued", cookie.startsWith("session="));
r = await call("POST", "/api/setup", { setupCode: "setup-123456", password: "password123" }, false);
check("second setup blocked", r.status === 409);

// auth
const savedCookie = cookie; cookie = "";
r = await call("GET", "/api/state", null, false);
check("unauthenticated state blocked", r.status === 401);
r = await call("POST", "/api/login", { password: "wrong-password" }, false);
check("wrong password rejected", r.status === 401);
r = await call("POST", "/api/login", { password: "password123" }, false);
check("login ok", r.status === 200 && !!r.data.state);
cookie = savedCookie;

// notebooks CRUD
r = await call("POST", "/api/notebooks", { name: "物理" });
check("create notebook", r.status === 201 && r.data.notebook.name === "物理");
const physicsId = r.data.notebook.id;
r = await call("PATCH", "/api/notebooks/" + physicsId, { name: "高一物理" });
check("rename notebook", r.status === 200 && r.data.notebook.name === "高一物理");
r = await call("DELETE", "/api/notebooks/default");
check("default notebook cannot be deleted", r.status === 409);

// notes CRUD + sync rev
r = await call("POST", "/api/notes", { notebookId: physicsId });
check("create note in notebook", r.status === 201 && r.data.note.notebookId === physicsId);
const noteId = r.data.note.id;
const revBefore = r.data.rev;
r = await call("PATCH", "/api/notes/" + noteId, {
  title: "传送带专题",
  body: "摩擦力 $f = \\mu N$\n\n$$a = \\frac{f}{m}$$",
  pinned: true,
});
check("edit note (markdown+latex body)", r.status === 200 &&
  r.data.note.title === "传送带专题" && r.data.note.pinned === true);
check("rev increments on save", r.data.rev > revBefore);
r = await call("GET", "/api/state");
const found = r.data.state.notes.find((n) => n.id === noteId);
check("state sync returns edited note", !!found && found.body.includes("\\mu"));

// soft delete / restore / permanent delete
r = await call("PATCH", "/api/notes/" + noteId, { deleted: true });
check("soft delete", r.status === 200 && !!r.data.note.deletedAt);
r = await call("PATCH", "/api/notes/" + noteId, { deleted: false });
check("restore", r.status === 200 && r.data.note.deletedAt === null);

// deleting a notebook moves its notes to default
r = await call("DELETE", "/api/notebooks/" + physicsId);
check("delete notebook", r.status === 200);
r = await call("GET", "/api/state");
const moved = r.data.state.notes.find((n) => n.id === noteId);
check("notes moved to default notebook", moved && moved.notebookId === "default");
r = await call("DELETE", "/api/notes/" + noteId);
check("permanent delete", r.status === 200);

// change password invalidates old session
r = await call("POST", "/api/change-password", { current: "nope-nope", next: "newpassword456" });
check("change with wrong current rejected", r.status === 401);
const oldCookie = cookie;
r = await call("POST", "/api/change-password", { current: "password123", next: "newpassword456" });
check("change password ok", r.status === 200);
cookie = oldCookie;
r = await call("GET", "/api/state");
check("old session invalidated after password change", r.status === 401);
cookie = "";
r = await call("POST", "/api/login", { password: "password123" }, false);
check("old password no longer works", r.status === 401);
r = await call("POST", "/api/login", { password: "newpassword456" }, false);
check("new password works", r.status === 200);

// settings + custom background (session cookie from new-password login)
r = await call("GET", "/api/settings");
check("settings default empty background",
  r.status === 200 && r.data.settings.backgroundUrl === "" && !r.data.settings.hasUpload);
r = await call("PUT", "/api/settings",
  { backgroundUrl: "javascript:alert(1)", opacity: 0.5, blur: 4 });
check("non-http background url rejected", r.status === 400);
r = await call("PUT", "/api/settings",
  { backgroundUrl: "https://example.com/bg.jpg", opacity: 2, blur: 99 });
check("background url saved, opacity/blur clamped",
  r.status === 200 && r.data.settings.backgroundUrl === "https://example.com/bg.jpg" &&
  r.data.settings.opacity === 1 && r.data.settings.blur === 20);
const png1px = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";
r = await call("PUT", "/api/settings", { imageDataUrl: png1px, opacity: 0.4, blur: 6 });
check("background upload saved",
  r.status === 200 && r.data.settings.hasUpload === true &&
  r.data.settings.backgroundUrl === "");
{
  const res = await worker.fetch(new Request("https://note.example/api/background-image", {
    headers: { Cookie: cookie },
  }), env);
  check("background image served with auth",
    res.status === 200 && res.headers.get("Content-Type") === "image/png");
  const anon = await worker.fetch(
    new Request("https://note.example/api/background-image"), env);
  check("background image blocked without auth", anon.status === 401);
}
r = await call("PUT", "/api/settings", { glass: 2 });
check("glass opacity clamped", r.status === 200 && r.data.settings.glass === 1);
r = await call("PUT", "/api/settings", { backgroundUrl: "", clearImage: true, glass: 0.55 });
check("background cleared",
  r.status === 200 && !r.data.settings.hasUpload && r.data.settings.backgroundUrl === "");
r = await call("GET", "/api/background-image");
check("cleared background image 404", r.status === 404);
check("home has topbar and settings UI",
  home.text.includes('id="topbar"') && home.text.includes("openSettings") &&
  home.text.includes('id="bg-layer"') && home.text.includes("文件夹") &&
  home.text.includes('id="mobile-bar"') &&
  home.text.includes("从相册选择图片上传") &&
  home.text.includes("tree-note") && home.text.includes('id="ctx-menu"') && home.text.includes("trash-panel") &&
  home.text.includes("清空最近删除") && home.text.includes("液态玻璃浓度") &&
  !home.text.includes('id="edit-folders-btn"') &&
  home.text.includes("qaqfl-notes-bg-v1"));


// ---- WebAuthn passkey: fake authenticator (ES256, attestation none) ----
{
  const b64u = (buf) => Buffer.from(buf).toString("base64url");
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
  const x = Buffer.from(jwk.x, "base64url"), y = Buffer.from(jwk.y, "base64url");
  const credId = crypto.getRandomValues(new Uint8Array(16));
  const rpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("note.example")));
  // COSE key: {1:2, 3:-7, -1:1, -2:x, -3:y}
  const cose = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), x,
    Buffer.from([0x22, 0x58, 0x20]), y]);
  const authDataReg = Buffer.concat([
    Buffer.from(rpHash), Buffer.from([0x45, 0, 0, 0, 0]),
    Buffer.alloc(16), Buffer.from([0, credId.length]), Buffer.from(credId), cose]);
  // attestationObject: {"fmt":"none","attStmt":{},"authData":bytes}
  const attObj = Buffer.concat([
    Buffer.from([0xa3, 0x63]), Buffer.from("fmt"), Buffer.from([0x64]), Buffer.from("none"),
    Buffer.from([0x67]), Buffer.from("attStmt"), Buffer.from([0xa0]),
    Buffer.from([0x68]), Buffer.from("authData"),
    Buffer.from([0x59, authDataReg.length >> 8, authDataReg.length & 255]), authDataReg]);
  let o = await call("POST", "/api/webauthn/register/options", {});
  check("webauthn register options", o.status === 200 && !!o.data.challenge);
  const cdReg = b64u(JSON.stringify({ type: "webauthn.create", challenge: o.data.challenge,
    origin: "https://note.example", crossOrigin: false }));
  let v = await call("POST", "/api/webauthn/register/verify",
    { id: b64u(credId), label: "test", clientDataJSON: cdReg, attestationObject: b64u(attObj) });
  check("webauthn register verify", v.status === 200 && v.data.credentials.length === 1);
  let me = await call("GET", "/api/me", null, false);
  check("me hasPasskey", me.data.hasPasskey === true);
  // login with assertion
  o = await call("POST", "/api/webauthn/login/options", {}, false);
  check("webauthn login options", o.status === 200 && o.data.allowCredentials.length === 1);
  const cdGet = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: o.data.challenge,
    origin: "https://note.example", crossOrigin: false }));
  const authDataGet = Buffer.concat([Buffer.from(rpHash), Buffer.from([0x05, 0, 0, 0, 1])]);
  const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", cdGet));
  const signed = Buffer.concat([authDataGet, Buffer.from(clientHash)]);
  const rawSig = new Uint8Array(await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, kp.privateKey, signed));
  const derInt = (b) => { let v = Buffer.from(b); while (v.length > 1 && v[0] === 0) v = v.slice(1);
    if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
    return Buffer.concat([Buffer.from([0x02, v.length]), v]); };
  const derBody = Buffer.concat([derInt(rawSig.slice(0, 32)), derInt(rawSig.slice(32))]);
  const derSig = Buffer.concat([Buffer.from([0x30, derBody.length]), derBody]);
  cookie = "";
  v = await call("POST", "/api/webauthn/login/verify",
    { id: b64u(credId), clientDataJSON: b64u(cdGet),
      authenticatorData: b64u(authDataGet), signature: b64u(derSig) }, false);
  check("webauthn login verify", v.status === 200 && !!v.data.state && cookie.startsWith("session="));
  // replay same challenge must fail
  v = await call("POST", "/api/webauthn/login/verify",
    { id: b64u(credId), clientDataJSON: b64u(cdGet),
      authenticatorData: b64u(authDataGet), signature: b64u(derSig) }, false);
  check("webauthn challenge replay rejected", v.status === 401);
  // delete credential
  v = await call("DELETE", "/api/webauthn/credentials", { id: b64u(credId) });
  check("webauthn credential deleted", v.status === 200 && v.data.credentials.length === 0);
}


// ---- Multi-user accounts ----
{
  const ownerCookie = cookie;
  cookie = "";
  let v = await call("POST", "/api/register", { username: "alice", password: "alice-pass-1" }, false);
  check("register alice", v.status === 200 && v.data.username === "alice" && cookie.startsWith("session="));
  const aliceCookie = cookie;
  check("alice gets seed data", v.data.state.notes.length === 1);
  v = await call("POST", "/api/notes", { notebookId: "default", title: "alice 的秘密", body: "hi" });
  check("alice creates note", v.status === 200 || v.status === 201);
  v = await call("GET", "/api/state");
  check("alice sees own notes", v.data.state.notes.some(n => n.title === "alice 的秘密"));
  cookie = ownerCookie;
  v = await call("GET", "/api/state");
  check("owner cannot see alice notes", !v.data.state.notes.some(n => n.title === "alice 的秘密"));
  cookie = "";
  v = await call("POST", "/api/register", { username: "Alice", password: "whatever-1" }, false);
  check("duplicate username rejected", v.status === 409);
  v = await call("POST", "/api/login", { username: "alice", password: "wrong-pass" }, false);
  check("alice wrong password rejected", v.status === 401);
  v = await call("POST", "/api/login", { username: "alice", password: "alice-pass-1" }, false);
  check("alice login ok", v.status === 200 && v.data.username === "alice");
  v = await call("POST", "/api/claim-username", { username: "alice2" });
  check("non-owner cannot claim", v.status === 403);
  cookie = ownerCookie;
  v = await call("POST", "/api/claim-username", { username: "boss" });
  check("owner claims username", v.status === 200 && v.data.username === "boss");
  cookie = "";
  v = await call("POST", "/api/login", { username: "boss", password: "newpassword456" }, false);
  check("owner login by claimed name", v.status === 200 && v.data.isOwner === true);
  cookie = aliceCookie;
  v = await call("PUT", "/api/settings", { glass: 0.3 });
  check("alice settings saved", v.status === 200 && v.data.settings.glass === 0.3);
  cookie = ownerCookie;
  v = await call("GET", "/api/settings");
  check("owner settings isolated", v.data.settings.glass !== 0.3);
}


// ---- Email verification (stubbed Resend) ----
{
  env.RESEND_API_KEY = "test-key";
  let sentCode = null;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    if (String(url).includes("api.resend.com")) {
      sentCode = JSON.parse(opts.body).subject.match(/(\d{6})/)[1];
      return new Response("{}", { status: 200 });
    }
    return realFetch(url, opts);
  };
  cookie = "";
  let v = await call("POST", "/api/register",
    { username: "bob", password: "bob-pass-123" }, false);
  check("register without code rejected", v.status === 400);
  v = await call("POST", "/api/register/code",
    { username: "bob", email: "bob@example.com" }, false);
  check("verification code sent", v.status === 200 && !!sentCode);
  v = await call("POST", "/api/register",
    { username: "bob", password: "bob-pass-123", email: "bob@example.com", code: "000000" }, false);
  check("wrong code rejected", v.status === 401);
  v = await call("POST", "/api/register",
    { username: "bob", password: "bob-pass-123", email: "bob@example.com", code: sentCode }, false);
  check("register with email code ok", v.status === 200 && v.data.username === "bob");
  v = await call("POST", "/api/register/code",
    { username: "bobby", email: "bob@example.com" }, false);
  check("duplicate email rejected", v.status === 409);
  globalThis.fetch = realFetch;
  delete env.RESEND_API_KEY;
}

// logout
r = await call("POST", "/api/logout", {});
check("logout ok", r.status === 200);

console.log(failures === 0 ? "\nALL TESTS PASSED" : "\n" + failures + " FAILURES");
process.exit(failures === 0 ? 0 : 1);
