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

// logout
r = await call("POST", "/api/logout", {});
check("logout ok", r.status === 200);

console.log(failures === 0 ? "\nALL TESTS PASSED" : "\n" + failures + " FAILURES");
process.exit(failures === 0 ? 0 : 1);
