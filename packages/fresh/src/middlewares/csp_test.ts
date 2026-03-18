import { expect } from "@std/expect/expect";
import { App } from "../app.ts";
import { csp } from "./csp.ts";

const TEST_NONCE = "abc123def456abc123def456abc123de"; // 32-char hex, same format as RenderState

function withNonce(nonce: string) {
  // deno-lint-ignore no-explicit-any
  return async (ctx: any) => {
    ctx.nonce = nonce;
    return await ctx.next();
  };
}

// ── Default behaviour (no options) ────────────────────────────────────────────

Deno.test("CSP - default directives are present", async () => {
  const handler = new App()
    .use(csp())
    .get("/", () => new Response("ok"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(res.status).toBe(200);
  expect(header).toContain("default-src 'self'");
  expect(header).toContain("style-src 'self' 'unsafe-inline'");
  expect(header).toContain("font-src 'self'");
  expect(header).toContain("img-src 'self' data:");
  expect(header).toContain("connect-src 'self'");
  expect(header).toContain("object-src 'none'");
  expect(header).toContain("base-uri 'self'");
  expect(header).toContain("form-action 'self'");
  expect(header).toContain("frame-ancestors 'none'");
  expect(header).toContain("upgrade-insecure-requests");
  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

Deno.test("CSP - uses Content-Security-Policy header by default", async () => {
  const handler = new App()
    .use(csp())
    .get("/", () => new Response("ok"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  expect(res.headers.get("Content-Security-Policy")).toBeDefined();
  expect(res.headers.get("Content-Security-Policy-Report-Only")).toBeNull();
});

// ── Report-only mode ──────────────────────────────────────────────────────────

Deno.test("CSP - reportOnly uses Content-Security-Policy-Report-Only header", async () => {
  const handler = new App()
    .use(csp({ reportOnly: true }))
    .get("/", () => new Response("ok"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  expect(res.headers.get("Content-Security-Policy-Report-Only")).toBeDefined();
  expect(res.headers.get("Content-Security-Policy")).toBeNull();
});

Deno.test("CSP - reportOnly still includes default directives", async () => {
  const handler = new App()
    .use(csp({ reportOnly: true }))
    .get("/", () => new Response("ok"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy-Report-Only")!;

  expect(header).toContain("default-src 'self'");
  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

// ── reportTo option ───────────────────────────────────────────────────────────

Deno.test("CSP - reportTo adds report-uri and Reporting-Endpoints", async () => {
  const handler = new App()
    .use(csp({ reportTo: "/api/csp-reports" }))
    .get("/", () => new Response("ok"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(header).toContain("report-uri /api/csp-reports");
  expect(header).toContain("report-to csp-endpoint");
  expect(res.headers.get("Reporting-Endpoints")).toBe(
    'csp-endpoint="/api/csp-reports"',
  );
});

// ── User csp overrides ────────────────────────────────────────────────────────

Deno.test("CSP - user directives come before defaults", async () => {
  const handler = new App()
    .use(csp({
      csp: [
        "font-src 'self' https://fonts.gstatic.com",
        "style-src 'self' https://fonts.googleapis.com",
      ],
    }))
    .get("/", () => new Response("ok"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(header).toContain("font-src 'self' https://fonts.gstatic.com");
  expect(header).toContain("style-src 'self' https://fonts.googleapis.com");

  // User directives appear before the defaults
  const userIdx = header.indexOf("font-src 'self' https://fonts.gstatic.com");
  const defaultIdx = header.indexOf("default-src 'self'");
  expect(userIdx).toBeLessThan(defaultIdx);
});

Deno.test("CSP - custom script-src suppresses the default script-src", async () => {
  const handler = new App()
    .use(csp({
      csp: ["script-src 'self' 'unsafe-inline' https://cdn.example.com"],
    }))
    .get("/", () => new Response("<html></html>"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  // User's script-src is present exactly once — the default is suppressed.
  expect(header).toContain(
    "script-src 'self' 'unsafe-inline' https://cdn.example.com",
  );
  expect(
    header.indexOf("script-src", header.indexOf("script-src") + 1),
  ).toBe(-1);
});

// ── Nonce support ─────────────────────────────────────────────────────────────

Deno.test("CSP - nonce replaces unsafe-inline in script-src", async () => {
  const handler = new App()
    .use(csp())
    .use(withNonce(TEST_NONCE))
    .get("/", () => new Response("<html></html>"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(header).toContain(`script-src 'self' 'nonce-${TEST_NONCE}'`);
  expect(header).not.toContain(`script-src 'self' 'unsafe-inline'`);
});

Deno.test("CSP - nonce value in header matches ctx.nonce exactly", async () => {
  const handler = new App()
    .use(csp())
    .use(withNonce(TEST_NONCE))
    .get("/", () => new Response("<html></html>"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(header).toContain(`'nonce-${TEST_NONCE}'`);
});

Deno.test("CSP - reportOnly with nonce uses nonce in script-src", async () => {
  const handler = new App()
    .use(csp({ reportOnly: true }))
    .use(withNonce(TEST_NONCE))
    .get("/", () => new Response("<html></html>"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy-Report-Only")!;

  expect(header).toContain(`script-src 'self' 'nonce-${TEST_NONCE}'`);
  expect(header).not.toContain(`script-src 'self' 'unsafe-inline'`);
});

Deno.test("CSP - non-HTML routes use script-src 'self' only (no nonce, no unsafe-inline)", async () => {
  // API route: no ctx.render() called, ctx.nonce stays null.
  // The fallback is 'self' only — 'unsafe-inline' is not added because these
  // responses are not HTML and will never execute inline scripts.
  const handler = new App()
    .use(csp())
    .get("/api/data", () => Response.json({ ok: true }))
    .handler();

  const res = await handler(new Request("https://localhost/api/data"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

// ── Non-script / non-HTML responses ───────────────────────────────────────────

Deno.test("CSP - plain text response uses script-src 'self' only (no nonce)", async () => {
  // A plain-text response never calls ctx.render(), so ctx.nonce stays null.
  // The fallback is 'self' only — the browser will not execute scripts from
  // a text/plain body regardless, so 'unsafe-inline' is never added.
  const handler = new App()
    .use(csp())
    .get("/", () => new Response("hello", { headers: { "Content-Type": "text/plain" } }))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

Deno.test("CSP - application/json response uses script-src 'self' only (no nonce)", async () => {
  // JSON responses never have executable <script> tags. ctx.nonce stays null
  // (no ctx.render()), so script-src is 'self' only — no nonce, no unsafe-inline.
  const handler = new App()
    .use(csp())
    .get("/api", () => Response.json({ ok: true }))
    .handler();

  const res = await handler(new Request("https://localhost/api"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(res.headers.get("Content-Type")).toContain("application/json");
  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

Deno.test("CSP - application/json script body does not need a nonce (non-executable)", async () => {
  // <script type="application/json"> is used by Fresh to pass island state.
  // It is not executed by the browser, so it needs no nonce attribute and the
  // CSP script-src requires no 'nonce-' token — 'self' only is correct.
  const body = JSON.stringify({ islands: [], props: "{}" });
  const handler = new App()
    .use(csp())
    .get("/", () =>
      new Response(
        `<script type="application/json" id="__FRSH_STATE">${body}</script>`,
        { headers: { "Content-Type": "text/html" } },
      ))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  // No nonce set via ctx.render(), script-src is 'self' only.
  // The JSON script tag is non-executable and unaffected by script-src either way.
  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

// ── Error responses ────────────────────────────────────────────────────────────

Deno.test("CSP - 4xx error response still carries the CSP header", async () => {
  const handler = new App()
    .use(csp())
    .get("/", () => new Response("Not Found", { status: 404 }))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(res.status).toBe(404);
  expect(header).toBeDefined();
  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

Deno.test("CSP - 5xx error response still carries the CSP header", async () => {
  const handler = new App()
    .use(csp())
    .get("/", () => new Response("Internal Server Error", { status: 500 }))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  expect(res.status).toBe(500);
  expect(header).toBeDefined();
  expect(header).toContain("script-src 'self'");
  expect(header).not.toContain("'nonce-");
  expect(header).not.toContain("script-src 'self' 'unsafe-inline'");
});

Deno.test("CSP - nonce does not affect style-src", async () => {
  const handler = new App()
    .use(csp())
    .use(withNonce(TEST_NONCE))
    .get("/", () => new Response("<html></html>"))
    .handler();

  const res = await handler(new Request("https://localhost/"));
  const header = res.headers.get("Content-Security-Policy")!;

  // style-src keeps 'unsafe-inline' even when a nonce is present
  expect(header).toContain("style-src 'self' 'unsafe-inline'");
});
