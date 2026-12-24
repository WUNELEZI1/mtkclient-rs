// Cloudflare Worker stub: accepts ONLY ECIES-sealed telemetry envelopes and
// queues them in KV. The Worker has no decryption key and never sees plaintext.
//
// Privacy rules enforced here:
// - No console.log of the request body or headers (Workers Logs are disabled in
//   wrangler.toml, and this code never emits request metadata).
// - No client IP is stored in KV or returned in the response.
// - Only POST /submit is accepted; no CORS wildcard.

const MAX_BODY_BYTES = 65536;
const HEX_64 = /^[0-9a-f]{64}$/;
const HEX_24 = /^[0-9a-f]{24}$/;
const KID_OK = /^[A-Za-z0-9_-]{1,32}$/;

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function validEnvelope(obj) {
  if (!obj || typeof obj !== "object") return false;
  if (obj.v !== 2 && obj.v !== 1) return false;
  if (typeof obj.kid !== "string" || !KID_OK.test(obj.kid)) return false;
  if (typeof obj.epk !== "string" || !HEX_64.test(obj.epk)) return false;
  if (typeof obj.nonce !== "string" || !HEX_24.test(obj.nonce)) return false;
  if (
    typeof obj.ct !== "string" ||
    obj.ct.length === 0 ||
    obj.ct.length % 2 !== 0 ||
    obj.ct.length > MAX_BODY_BYTES ||
    !/^[0-9a-f]+$/.test(obj.ct)
  ) {
    return false;
  }
  return true;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/submit") {
      return new Response("not found", { status: 404 });
    }

    const maxBytes = Number(env.MAX_BODY_BYTES || MAX_BODY_BYTES);
    const contentLength = Number(request.headers.get("content-length") || "0");
    if (contentLength > maxBytes) {
      return new Response("payload too large", { status: 413 });
    }

    if (env.REQUIRE_AUTH === "1") {
      const expected = env.TELEMETRY_AUTH_SECRET;
      const supplied = request.headers.get(env.AUTH_HEADER || "Authorization") || "";
      if (!expected || !constantTimeEqual(supplied, expected)) {
        return new Response("unauthorized", { status: 401 });
      }
    }

    const raw = await request.text();
    if (raw.length > maxBytes) {
      return new Response("payload too large", { status: 413 });
    }

    let envelope;
    try {
      envelope = JSON.parse(raw);
    } catch {
      return new Response("invalid json", { status: 400 });
    }
    if (!validEnvelope(envelope)) {
      return new Response("invalid sealed envelope", { status: 400 });
    }

    // Stub storage: KV holds only the sealed envelope, under an opaque key.
    // Replace this block with a GitHub App installation-token write to a PRIVATE
    // data repository when the backend is live. Never store request.cf/IP.
    const id = crypto.randomUUID();
    const key = `case:${envelope.v}:${envelope.kid}:${id}`;
    await env.ENVELOPES.put(key, JSON.stringify(envelope));

    return new Response('{"status":"queued"}', {
      status: 202,
      headers: { "content-type": "application/json" },
    });
  },
};
