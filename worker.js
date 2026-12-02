// Cloudflare Worker: يقدّم ملفات ./public الثابتة ويستقبل البروفايلات والتشخيصات الموقّعة
// عبر POST /submit-profile و POST /submit-diagnostic مع التحقق من HMAC-SHA256 والبنية.

const VALID_ID = /^[a-z0-9_-]{2,80}$/;
const VALID_DIAG_ID = /^diag_[a-z0-9_-]{3,75}$/;
const DEFAULT_HMAC_KEY = "RM-Cloud-Diag-2026-AboufaSoft";
const MAX_CLOCK_SKEW_SEC = 300;
const FORBIDDEN_KEYS = new Set([
  "password", "psd", "pwd", "secret", "credentials",
  "token", "cookie", "authorization", "wifi_pass", "psk",
]);

function sanitizeObj(obj, depth = 0) {
  if (depth > 8 || obj === null || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map((v) => sanitizeObj(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const kl = String(k).toLowerCase();
    if (FORBIDDEN_KEYS.has(kl)) continue;
    out[k] = sanitizeObj(v, depth + 1);
  }
  return out;
}

function isSafeRelativePath(p) {
  if (typeof p !== "string" || !p) return false;
  const s = p.trim();
  const low = s.toLowerCase();
  if (!s.startsWith("/") || s.startsWith("//")) return false;
  if (s.includes("..") || low.includes("http:") || low.includes("https:") || low.includes("javascript:")) {
    return false;
  }
  return s.length <= 200;
}

function hasUnsafePaths(obj) {
  if (!obj || typeof obj !== "object") return false;
  const pathKeys = ["endpoints", "login_paths", "device_paths", "wifi_paths", "dsl_paths", "block_paths"];
  for (const k of pathKeys) {
    const val = obj[k];
    if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string" && !isSafeRelativePath(item)) return true;
      }
    } else if (val && typeof val === "object") {
      for (const sub of Object.values(val)) {
        if (Array.isArray(sub)) {
          for (const item of sub) {
            if (typeof item === "string" && !isSafeRelativePath(item)) return true;
          }
        } else if (typeof sub === "string" && !isSafeRelativePath(sub)) {
          return true;
        }
      }
    }
  }
  return false;
}

async function verifyHmacSignature(request, rawBody, env) {
  const tsStr = request.headers.get("X-RM-Timestamp") || "";
  const sigHex = (request.headers.get("X-RM-Signature") || "").toLowerCase();
  if (!/^\d{9,12}$/.test(tsStr) || !/^[a-f0-9]{64}$/.test(sigHex)) {
    return false;
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - Number(tsStr)) > MAX_CLOCK_SKEW_SEC) {
    return false;
  }
  const secret = env.RM_HMAC_KEY || DEFAULT_HMAC_KEY;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(`${tsStr}.${rawBody}`));
  const expectedHex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  // مقارنة بزمن ثابت
  let diff = 0;
  for (let i = 0; i < expectedHex.length; i++) {
    diff |= expectedHex.charCodeAt(i) ^ sigHex.charCodeAt(i);
  }
  return diff === 0;
}

async function putGitHubJson(env, targetPath, payload, commitMsg) {
  if (!env.GITHUB_TOKEN) {
    return jsonResp({ ok: false, error: "github_token_not_configured" }, 503);
  }
  const repo = env.GITHUB_REPO || "aboufasoft-svg/routers-ptofiles";
  const apiUrl = `https://api.github.com/repos/${repo}/contents/${targetPath}`;
  const headers = {
    "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
    "Accept": "application/vnd.github+json",
    "User-Agent": "RouterManager-Worker/1.0",
  };
  let existingSha = undefined;
  const headRes = await fetch(apiUrl, { headers });
  if (headRes.ok) {
    const existing = await headRes.json();
    existingSha = existing.sha;
  }
  const contentB64 = btoa(unescape(encodeURIComponent(JSON.stringify(payload, null, 2) + "\n")));
  const putRes = await fetch(apiUrl, {
    method: "PUT",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify({
      message: commitMsg,
      content: contentB64,
      ...(existingSha ? { sha: existingSha } : {}),
    }),
  });
  if (!putRes.ok) {
    return jsonResp({ ok: false, error: `github_${putRes.status}` }, 502);
  }
  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "POST" && (url.pathname === "/submit-profile" || url.pathname === "/submit-diagnostic")) {
      try {
        const raw = await request.text();
        const limit = url.pathname === "/submit-profile" ? 16384 : 65536;
        if (raw.length > limit) {
          return jsonResp({ ok: false, error: "payload_too_large" }, 413);
        }

        const sigOk = await verifyHmacSignature(request, raw, env);
        if (!sigOk) {
          return jsonResp({ ok: false, error: "invalid_signature" }, 401);
        }

        if (url.pathname === "/submit-profile") {
          const prof = sanitizeObj(JSON.parse(raw));
          if (!prof || typeof prof !== "object" || !VALID_ID.test(String(prof.id || ""))) {
            return jsonResp({ ok: false, error: "invalid_profile_id" }, 400);
          }
          if (hasUnsafePaths(prof)) {
            return jsonResp({ ok: false, error: "invalid_paths" }, 400);
          }
          // البروفايلات المرسلة خارجياً تبدأ غير موثقة وللقراءة فقط حتى المراجعة
          prof.verified = false;
          if (!prof.capabilities || typeof prof.capabilities !== "object") prof.capabilities = {};
          prof.capabilities.read_only = true;

          const errResp = await putGitHubJson(
            env,
            `public/profiles/${prof.id}.json`,
            prof,
            `feat(profile): auto-submit ${prof.id} (pending review)`
          );
          if (errResp) return errResp;
          return jsonResp({ ok: true, id: prof.id }, 200);
        }

        const diag = sanitizeObj(JSON.parse(raw));
        if (
          !diag || typeof diag !== "object" ||
          typeof diag.host !== "string" || diag.host.length > 64 ||
          !diag.fingerprint || typeof diag.fingerprint !== "object"
        ) {
          return jsonResp({ ok: false, error: "invalid_diagnostic_schema" }, 400);
        }
        if (hasUnsafePaths(diag) || hasUnsafePaths(diag.analysis)) {
          return jsonResp({ ok: false, error: "invalid_paths" }, 400);
        }
        const rawId = String(diag.diagnostic_id || "").toLowerCase();
        if (!VALID_DIAG_ID.test(rawId)) {
          return jsonResp({ ok: false, error: "invalid_diagnostic_id" }, 400);
        }
        diag.diagnostic_id = rawId;
        diag.received_at = new Date().toISOString();

        const targetPath = `diagnostics/${rawId}.json`;
        const errResp = await putGitHubJson(
          env,
          targetPath,
          diag,
          `chore(diag): customer router diagnostic ${rawId}`
        );
        if (errResp) return errResp;
        return jsonResp({ ok: true, id: rawId, path: targetPath }, 200);
      } catch (err) {
        return jsonResp({ ok: false, error: "bad_request" }, 400);
      }
    }

    return env.ASSETS.fetch(request);
  },
};

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
