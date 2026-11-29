// Cloudflare Worker: يقدّم ملفات ./public الثابتة ويستقبل البروفايلات الناجحة تلقائياً
// عبر POST /submit-profile ويرفعها إلى GitHub باستخدام سر GITHUB_TOKEN المحفوظ في Cloudflare.

const VALID_ID = /^[a-z0-9_-]{2,80}$/;
const FORBIDDEN_KEYS = new Set(["password", "psd", "pwd", "secret", "credentials", "token", "cookie", "authorization", "wifi_pass", "psk"]);

function sanitizeObj(obj, depth = 0) {
  if (depth > 8 || obj === null || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map((v) => sanitizeObj(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEYS.has(String(k).toLowerCase())) continue;
    out[k] = sanitizeObj(v, depth + 1);
  }
  return out;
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

    if (request.method === "POST" && url.pathname === "/submit-profile") {
      try {
        const raw = await request.text();
        if (raw.length > 16384) {
          return jsonResp({ ok: false, error: "payload_too_large" }, 413);
        }
        const prof = sanitizeObj(JSON.parse(raw));
        if (!prof || typeof prof !== "object" || !VALID_ID.test(String(prof.id || ""))) {
          return jsonResp({ ok: false, error: "invalid_profile_id" }, 400);
        }
        const errResp = await putGitHubJson(
          env,
          `public/profiles/${prof.id}.json`,
          prof,
          `feat(profile): auto-submit verified ${prof.id}`
        );
        if (errResp) return errResp;
        return jsonResp({ ok: true, id: prof.id }, 200);
      } catch (err) {
        return jsonResp({ ok: false, error: "bad_request" }, 400);
      }
    }

    if (request.method === "POST" && url.pathname === "/submit-diagnostic") {
      try {
        const raw = await request.text();
        if (raw.length > 65536) {
          return jsonResp({ ok: false, error: "payload_too_large" }, 413);
        }
        const diag = sanitizeObj(JSON.parse(raw));
        if (!diag || typeof diag !== "object") {
          return jsonResp({ ok: false, error: "bad_request" }, 400);
        }
        const rawId = String(diag.diagnostic_id || diag.id || "diag_unknown").toLowerCase();
        const diagId = VALID_ID.test(rawId) ? rawId : `diag_${Date.now().toString(36)}`;
        diag.diagnostic_id = diagId;
        diag.received_at = new Date().toISOString();

        const targetPath = `diagnostics/${diagId}.json`;
        const errResp = await putGitHubJson(
          env,
          targetPath,
          diag,
          `chore(diag): customer router diagnostic ${diagId}`
        );
        if (errResp) return errResp;
        return jsonResp({ ok: true, id: diagId, path: targetPath }, 200);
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
