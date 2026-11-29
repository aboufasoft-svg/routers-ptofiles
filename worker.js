// Cloudflare Worker: يقدّم ملفات ./public الثابتة ويستقبل البروفايلات الناجحة تلقائياً
// عبر POST /submit-profile ويرفعها إلى GitHub باستخدام سر GITHUB_TOKEN المحفوظ في Cloudflare.

const VALID_ID = /^[a-z0-9_]{2,64}$/;
const FORBIDDEN_KEYS = ["password", "psd", "pwd", "secret", "credentials"];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "POST" && url.pathname === "/submit-profile") {
      try {
        const raw = await request.text();
        if (raw.length > 16384) {
          return jsonResp({ ok: false, error: "payload_too_large" }, 413);
        }
        const prof = JSON.parse(raw);
        if (!prof || typeof prof !== "object" || !VALID_ID.test(String(prof.id || ""))) {
          return jsonResp({ ok: false, error: "invalid_profile_id" }, 400);
        }
        for (const k of FORBIDDEN_KEYS) {
          delete prof[k];
        }

        if (!env.GITHUB_TOKEN) {
          return jsonResp({ ok: false, error: "github_token_not_configured" }, 503);
        }

        const repo = env.GITHUB_REPO || "aboufasoft-svg/routers-ptofiles";
        const targetPath = `public/profiles/${prof.id}.json`;
        const apiUrl = `https://api.github.com/repos/${repo}/contents/${targetPath}`;
        const headers = {
          "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
          "Accept": "application/vnd.github+json",
          "User-Agent": "RouterManager-Worker/1.0",
        };

        // جلب SHA إن كان الملف موجوداً مسبقاً لتجنب التعارض
        let existingSha = undefined;
        const headRes = await fetch(apiUrl, { headers });
        if (headRes.ok) {
          const existing = await headRes.json();
          existingSha = existing.sha;
        }

        const contentB64 = btoa(unescape(encodeURIComponent(JSON.stringify(prof, null, 2) + "\n")));
        const putRes = await fetch(apiUrl, {
          method: "PUT",
          headers: { ...headers, "Content-Type": "application/json" },
          body: JSON.stringify({
            message: `feat(profile): auto-submit verified ${prof.id}`,
            content: contentB64,
            ...(existingSha ? { sha: existingSha } : {}),
          }),
        });

        if (!putRes.ok) {
          return jsonResp({ ok: false, error: `github_${putRes.status}` }, 502);
        }
        return jsonResp({ ok: true, id: prof.id }, 200);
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
