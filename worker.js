export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = url.origin;
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (
      path === "/.well-known/oauth-protected-resource" ||
      path === "/.well-known/oauth-protected-resource/mcp"
    ) {
      return json({
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        bearer_methods_supported: ["header"],
      });
    }

    if (path === "/.well-known/oauth-authorization-server") {
      return json({
        issuer: origin,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        registration_endpoint: `${origin}/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      });
    }

    if (path === "/register" && request.method === "POST") {
      let body = {};
      try {
        body = await request.json();
      } catch {}

      const clientId = "mcp-client-" + crypto.randomUUID().slice(0, 12);
      const authMethod =
        body.token_endpoint_auth_method === "client_secret_post"
          ? "client_secret_post"
          : "none";

      const resp = {
        client_id: clientId,
        client_name: body.client_name || "Gemini MCP Client",
        redirect_uris: Array.isArray(body.redirect_uris) ? body.redirect_uris : [],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: authMethod,
      };

      if (authMethod === "client_secret_post") {
        resp.client_secret = await hmacSha256Hex(clientId, env.SIGNING_SECRET);
      }
      return json(resp, 201);
    }

    if (path === "/authorize") {
      if (request.method === "GET") {
        const params = {
          client_id: url.searchParams.get("client_id") || "",
          redirect_uri: url.searchParams.get("redirect_uri") || "",
          state: url.searchParams.get("state") || "",
          code_challenge: url.searchParams.get("code_challenge") || "",
          code_challenge_method:
            url.searchParams.get("code_challenge_method") || "S256",
        };
        if (!params.redirect_uri) {
          return new Response("Eksik redirect_uri parametresi.", { status: 400 });
        }
        return html(renderAuthorizePage(params));
      }

      if (request.method === "POST") {
        const form = await request.formData();
        const passcode = String(form.get("passcode") || "");
        const redirectUri = String(form.get("redirect_uri") || "");
        const state = String(form.get("state") || "");
        const clientId = String(form.get("client_id") || "");
        const codeChallenge = String(form.get("code_challenge") || "");
        const codeChallengeMethod = String(
          form.get("code_challenge_method") || "S256"
        );

        if (!redirectUri) {
          return new Response("Eksik redirect_uri.", { status: 400 });
        }

        if (!constantTimeEqual(passcode, env.PROXY_PASSCODE || "")) {
          return html(
            renderAuthorizePage(
              {
                client_id: clientId,
                redirect_uri: redirectUri,
                state,
                code_challenge: codeChallenge,
                code_challenge_method: codeChallengeMethod,
              },
              "Şifre hatalı, tekrar dene."
            ),
            401
          );
        }

        const code = await signPayload(
          {
            type: "code",
            client_id: clientId,
            redirect_uri: redirectUri,
            code_challenge: codeChallenge,
            code_challenge_method: codeChallengeMethod,
            exp: Math.floor(Date.now() / 1000) + 300,
          },
          env.SIGNING_SECRET
        );

        const target = new URL(redirectUri);
        target.searchParams.set("code", code);
        if (state) target.searchParams.set("state", state);
        return Response.redirect(target.toString(), 302);
      }
    }

    if (path === "/token" && request.method === "POST") {
      const contentType = request.headers.get("content-type") || "";
      let data = {};
      if (contentType.includes("application/x-www-form-urlencoded")) {
        const form = await request.formData();
        for (const [k, v] of form.entries()) data[k] = String(v);
      } else if (contentType.includes("application/json")) {
        data = await request.json();
      } else {
        const text = await request.text();
        const sp = new URLSearchParams(text);
        for (const [k, v] of sp.entries()) data[k] = v;
      }

      if (data.grant_type === "authorization_code") {
        const payload = await verifyPayload(data.code, env.SIGNING_SECRET);
        if (!payload || payload.type !== "code") {
          return json(
            {
              error: "invalid_grant",
              error_description: "Kod geçersiz veya süresi dolmuş.",
            },
            400
          );
        }
        if (data.redirect_uri && payload.redirect_uri !== data.redirect_uri) {
          return json(
            {
              error: "invalid_grant",
              error_description: "redirect_uri uyuşmuyor.",
            },
            400
          );
        }

        if (payload.code_challenge) {
          const verifier = data.code_verifier || "";
          const method = payload.code_challenge_method || "S256";
          if (method === "S256") {
            const hashed = await sha256B64Url(verifier);
            if (!constantTimeEqual(hashed, payload.code_challenge)) {
              return json(
                {
                  error: "invalid_grant",
                  error_description: "PKCE doğrulaması başarısız.",
                },
                400
              );
            }
          } else {
            return json(
              {
                error: "invalid_request",
                error_description: "Yalnızca S256 desteklenir.",
              },
              400
            );
          }
        }

        const now = Math.floor(Date.now() / 1000);
        const accessToken = await signPayload(
          {
            type: "access",
            sub: payload.client_id || "gemini",
            exp: now + 86400,
          },
          env.SIGNING_SECRET
        );
        const refreshToken = await signPayload(
          {
            type: "refresh",
            sub: payload.client_id || "gemini",
            exp: now + 86400 * 30,
          },
          env.SIGNING_SECRET
        );

        return json({
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: 86400,
          refresh_token: refreshToken,
        });
      }

      if (data.grant_type === "refresh_token") {
        const payload = await verifyPayload(
          data.refresh_token,
          env.SIGNING_SECRET
        );
        if (!payload || payload.type !== "refresh") {
          return json(
            {
              error: "invalid_grant",
              error_description: "Refresh token geçersiz.",
            },
            400
          );
        }
        const now = Math.floor(Date.now() / 1000);
        const accessToken = await signPayload(
          {
            type: "access",
            sub: payload.sub || "gemini",
            exp: now + 86400,
          },
          env.SIGNING_SECRET
        );
        return json({
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: 86400,
          refresh_token: data.refresh_token,
        });
      }

      return json({ error: "unsupported_grant_type" }, 400);
    }

    if (path === "/mcp" || path === "/") {
      const authHeader = request.headers.get("authorization") || "";
      const token = authHeader.startsWith("Bearer ")
        ? authHeader.slice(7).trim()
        : "";
      const payload = await verifyPayload(token, env.SIGNING_SECRET);

      if (!payload || payload.type !== "access") {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
            ...corsHeaders(),
          },
        });
      }

      if (!env.TARGET_MCP_URL || !env.TARGET_BEARER_TOKEN) {
        return json(
          {
            error: "server_misconfigured",
            message: "Worker secret değerleri eksik.",
          },
          500
        );
      }

      const forwardHeaders = new Headers();
      for (const [k, v] of request.headers.entries()) {
        const lower = k.toLowerCase();
        if (
          lower === "host" ||
          lower === "authorization" ||
          lower === "content-length"
        ) {
          continue;
        }
        forwardHeaders.set(k, v);
      }
      forwardHeaders.set("Authorization", `Bearer ${env.TARGET_BEARER_TOKEN}`);

      const upstreamRes = await fetch(env.TARGET_MCP_URL, {
        method: request.method,
        headers: forwardHeaders,
        body:
          request.method === "GET" || request.method === "HEAD"
            ? undefined
            : request.body,
      });

      const resHeaders = new Headers(upstreamRes.headers);
      for (const [k, v] of Object.entries(corsHeaders())) {
        resHeaders.set(k, v);
      }

      return new Response(upstreamRes.body, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: resHeaders,
      });
    }

    return new Response("Not Found", { status: 404 });
  },
};

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers":
      "Authorization, Content-Type, Accept, Mcp-Session-Id",
    "Access-Control-Expose-Headers": "Mcp-Session-Id",
  };
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

function html(content, status = 200) {
  return new Response(content, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

function esc(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderAuthorizePage(p, errorMsg = "") {
  return `<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>MCP Bağlantı Onayı</title>
  <style>
    body { font-family: system-ui, sans-serif; background:#0f172a; color:#f8fafc; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
    .card { background:#1e293b; padding:24px; border-radius:12px; width:100%; max-width:360px; box-shadow:0 10px 25px rgba(0,0,0,.35); }
    h2 { margin:0 0 8px; font-size:20px; }
    p { margin:0 0 16px; color:#94a3b8; font-size:14px; }
    input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #334155; background:#0f172a; color:#fff; margin-bottom:12px; }
    button { width:100%; padding:10px; border:0; border-radius:8px; background:#3b82f6; color:#fff; font-weight:600; cursor:pointer; }
    .err { color:#f87171; font-size:13px; margin-bottom:12px; }
  </style>
</head>
<body>
  <form class="card" method="POST" action="/authorize">
    <h2>MCP Bağlantısını Onayla</h2>
    <p>Devam etmek için Worker kurulumunda belirlediğin proxy şifresini gir.</p>
    ${errorMsg ? `<div class="err">${esc(errorMsg)}</div>` : ""}
    <input type="hidden" name="client_id" value="${esc(p.client_id)}" />
    <input type="hidden" name="redirect_uri" value="${esc(p.redirect_uri)}" />
    <input type="hidden" name="state" value="${esc(p.state)}" />
    <input type="hidden" name="code_challenge" value="${esc(p.code_challenge)}" />
    <input type="hidden" name="code_challenge_method" value="${esc(p.code_challenge_method)}" />
    <input type="password" name="passcode" placeholder="PROXY_PASSCODE" required autofocus />
    <button type="submit">Yetkilendir ve Bağlan</button>
  </form>
</body>
</html>`;
}

function b64urlEncode(bytes) {
  let binary = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function b64urlDecode(str) {
  const padded =
    str.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function hmacSha256Hex(msg, secret) {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(msg)
  );
  return [...new Uint8Array(sig)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256B64Url(input) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input)
  );
  return b64urlEncode(new Uint8Array(digest));
}

async function signPayload(payload, secret) {
  const data = b64urlEncode(
    new TextEncoder().encode(JSON.stringify(payload))
  );
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(data)
  );
  return `${data}.${b64urlEncode(new Uint8Array(sig))}`;
}

async function verifyPayload(token, secret) {
  if (!token || !secret || !token.includes(".")) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const key = await importHmacKey(secret);
  const ok = await crypto.subtle.verify(
    "HMAC",
    key,
    b64urlDecode(sig),
    new TextEncoder().encode(data)
  );
  if (!ok) return null;
  try {
    const payload = JSON.parse(
      new TextDecoder().decode(b64urlDecode(data))
    );
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function constantTimeEqual(a, b) {
  const ab = new TextEncoder().encode(a);
  const bb = new TextEncoder().encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}
