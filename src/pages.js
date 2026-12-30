import { AGENT_SCOPES } from "./scopes.js";
import { escapeHtml as e } from "./util.js";

const STYLE = `
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f4f5f7;color:#16181d;font:16px/1.5 system-ui,sans-serif}
main{width:100%;max-width:440px;background:#fff;border:1px solid #e2e4e9;border-radius:16px;padding:32px}
.brand{font-weight:700;color:#2f4bd8;margin:0 0 16px}h1{font-size:24px;line-height:1.25;margin:0 0 8px}p{margin:0 0 16px;color:#5b616e}
form{display:grid;gap:14px}label{display:grid;gap:6px;font-weight:600;font-size:14px}
input:not([type=checkbox]):not([type=hidden]){font:inherit;padding:10px 12px;border:1px solid #c9cdd6;border-radius:8px;width:100%}
button{font:inherit;font-weight:600;padding:11px 16px;border-radius:8px;border:1px solid #2f4bd8;background:#2f4bd8;color:#fff;cursor:pointer}
button.secondary{background:#fff;color:#16181d;border-color:#c9cdd6}button.link{background:none;border:0;color:#2f4bd8;padding:0;font-weight:500}
.error{background:#fdecec;color:#a32020;padding:10px 12px;border-radius:8px}.foot{margin:18px 0 0;font-size:14px}a{color:#2f4bd8}
.scope{display:flex;gap:12px;align-items:flex-start;border:1px solid #e2e4e9;border-radius:10px;padding:12px;font-weight:400;cursor:pointer}
.scope input{margin-top:4px;width:18px;height:18px;flex:none}.scope code{display:block;font-weight:600;color:#16181d}.scope span{color:#5b616e}
.tag{font-size:12px;background:#fff1d6;color:#8a5a00;border-radius:6px;padding:1px 6px;margin-left:6px}
.actions{display:grid;grid-template-columns:1fr 1fr;gap:10px}.who{display:flex;justify-content:space-between;gap:8px;font-size:14px;background:#f4f5f7;padding:10px 12px;border-radius:8px;margin-bottom:16px}
small{color:#5b616e;word-break:break-all}`;

function layout(title, body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${e(title)} · Northline Market</title><style>${STYLE}</style></head><body><main><p class="brand">Northline Market</p>${body}</main></body></html>`;
}

const hidden = (r) => `<input type="hidden" name="request" value="${e(r.id)}"><input type="hidden" name="csrf" value="${e(r.csrf)}">`;
const errorBox = (error) => (error ? `<p class="error" role="alert">${e(error)}</p>` : "");

export function errorPage(message) {
  return layout("Sign-in problem", `<h1>We couldn't continue</h1><p>${e(message)}</p>`);
}

export function loginPage({ request, client, mode, error, values = {} }) {
  const signup = mode === "signup";
  const link = (m) => `/oauth/continue?request=${encodeURIComponent(request.id)}&screen=${m}`;
  const intro = client.firstParty
    ? signup ? "Create an account to buy and sell products." : "Sign in to continue to your account."
    : `<strong>${e(client.name)}</strong> wants to connect to your account. Sign in to review its permissions.`;
  return layout(signup ? "Create account" : "Sign in", `
<h1>${signup ? "Create your account" : "Sign in"}</h1><p>${intro}</p>${errorBox(error)}
<form method="post" action="/oauth/${signup ? "signup" : "login"}">${hidden(request)}
${signup ? `<label>Name<input name="name" autocomplete="name" required maxlength="80" value="${e(values.name)}"></label>` : ""}
<label>Email<input type="email" name="email" autocomplete="username" required value="${e(values.email)}"></label>
<label>Password<input type="password" name="password" autocomplete="${signup ? "new-password" : "current-password"}" required ${signup ? 'minlength="8" maxlength="72"' : ""}></label>
${signup ? "<small>Use at least 8 characters.</small>" : ""}
<button type="submit">${signup ? "Create account" : "Sign in"}</button></form>
<p class="foot">${signup ? `Already have an account? <a href="${e(link("login"))}">Sign in</a>` : `New here? <a href="${e(link("signup"))}">Create an account</a>`}</p>`);
}

export function consentPage({ request, client, user, error }) {
  const target = new URL(request.redirectUri);
  const scopes = request.scopes
    .map((scope) => {
      const info = AGENT_SCOPES[scope];
      return `<label class="scope"><input type="checkbox" name="scope" value="${e(scope)}" checked><div><code>${e(scope)}${info.sensitive ? '<span class="tag">Can make changes</span>' : ""}</code><span>${e(info.description)}</span></div></label>`;
    })
    .join("");
  return layout("Authorize agent", `
<h1>Authorize ${e(client.name)}</h1>
<p>This application registered itself, so its name is not verified. Choose what it may do. It never receives your password.</p>
<div class="who"><span>${e(user.email)}</span><form method="post" action="/oauth/switch">${hidden(request)}<button class="link">Switch account</button></form></div>
${errorBox(error)}
<form method="post" action="/oauth/consent">${hidden(request)}${scopes}
<small>Access will be sent to: ${e(target.host || target.protocol)}</small>
<div class="actions"><button class="secondary" name="decision" value="deny">Deny</button><button name="decision" value="allow">Allow</button></div></form>`);
}
