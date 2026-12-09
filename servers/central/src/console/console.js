"use strict";
// Data is only ever inserted as text (textContent), never as HTML.

const $ = (s) => document.querySelector(s);
let token = sessionStorage.getItem("openvnc-session");
let state = null;
let events = [];
let page = "Machines";

function el(tag, props = {}, ...children) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...children);
  return e;
}

async function api(method, path, body) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  if (body) headers["Content-Type"] = "application/json";
  const r = await fetch(path, { method, headers, body: body && JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && path !== "/api/login") signedOut();
    throw new Error(data.error || "request failed (" + r.status + ")");
  }
  return data;
}

function say(text, ok) {
  const s = $("#status");
  s.textContent = "";
  s.className = ok ? "ok" : "";
  s.append(text);
}

function signedOut() {
  token = null;
  sessionStorage.removeItem("openvnc-session");
  $("#app").hidden = true;
  $("#login").hidden = false;
}

async function load() {
  try {
    state = await api("GET", "/api/admin/state");
    if (page === "Logs") events = (await api("GET", "/api/audit?limit=200")).events.reverse();
  } catch (e) {
    signedOut();
    $("#login .error").textContent = e.message;
    return;
  }
  $("#login").hidden = true;
  $("#app").hidden = false;
  render();
}

async function act(action, values, question) {
  if (question && !confirm(question)) return false;
  try {
    const r = await api("POST", "/api/admin/action", { action, ...values });
    await load();
    if (r.secret) say(el("span", {}, "Machine secret, shown only once: ", el("code", { textContent: r.secret })), true);
    else say("Done.", true);
    return true;
  } catch (e) {
    say(e.message);
    return false;
  }
}

// form: [name, label, type]
function form(title, action, fields, button, question) {
  const f = el("form");
  for (const [name, label, type = "text"] of fields) {
    const input = el("input", { name, type, autocomplete: type === "password" ? "new-password" : "off" });
    f.append(el("label", {}, label, input));
  }
  f.append(el("button", { textContent: button }));
  f.onsubmit = async (ev) => {
    ev.preventDefault();
    const values = {};
    for (const i of f.querySelectorAll("input")) values[i.name] = i.type === "checkbox" ? i.checked : i.value;
    if (await act(action, values, question)) f.reset();
  };
  return el("section", {}, el("h2", { textContent: title }), f);
}

// actions: (row) => [[label, action, values, question]]
function table(title, columns, rows, actions) {
  const head = el("tr", {}, ...columns.map((c) => el("th", { textContent: c })));
  if (actions) head.append(el("th"));
  const body = el("tbody");
  for (const row of rows) {
    const tr = el("tr");
    for (const c of columns) {
      const v = row[c];
      const td = el("td", { textContent: v === true ? "yes" : v === false ? "no" : (v ?? "") });
      td.dataset.label = c;
      tr.append(td);
    }
    if (actions) {
      const td = el("td", { className: "actions" });
      for (const [label, action, values, question] of actions(row)) {
        const danger = /_(del|block|disable)$/.test(action) ? "danger" : "quiet";
        td.append(el("button", { textContent: label, className: danger, onclick: () => act(action, values, question) }));
      }
      tr.append(td);
    }
    body.append(tr);
  }
  const content = rows.length
    ? el("div", { className: "table" }, el("table", {}, el("thead", {}, head), body))
    : el("p", { textContent: "Nothing here yet." });
  return el("section", {}, el("h2", { textContent: title }), content);
}

function passwordForm(user) {
  return () => {
    const f = form("New password for " + user, "user_password", [["password", "Password", "password"]], "Change");
    f.querySelector("form").append(el("input", { name: "user", type: "hidden", value: user }));
    $("main").prepend(f);
    f.querySelector("input").focus();
  };
}

const pages = {
  Machines: () => [
    table("Machines", ["machine", "name", "address", "port"], state.machines, (m) => [
      ["New secret", "machine_secret", { machine: m.machine }, "Replace the secret of " + m.machine + "? The old one stops working."],
      ["Delete", "machine_del", { machine: m.machine }, "Delete " + m.machine + " and its grants?"],
    ]),
    form("Add machine", "machine_add", [["machine", "Id"], ["name", "Name"], ["address", "Host or IP"], ["port", "Port (5901)"], ["fingerprint", "Certificate fingerprint"]], "Add"),
  ],
  Users: () => {
    const users = table("Users", ["user", "groups", "admin", "disabled"], state.users, (u) => [
      u.disabled
        ? ["Enable", "user_enable", { user: u.user }]
        : ["Disable", "user_disable", { user: u.user }, "Disable " + u.user + "?"],
      ["Delete", "user_del", { user: u.user }, "Delete " + u.user + "?"],
    ]);
    users.querySelectorAll("tbody tr").forEach((tr, i) => {
      tr.lastChild.prepend(el("button", { textContent: "Password", className: "quiet", onclick: passwordForm(state.users[i].user) }));
    });
    return [
      users,
      form("Add user", "user_add", [["user", "User"], ["password", "Password", "password"], ["groups", "Groups (comma separated)"], ["admin", "Administrator", "checkbox"]], "Add"),
      table("Groups", ["group"], state.groups, (g) => [["Delete", "group_del", { group: g.group }, "Delete group " + g.group + "?"]]),
      form("Add group", "group_add", [["group", "Group"]], "Add"),
    ];
  },
  Access: () => [
    table("Who can reach what", ["subject", "machine", "perms"], state.grants, (g) => [
      ["Remove", "grant_del", { subject: g.subject, machine: g.machine }, "Remove this access?"],
    ]),
    form("Grant access", "grant_add", [["subject", "user:name or group:name"], ["machine", "Machine id"], ["perms", "Permissions (view,control,...)"]], "Grant"),
  ],
  Management: () => [
    el("section", {}, el("p", { textContent: "Machines with central_manage = true ask for a sign-in here before opening their settings or stopping their server; only these people pass. Managing does not give access to the screen. Machine \u201c*\u201d means every machine." })),
    table("Who can manage what", ["subject", "machine"], state.managers || [], (g) => [
      ["Remove", "manage_del", { subject: g.subject, machine: g.machine }, "Remove this management grant?"],
    ]),
    form("Allow managing", "manage_add", [["subject", "user:name or group:name"], ["machine", "Machine id or *"]], "Allow"),
    el("section", {}, el("p", { textContent: "Machines with central_policy = true apply these settings over their own file within a minute (the service restarts its helper when no one is connected). A machine\u2019s own value wins over \u201c*\u201d." })),
    table("Central settings", ["machine", "key", "value"], state.policies || [], (p) => [
      ["Remove", "policy_unset", { machine: p.machine, key: p.key }, "Remove " + p.key + " from " + p.machine + "?"],
    ]),
    form("Set a setting", "policy_set", [["machine", "Machine id or *"], ["key", "Setting (view_only, lan_only, idle_timeout_secs, ...)"], ["value", "Value (true, 600, 10.0.0.0/8,...)"]], "Set"),
  ],
  Clients: () => [
    table("Clients", ["login", "name", "document", "id", "mail", "telephone", "blocked"], state.clients, (c) => [
      c.blocked
        ? ["Unblock", "client_unblock", { login: c.login }]
        : ["Block", "client_block", { login: c.login }, "Block " + c.login + "? Open sessions are closed."],
      ["Delete", "client_del", { login: c.login }, "Delete the registration of " + c.login + "?" + (c.blocked ? " It also removes the block." : "")],
    ]),
    form("Register or update client", "client_set", [["login", "Login"], ["name", "Name"], ["document", "Document"], ["id", "ID"], ["mail", "Mail", "email"], ["telephone", "Telephone", "tel"]], "Save"),
  ],
  Security: () => [
    form("Disconnect everyone", "disconnect_all", [], "Disconnect all", "Close every open session now?"),
    form("Renew access (everyone signs in again)", "renew", [["message", "Warning (optional)"], ["grace", "Seconds after the warning"]], "Renew", "Make everyone sign in again? This includes you."),
  ],
  Server: () => [
    table("Server", ["setting", "value"], Object.entries(state.server).map(([setting, value]) => ({ setting, value: value || "not set" }))),
    el("section", {}, el("p", { textContent: "Settings are changed with “openvnc-server setup” (see docs/deployment.md); restart the service afterwards." })),
  ],
  Logs: () => [
    table("Last 200 events", ["time", "event", "details"], events.map(({ ts, event, ...rest }) => ({
      time: new Date(ts * 1000).toLocaleString(),
      event,
      details: Object.entries(rest).filter(([, v]) => v !== "").map(([k, v]) => k + "=" + v).join(" "),
    }))),
  ],
};

function render() {
  $("#me").textContent = state.me;
  $("nav").replaceChildren(...Object.keys(pages).map((name) => {
    const b = el("button", { textContent: name, className: "quiet", onclick: () => { page = name; say(""); load(); } });
    if (name === page) b.setAttribute("aria-current", "page");
    return b;
  }));
  $("main").replaceChildren(...pages[page]());
}

$("#login").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  f.querySelector(".error").textContent = "";
  try {
    const r = await api("POST", "/api/login", { user: f.user.value, password: f.password.value });
    token = r.session;
    sessionStorage.setItem("openvnc-session", token);
    f.reset();
    await load();
  } catch (e) {
    f.querySelector(".error").textContent = e.message;
  }
};

$("#logout").onclick = async () => {
  await api("POST", "/api/logout").catch(() => {});
  signedOut();
};

if (token) load();
else signedOut();
