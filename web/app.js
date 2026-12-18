(() => {
  "use strict";
  const root = document.getElementById("app");
  const toastBox = document.getElementById("toast");
  const pages = [
    "Overview",
    "Inbounds",
    "Network",
    "Outbounds",
    "IP sets",
    "Routing",
    "Settings",
    "Utilities",
  ];
  const icons = ["▦", "⌁", "◫", "↗", "▤", "⑂", "⚙", "◇"];
  const keys = [
    "overview",
    "clients",
    "prefixes",
    "outbounds",
    "sets",
    "rules",
    "settings",
    "utilities",
  ];
  const lists = {
    clients: "Inbounds",
    prefixes: "Prefixes",
    outbounds: "Outbounds",
    sets: "Sets",
    rules: "Rules",
  };
  const titles = {
    clients: "Inbounds",
    prefixes: "Network",
    outbounds: "Outbounds",
    sets: "IP sets",
    rules: "Routing",
  };
  const descriptions = {
    clients: "WireGuard peers, addresses, and monthly usage in one place.",
    prefixes: "Network prefixes available for client allocation.",
    outbounds: "External WireGuard connections used by routing rules.",
    sets: "Reusable destination groups for your routing policy.",
    rules: "Control where client traffic goes. Rules run from top to bottom.",
  };
  let state = null,
    page = "overview",
    search = "",
    busy = false,
    timer = null,
    modal = null,
    menuOpen = false,
    loginError = "",
    validationTimer = null,
    validationRun = 0;
  const esc = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  const arr = (v) => (Array.isArray(v) ? v : []);
  const config = () => state.Config;
  const stat = (id) => (state.Stats || {})[id] || {};
  const fmtBytes = (n) => {
    n = Number(n) || 0;
    if (n < 1024) return `${n} B`;
    const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), 4);
    return `${(n / 1024 ** i).toFixed(1)} ${["B", "KiB", "MiB", "GiB", "TiB"][i]}`;
  };
  const time = (n) =>
    n ? new Date(Number(n) * 1000).toLocaleString() : "Never";
  const effectiveAllowed = (x) =>
    x.AllowedIPs ||
    (x.IPv4 && x.IPv6
      ? "0.0.0.0/0, ::/0"
      : x.IPv4
        ? "0.0.0.0/0"
        : x.IPv6
          ? "::/0"
          : "None");
  const effectiveDNS = (x) => {
    const dns = x.DNS || config().Settings.DNS || "";
    return x.IPv4
      ? dns
      : dns
          .split(",")
          .map((v) => v.trim())
          .filter((v) => v.includes(":"))
          .join(", ");
  };
  const badge = (label, tone = "") =>
    `<span class="pill ${tone}"><span class="dot"></span>${esc(label)}</span>`;
  const notice = (s, info = false) =>
    s
      ? `<div class="notice ${info ? "info" : ""}" role="alert">${esc(s)}</div>`
      : "";
  const empty = (heading, body, button = "") =>
    `<div class="empty"><div class="glyph">⌁</div><h3>${esc(heading)}</h3><p>${esc(body)}</p>${button}</div>`;
  function message(text, error = false) {
    toastBox.textContent = text;
    toastBox.className = error ? "error" : "";
    clearTimeout(timer);
    timer = setTimeout(() => (toastBox.textContent = ""), 5000);
  }
  async function api(path, body) {
    let response;
    try {
      response = await fetch(
        "/api/" + path,
        body === undefined
          ? { credentials: "same-origin", cache: "no-store" }
          : {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              credentials: "same-origin",
              body: JSON.stringify(body),
            },
      );
    } catch {
      throw new Error(
        "Cannot reach the server. Check the connection and try again.",
      );
    }
    if (!response.ok)
      throw new Error(
        (await response.text()).trim() ||
          `Request failed (${response.status}).`,
      );
    if (response.status === 204) return {};
    const text = await response.text();
    try {
      return text ? JSON.parse(text) : {};
    } catch {
      return text;
    }
  }
  async function refresh(silent = false, forceRender = false) {
    try {
      const next = await api("state");
      if (!next || !next.Config)
        throw new Error("The server returned an invalid state.");
      state = next;
      if (
        forceRender ||
        (!modal &&
          !document.querySelector("#settings-form, #validate-form") &&
          !document.activeElement?.matches("#search"))
      )
        render();
    } catch (e) {
      if (!state || /sign in required|unauthorized/i.test(e.message)) {
        const expired = !!state;
        state = null;
        loginError = expired
          ? "Your session expired. Sign in again."
          : /sign in required/i.test(e.message)
            ? ""
            : e.message;
        renderLogin();
      } else if (!silent) message(e.message, true);
    }
  }
  function renderLogin() {
    root.innerHTML = `<div class="login-wrap"><div class="login-art"><div class="brand"><span class="brandmark">⌁</span>Tunnelbroker</div><div><h1>Your network,<br>under control.</h1><p>A private control plane for your WireGuard clients, routes, and policies.</p></div><small>Administrator access only</small></div><div class="login-panel"><div class="login-inner"><div class="eyebrow">Secure access</div><h2>Sign in</h2><p>Enter your administrator credentials to continue.</p>${notice(loginError)}<form id="login"><label>Username<input name="Username" autocomplete="username" required autofocus></label><label>Password<input type="password" name="Password" autocomplete="current-password" required></label><button class="btn primary" type="submit">Sign in to dashboard</button></form></div></div></div>`;
  }
  function shell(content) {
    root.innerHTML = `<div class="shell ${menuOpen ? "menu-open" : ""}"><aside class="sidebar"><a class="brand" href="#overview"><span class="brandmark">⌁</span>Tunnelbroker</a><div><div class="nav-label">Workspace</div><nav class="nav" aria-label="Main navigation">${pages.map((p, i) => `<a href="#${keys[i]}" class="${page === keys[i] ? "active" : ""}" ${page === keys[i] ? 'aria-current="page"' : ""}><span class="symbol" aria-hidden="true">${icons[i]}</span>${p}</a>`).join("")}</nav></div><div class="sidebar-foot"><strong>Private control plane</strong>Changes are applied to your server when saved.</div></aside><div class="maincol"><header class="topbar"><div class="top-actions"><button class="btn quiet icon mobile-menu" data-action="menu" aria-label="Toggle navigation">☰</button><span class="crumb">${esc(titles[page] || pages[keys.indexOf(page)] || "Overview")}</span></div><div class="top-actions">${badge(state.Error ? "Needs attention" : "Connected", state.Error ? "bad" : "good")}<button class="btn small" data-action="refresh"><span class="refresh-label">Refresh</span><span aria-hidden="true">↻</span></button><button class="btn small quiet" data-action="logout">Sign out</button></div></header><main id="main" class="content">${content}</main></div></div><div id="modal-root">${modal || ""}</div>`;
  }
  function head(title, sub, actions = "") {
    return `<div class="page-head"><div><div class="eyebrow">Control plane</div><h1>${esc(title)}</h1><p>${esc(sub)}</p></div>${actions ? `<div class="actions">${actions}</div>` : ""}</div>`;
  }
  function overview() {
    const c = config(),
      clients = arr(c.Inbounds),
      active = clients.filter((x) => x.Enabled),
      traffic = clients.reduce(
        (a, x) =>
          a + (Number(stat(x.ID).RX) || 0) + (Number(stat(x.ID).TX) || 0),
        0,
      );
    const recent = [...clients]
      .sort(
        (a, b) =>
          (Number(stat(b.ID).LastSeen) || 0) -
          (Number(stat(a.ID).LastSeen) || 0),
      )
      .slice(0, 5);
    return (
      head(
        "Overview",
        "A clear view of your network and its current health.",
        `<button class="btn" data-action="sync">↻ Synchronize</button><button class="btn primary" data-action="new" data-type="clients">＋ Add client</button>`,
      ) +
      notice(state.Error) +
      `<div class="grid metrics"><div class="card"><div class="metric-label">Active clients</div><div class="metric-number">${active.length}<small> / ${clients.length}</small></div><div class="metric-note">Enabled WireGuard peers</div></div><div class="card"><div class="metric-label">Network prefixes</div><div class="metric-number">${arr(c.Prefixes).length}</div><div class="metric-note">Configured address ranges</div></div><div class="card"><div class="metric-label">Outbound tunnels</div><div class="metric-number">${arr(c.Outbounds).filter((x) => x.Enabled).length}</div><div class="metric-note">Enabled connections</div></div><div class="card"><div class="metric-label">Monthly traffic</div><div class="metric-number">${fmtBytes(traffic)}</div><div class="metric-note">Combined client RX and TX</div></div></div><div class="split"><section class="card"><div class="section-head"><div><h2>Recent clients</h2><p>Last activity and current status</p></div><a class="btn small" href="#clients">View all →</a></div>${recent.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Client</th><th>Status</th><th>Last seen</th><th></th></tr></thead><tbody>${recent.map((x) => `<tr><td><strong>${esc(x.Remark || "Unnamed client")}</strong><small class="mono">${esc(x.IPv4 || "None")} · ${esc(x.IPv6 || "None")}</small></td><td>${badge(!x.Enabled ? "Disabled" : stat(x.ID).Status || "Enabled", !x.Enabled ? "" : "good")}</td><td>${esc(time(stat(x.ID).LastSeen))}</td><td><button class="btn small" data-action="edit" data-type="clients" data-id="${esc(x.ID)}">View</button></td></tr>`).join("")}</tbody></table></div>` : empty("No clients yet", "Add your first client to start managing WireGuard access.", `<button class="btn primary" data-action="new" data-type="clients">Add client</button>`)}</section><section class="card"><div class="section-head"><h2>System status</h2></div><div class="status-line"><span>Firewall</span><strong>${esc(state.Firewall || "Not reported")}</strong></div><div class="status-line"><span>BGP</span><strong>${esc(state.BGP || "Not reported")}</strong></div><div class="status-line"><span>Geo database</span><strong>${esc(state.GeoUpdated || "Not updated")}</strong></div><div class="status-line"><span>Revision</span><strong class="mono">${esc(state.Revision)}</strong></div><div style="margin-top:24px"><a class="btn" href="#utilities">Open utilities →</a></div></section></div>`
    );
  }
  function listing(type) {
    const all = arr(config()[lists[type]]),
      q = search.toLowerCase(),
      items = all.filter((x) =>
        Object.values(x).some((v) =>
          String(v ?? "")
            .toLowerCase()
            .includes(q),
        ),
      );
    const add = `<button class="btn primary" data-action="new" data-type="${type}">＋ Add ${type === "sets" ? "IP set" : type === "clients" ? "client" : type === "rules" ? "rule" : type === "prefixes" ? "prefix" : "outbound"}</button>`;
    const columns = {
      clients: ["Inbound", "Addresses / policy", "Usage this month", "Status"],
      prefixes: ["Prefix", "CIDR", "Stack / usage"],
      outbounds: ["Outbound", "Endpoint / policy", "Health / traffic"],
      sets: ["IP set", "Categories", "CIDRs"],
      rules: ["Rule", "Match", "Action", "Status"],
    }[type];
    return (
      head(titles[type], descriptions[type], add) +
      `<div class="toolbar"><div class="search"><input id="search" type="search" value="${esc(search)}" placeholder="Search ${esc(titles[type].toLowerCase())}" aria-label="Search ${esc(titles[type])}"></div><span class="muted">${items.length} of ${all.length} ${esc(titles[type].toLowerCase())}</span></div><section class="card" style="padding:0">${
        all.length
          ? items.length
            ? `<div class="table-wrap"><table class="table"><thead><tr>${columns.map((x) => `<th>${x}</th>`).join("")}<th><span class="sr-only">Actions</span></th></tr></thead><tbody>${items
                .map((x) => {
                  const idx = all.indexOf(x),
                    s = stat(x.ID);
                  let cells;
                  if (type === "clients") {
                    const used = (Number(s.RX) || 0) + (Number(s.TX) || 0),
                      limit = Number(x.QuotaGB) * 1000 ** 3;
                    cells = `<td><strong>${esc(x.Remark || "Unnamed client")}</strong><small class="mono">${esc(x.ID)}</small></td><td><span class="mono">${esc(x.IPv4 || "None")} · ${esc(x.IPv6 || "None")}</span><small>DNS: ${esc(effectiveDNS(x) || "Not set")}</small><small>Allowed IPs: ${esc(effectiveAllowed(x))}</small><small>Expires: ${esc(x.Expires || "Never")}</small></td><td>${fmtBytes(used)}${limit ? ` / ${esc(x.QuotaGB)} GB<div class="progress"><span style="width:${Math.min(100, (used / limit) * 100)}%"></span></div>` : ""}<small>${esc(time(s.LastSeen))}</small></td><td>${badge(!x.Enabled ? "Disabled" : s.Status || "Enabled", !x.Enabled ? "" : "good")}</td>`;
                  }
                  if (type === "prefixes")
                    cells = `<td><strong>${esc(x.Remark || "Unnamed prefix")}</strong><small class="mono">${esc(x.ID)}</small></td><td class="mono">${esc(x.CIDR)}</td><td>${badge(s.Status || "Not reported", s.Status && /export not confirmed|error|down|fail/i.test(s.Status) ? "warn" : s.Status ? "good" : "")}<small>Stack used by: ${esc(s.Endpoint || "Not reported")}</small><small>Peer traffic: RX ${fmtBytes(s.RX)} · TX ${fmtBytes(s.TX)}</small></td>`;
                  if (type === "outbounds")
                    cells = `<td><strong>${esc(x.Remark || "Unnamed outbound")}</strong><small class="mono">${esc(x.ID)}</small></td><td><span class="mono">${esc(s.Endpoint || x.ExitNode || "Not reported")}</span><small>DNS: ${esc(s.DNS || "Not reported")}</small><small>Allowed IPs: ${esc(s.AllowedIPs || "Not reported")}</small></td><td>${badge(!x.Enabled ? "Disabled" : s.Status || "Enabled", x.Enabled ? "good" : "")}<small>${Number(s.Latency || 0).toFixed(1)} ms · ${Number(s.Uptime || 0).toFixed(1)}% uptime</small><small>RX ${fmtBytes(s.RX)} · TX ${fmtBytes(s.TX)}</small></td>`;
                  if (type === "sets")
                    cells = `<td><strong>${esc(x.Remark || "Unnamed set")}</strong><small class="mono">${esc(x.ID)}</small></td><td>${esc(x.Categories || "—")}</td><td class="mono">${esc(x.CIDRs || "—")}</td>`;
                  if (type === "rules")
                    cells = `<td><strong>${esc(x.Remark || "Unnamed rule")}</strong><small class="mono">${esc(x.ID)}</small></td><td>${esc(x.Destinations || "All destinations")}<small>${arr(x.Inbounds).length ? `${x.Inbounds.length} selected clients` : "All clients"} · ${arr(x.Sets).length ? `${x.Sets.length} sets` : "No sets"}</small></td><td>${esc(x.Action || "direct")}</td><td>${badge(x.Enabled ? "Enabled" : "Disabled", x.Enabled ? "good" : "")}</td>`;
                  return `<tr>${cells}<td><div class="row-actions">${type === "clients" ? `<button class="btn small" data-action="client" data-id="${esc(x.ID)}">Config</button>` : ""}${type === "outbounds" ? `<button class="btn small" data-action="check" data-id="${esc(x.ID)}">Check</button>` : ""}${type === "rules" ? `<button class="btn small icon" title="Move up" aria-label="Move rule up" data-action="move" data-type="rules" data-id="${esc(x.ID)}" data-step="-1" ${idx === 0 ? "disabled" : ""}>↑</button><button class="btn small icon" title="Move down" aria-label="Move rule down" data-action="move" data-type="rules" data-id="${esc(x.ID)}" data-step="1" ${idx === all.length - 1 ? "disabled" : ""}>↓</button>` : ""}<button class="btn small" data-action="edit" data-type="${type}" data-id="${esc(x.ID)}">Edit</button><button class="btn small danger" data-action="delete" data-type="${type}" data-id="${esc(x.ID)}">Delete</button></div></td></tr>`;
                })
                .join("")}</tbody></table></div>`
            : empty(
                "No matching results",
                "Try another search term or clear your search.",
              )
          : empty(
              `No ${titles[type].toLowerCase()} yet`,
              `Create your first ${type === "sets" ? "IP set" : type.slice(0, -1)} to get started.`,
              add,
            )
      }</section>`
    );
  }
  const field = (name, label, value, opts = {}) =>
    `<label class="${opts.wide ? "wide" : ""}">${esc(label)}${opts.hint ? `<span class="hint">${esc(opts.hint)}</span>` : ""}${opts.textarea ? `<textarea name="${name}" rows="${opts.rows || 3}" ${opts.required ? "required" : ""} placeholder="${esc(opts.placeholder || "")}">${esc(value)}</textarea>` : opts.select ? `<select name="${name}">${opts.select.map(([v, t]) => `<option value="${esc(v)}" ${String(v) === String(value ?? "") ? "selected" : ""}>${esc(t)}</option>`).join("")}</select>` : `<input name="${name}" type="${opts.type || "text"}" value="${esc(value)}" ${opts.required ? "required" : ""} ${opts.min !== undefined ? `min="${opts.min}"` : ""} ${opts.step ? `step="${opts.step}"` : ""} placeholder="${esc(opts.placeholder || "")}" ${opts.autocomplete ? `autocomplete="${opts.autocomplete}"` : ""}>`}</label>`;
  const check = (name, label, value) =>
    `<label class="check"><input type="checkbox" name="${name}" ${value ? "checked" : ""}>${esc(label)}</label>`;
  const group = (text) => `<h3 class="group-title">${esc(text)}</h3>`;
  const multi = (name, label, options, selected, hint) =>
    `<div class="wide"><label>${esc(label)}<span class="hint">${esc(hint)}</span></label><div class="choices">${options.length ? options.map((x) => `<label class="choice"><input type="checkbox" name="${name}" value="${esc(x.ID)}" ${arr(selected).includes(x.ID) ? "checked" : ""}>${esc(x.Remark || x.ID)}</label>`).join("") : `<span class="muted">No options configured yet.</span>`}</div></div>`;
  function editorFields(type, x) {
    const c = config(),
      s = c.Settings || {};
    if (type === "clients")
      return (
        group("Identity and access") +
        field("Remark", "Client name", x.Remark, {
          required: true,
          placeholder: "Office laptop",
        }) +
        check("Enabled", "Enabled", x.Enabled ?? true) +
        group("Addresses") +
        field("IPv4", "IPv4 address", x.IPv4 ?? "auto", {
          hint: "auto, empty for none, or an explicit CIDR",
        }) +
        field("IPv6", "IPv6 address", x.IPv6 ?? "auto", {
          hint: "auto, auto/64, empty for none, or an explicit CIDR",
        }) +
        field("DNS", "DNS servers", x.DNS, {
          hint: "Comma separated; empty uses global DNS",
        }) +
        field("AllowedIPs", "Allowed IPs", x.AllowedIPs, {
          hint: "Comma separated destinations",
        }) +
        group("Limits") +
        field("Expires", "Expiration date", x.Expires, { type: "date" }) +
        field("QuotaGB", "Monthly quota (GB)", x.QuotaGB || 0, {
          type: "number",
          min: 0,
          step: "any",
          hint: "0 for unlimited",
        }) +
        field("MTU", "MTU override", x.MTU || 0, {
          type: "number",
          min: 0,
          hint: "0 inherits global value",
        }) +
        field("Keepalive", "Keepalive override (seconds)", x.Keepalive || 0, {
          type: "number",
          min: 0,
          hint: "0 inherits global value",
        }) +
        group("Key material") +
        field("PrivateKey", "Client private key", x.PrivateKey, {
          hint: "Leave blank to keep the existing private key",
          autocomplete: "off",
          wide: true,
        })
      );
    if (type === "prefixes")
      return (
        field("Remark", "Prefix name", x.Remark, {
          required: true,
          placeholder: "Primary network",
        }) +
        field("CIDR", "Network CIDR", x.CIDR, {
          required: true,
          placeholder: "2001:db8::/48",
        })
      );
    if (type === "outbounds")
      return (
        field("Remark", "Outbound name", x.Remark, { required: true }) +
        check("Enabled", "Enabled", x.Enabled ?? true) +
        field("ExitNode", "Exit node", x.ExitNode, {
          select: [
            ["", "Use WireGuard configuration"],
            ...[...new Set([...arr(state.ExitNodes), x.ExitNode].filter(Boolean))].map((n) => [n, `${n} · ${state.ExitStatus?.[n] || 'Unavailable'}`]),
          ],
          hint: "An available exit becomes ready once the daemon connects. Matching traffic is blocked while disconnected.",
        }) +
        field("ExitSlot", "Isolated Tailscale daemon", x.ExitSlot || (x.ExitNode ? "" : arr(state.ExitSlots)[0]), {
          select: [ ["", "Use original registration"], ...arr(state.ExitSlots).map(n=>[n,`wgtb-${n}`]) ],
          hint: "One enabled exit per daemon. Change the exit above to reuse this daemon.",
        }) +
        field("Config", "WireGuard configuration", x.Config, {
          textarea: true,
          rows: 9,
          wide: true,
          hint: "Provide either this configuration or an exit node, not both. This contains sensitive key material.",
        }) +
        '<div id="outbound-validation" class="wide muted" role="status">Paste a configuration to check its syntax automatically.</div>'
      );
    if (type === "sets")
      return (
        field("Remark", "Set name", x.Remark, { required: true }) +
        field("Categories", "Geo categories", x.Categories, {
          hint: "Comma separated category codes",
          placeholder: arr(state.Categories).slice(0, 3).join(", "),
        }) +
        field("CIDRs", "IP ranges", x.CIDRs, {
          textarea: true,
          wide: true,
          hint: "Comma separated CIDRs",
        }) +
        `<div class="wide muted">Available geo categories: ${esc(arr(state.Categories).join(", ") || "None loaded")}</div>`
      );
    if (type === "rules")
      return (
        field("Remark", "Rule name", x.Remark, { required: true }) +
        check("Enabled", "Enabled", x.Enabled ?? true) +
        field("Destinations", "Destinations", x.Destinations, {
          wide: true,
          hint: `Comma separated CIDRs or geo codes; empty matches all. Available: ${arr(state.Categories).join(", ") || "none loaded"}`,
        }) +
        field("Action", "Action", x.Action || "direct", {
          select: [
            ["direct", "Direct"],
            ["block", "Block"],
            ...arr(c.Outbounds).map((o) => [o.ID, o.Remark || o.ID]),
          ],
        }) +
        multi(
          "Inbounds",
          "Clients",
          arr(c.Inbounds),
          x.Inbounds,
          "No selection matches all clients",
        ) +
        multi(
          "Sets",
          "IP sets",
          arr(c.Sets),
          x.Sets,
          "Selected sets are combined",
        )
      );
    return "";
  }
  function settings() {
    const s = config().Settings || {};
    return (
      head(
        "Settings",
        "Configure the server, client defaults, and administrator access.",
      ) +
      `<section class="card panel">${notice(state.Error)}<form id="settings-form"><div class="field-grid">${group("Server and access")}${field("Username", "Administrator username", s.Username, { required: true })}${field("Password", "New password", "", { type: "password", hint: "Leave blank to keep your current password; use at least 16 characters", autocomplete: "new-password" })}${field("Endpoint", "Public endpoint", s.Endpoint, { placeholder: "vpn.example.com:51820" })}${field("Listen", "Panel TLS listen address", s.Listen, { placeholder: "0.0.0.0:8443", hint: "Changing this requires restarting the panel service" })}${field("Port", "WireGuard port", s.Port, { type: "number", min: 0 })}${field("UDPListeners", "Extra WireGuard UDP listeners", s.UDPListeners, { wide: true, placeholder: "192.0.2.10:443, 192.0.2.10:51821", hint: "Optional local IP:port pairs. Reserve unused UDP ports only. Set Public endpoint to the address clients should use." })}${group("Client defaults")}${field("DNS", "Client DNS", s.DNS, { hint: "Comma separated addresses" })}${field("OutDNS", "Outbound DNS", s.OutDNS, { hint: "Comma separated addresses" })}${field("MTU", "Client MTU", s.MTU, { type: "number", min: 0 })}${field("Keepalive", "Client keepalive (seconds)", s.Keepalive, { type: "number", min: 0 })}${field("OutMTU", "Outbound MTU", s.OutMTU, { type: "number", min: 0 })}${field("OutKeepalive", "Outbound keepalive (seconds)", s.OutKeepalive, { type: "number", min: 0 })}${group("Traffic policy")}${check("Isolate", "Isolate clients from one another", s.Isolate)}</div><div class="form-actions"><button type="submit" class="btn primary">Save settings</button></div></form></section>`
    );
  }
  function utilities() {
    return (
      head(
        "Utilities",
        "Maintenance, connection tests, and portable backups.",
      ) +
      `<div class="grid split"><div class="stack"><section class="card"><div class="section-head"><div><h2>Configuration backup</h2><p>Keep a copy of your current configuration in a safe place.</p></div></div><div class="actions"><a class="btn primary" href="/api/export" download="tunnelbroker-backup.json">↓ Download backup</a><button class="btn" data-action="import">↑ Restore backup</button></div><p class="muted" style="margin-top:16px">Backups may contain private keys. Store them securely. Restoring replaces the current configuration.</p></section><section class="card"><div class="section-head"><div><h2>Validate outbound</h2><p>Check a WireGuard configuration before using it.</p></div></div><form id="validate-form"><label>WireGuard configuration<textarea name="Config" rows="7" required placeholder="[Interface]&#10;PrivateKey = …"></textarea></label><div class="form-actions"><button class="btn" type="submit">Validate configuration</button></div></form><div id="validate-result"></div></section></div><div class="stack"><section class="card"><div class="section-head"><h2>Network operations</h2></div><p class="muted">Apply saved routing again or refresh the geo database.</p><div class="stack" style="margin-top:20px"><button class="btn" data-action="sync">↻ Synchronize network</button><button class="btn" data-action="update">↑ Refresh geo database</button></div></section><section class="card"><div class="section-head"><h2>Service details</h2></div><div class="status-line"><span>Configuration revision</span><strong>${esc(state.Revision)}</strong></div><div class="status-line"><span>Firewall</span><strong>${esc(state.Firewall || "Not reported")}</strong></div><div class="status-line"><span>BGP</span><strong>${esc(state.BGP || "Not reported")}</strong></div><div class="status-line"><span>Geo data updated</span><strong>${esc(state.GeoUpdated || "Not reported")}</strong></div></section></div></div>`
    );
  }
  function render() {
    if (!state) return renderLogin();
    shell(
      page === "overview"
        ? overview()
        : lists[page]
          ? listing(page)
          : page === "settings"
            ? settings()
            : utilities(),
    );
  }
  function dialog(title, body) {
    modal = `<div class="modal-backdrop" data-backdrop="true"><div class="modal" role="dialog" aria-modal="true" aria-label="${esc(title)}"><div class="modal-head"><h2>${esc(title)}</h2><button class="btn quiet icon" data-action="close" aria-label="Close dialog">✕</button></div><div class="modal-body">${body}</div></div></div>`;
    document.getElementById("modal-root").innerHTML = modal;
    document
      .querySelector(
        ".modal input:not([type=checkbox]),.modal textarea,.modal button",
      )
      ?.focus();
  }
  function close() {
    modal = null;
    ++validationRun;
    clearTimeout(validationTimer);
    document.getElementById("modal-root")?.replaceChildren();
  }
  function item(type, id) {
    return arr(config()[lists[type]]).find((x) => x.ID === id);
  }
  function openEditor(type, id) {
    const x = id ? item(type, id) : {};
    if (id && !x)
      return message("This item no longer exists. Refresh the page.", true);
    dialog(
      `${id ? "Edit" : "Add"} ${type === "sets" ? "IP set" : type === "clients" ? "client" : type === "rules" ? "rule" : type === "prefixes" ? "prefix" : "outbound"}`,
      `<form id="editor" data-type="${type}" data-id="${esc(id || "")}"><div class="field-grid">${editorFields(type, x)}</div><div class="form-actions"><button class="btn" type="button" data-action="close">Cancel</button><button class="btn primary" type="submit">${id ? "Save changes" : "Create item"}</button></div></form>`,
    );
  }
  function formData(form) {
    const fd = new FormData(form),
      result = {};
    for (const [k, v] of fd) result[k] = v;
    return result;
  }
  async function save(next, password = "") {
    if (busy) return;
    busy = true;
    try {
      await api("save", {
        Config: next,
        Revision: state.Revision,
        Password: password,
      });
      close();
      await refresh(false, true);
      message("Configuration saved.");
    } catch (e) {
      message(e.message, true);
      if (/revision|conflict|stale/i.test(e.message)) await refresh(true);
    } finally {
      busy = false;
    }
  }
  function statsHtml(s) {
    if (!s || typeof s !== "object")
      return `<p class="muted">No statistics returned.</p>`;
    return `<div class="status-line"><span>Status</span><strong>${esc(s.Status || "Not reported")}</strong></div><div class="status-line"><span>Received this month</span><strong>${fmtBytes(s.RX)}</strong></div><div class="status-line"><span>Sent this month</span><strong>${fmtBytes(s.TX)}</strong></div><div class="status-line"><span>Last seen</span><strong>${esc(time(s.LastSeen))}</strong></div><div class="status-line"><span>Latency</span><strong>${Number(s.Latency || 0).toFixed(1)} ms</strong></div><div class="status-line"><span>Uptime</span><strong>${Number(s.Uptime || 0).toFixed(1)}%</strong></div>${["Endpoint", "DNS", "AllowedIPs"].map((k) => (s[k] ? `<div class="status-line"><span>${k}</span><strong class="mono">${esc(s[k])}</strong></div>` : "")).join("")}`;
  }
  async function clientDialog(id) {
    dialog(
      "Client configuration",
      `<p class="muted">Loading client configuration…</p>`,
    );
    try {
      const response = await fetch("/api/client?id=" + encodeURIComponent(id), {
        credentials: "same-origin",
      });
      if (!response.ok)
        throw new Error(
          (await response.text()).trim() ||
            "Could not load client configuration.",
        );
      const text = await response.text();
      dialog(
        "Client configuration",
        `<p class="muted">Keep this configuration private. It may contain a client private key.</p><img class="qr" src="/api/qr?id=${encodeURIComponent(id)}" alt="QR code for client configuration"><pre class="codebox">${esc(text)}</pre><div class="form-actions"><button class="btn" data-action="copy-config">Copy configuration</button><button class="btn primary" data-action="download-client" data-id="${esc(id)}">Download configuration</button></div>`,
      );
    } catch (e) {
      dialog("Client configuration", notice(e.message));
    }
  }
  async function action(el) {
    const a = el.dataset.action,
      type = el.dataset.type,
      id = el.dataset.id;
    if (a === "menu") {
      menuOpen = !menuOpen;
      root.querySelector(".shell")?.classList.toggle("menu-open", menuOpen);
      return;
    }
    if (a === "close") return close();
    if (a === "refresh") {
      await refresh();
      if (page === "settings" || modal)
        message("Status refreshed. Unsaved edits are unchanged.");
      return;
    }
    if (a === "new" || a === "edit") return openEditor(type, id);
    if (a === "client") return clientDialog(id);
    if (a === "copy-config") {
      try {
        await navigator.clipboard.writeText(
          document.querySelector(".codebox")?.textContent || "",
        );
        message("Client configuration copied.");
      } catch {
        message(
          "Copy failed. Select and copy the configuration manually.",
          true,
        );
      }
      return;
    }
    if (a === "download-client") {
      try {
        const r = await fetch("/api/client?id=" + encodeURIComponent(id), {
          credentials: "same-origin",
        });
        if (!r.ok) throw new Error(await r.text());
        const blob = await r.blob(),
          link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = `${(item("clients", id)?.Remark || "client").replace(/[^a-z0-9_-]/gi, "_")}.conf`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 30000);
      } catch (e) {
        message(e.message, true);
      }
      return;
    }
    if (a === "import")
      return dialog(
        "Restore backup",
        `<p class="form-intro">Restoring a backup replaces your current configuration. Save a copy first if you need to keep it.</p><form id="import-form"><label>Backup JSON file<input type="file" name="backup" accept=".json,application/json" required></label><div class="form-actions"><button class="btn" type="button" data-action="close">Cancel</button><button class="btn danger" type="submit">Restore configuration</button></div></form>`,
      );
    if (a === "logout") {
      try {
        await api("logout", {});
        state = null;
        loginError = "";
        renderLogin();
      } catch (e) {
        message(e.message, true);
      }
      return;
    }
    if (a === "delete") {
      const x = item(type, id);
      if (!x || !confirm(`Delete ${x.Remark || id}? This cannot be undone.`))
        return;
      const next = structuredClone(config());
      next[lists[type]] = arr(next[lists[type]]).filter((v) => v.ID !== id);
      return save(next);
    }
    if (a === "move") {
      const next = structuredClone(config()),
        items = next.Rules,
        i = items.findIndex((x) => x.ID === id),
        j = i + Number(el.dataset.step);
      if (i < 0 || j < 0 || j >= items.length) return;
      [items[i], items[j]] = [items[j], items[i]];
      return save(next);
    }
    if (a === "sync" || a === "update") {
      if (busy) return;
      busy = true;
      el.disabled = true;
      try {
        await api(a, {});
        message(
          a === "sync" ? "Network synchronized." : "Geo database updated.",
        );
        await refresh(true);
      } catch (e) {
        message(e.message, true);
      } finally {
        busy = false;
        el.disabled = false;
      }
      return;
    }
    if (a === "check") {
      dialog(
        "Outbound connection check",
        '<p class="muted">Checking the connection…</p>',
      );
      try {
        const response = await api("check", { ID: id });
        dialog(
          "Outbound connection check",
          statsHtml(response.Stats || response),
        );
      } catch (e) {
        dialog("Outbound connection check", notice(e.message));
      }
    }
  }
  document.addEventListener("click", (e) => {
    const el = e.target.closest("[data-action]");
    if (el) {
      e.preventDefault();
      action(el);
    } else if (e.target.matches("[data-backdrop]")) close();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && modal) close();
  });
  document.addEventListener("input", (e) => {
    if (
      e.target.matches(
        '#editor[data-type="outbounds"] [name="Config"], #editor[data-type="outbounds"] [name="ExitNode"]',
      )
    ) {
      const form = e.target.form,
        output = form.querySelector("#outbound-validation"),
        configText = form.elements.Config.value.trim();
      clearTimeout(validationTimer);
      const run = ++validationRun;
      if (!configText || form.elements.ExitNode.value) {
        output.textContent =
          configText && form.elements.ExitNode.value
            ? "Choose either an exit node or a WireGuard configuration."
            : configText
              ? ""
              : "Paste a configuration to check its syntax automatically.";
        output.className = "wide muted";
      } else {
        output.textContent = "Checking configuration…";
        output.className = "wide muted";
        validationTimer = setTimeout(async () => {
          try {
            const result = await api("validate", { Config: configText });
            if (run !== validationRun || !output.isConnected) return;
            output.textContent = `Configuration valid${result.Endpoint ? " · " + result.Endpoint : ""}.`;
            output.className = "wide validation-ok";
          } catch (err) {
            if (run !== validationRun || !output.isConnected) return;
            output.textContent = err.message;
            output.className = "wide validation-error";
          }
        }, 550);
      }
    }
    if (e.target.id === "search") {
      search = e.target.value;
      const pos = e.target.selectionStart;
      render();
      const input = document.getElementById("search");
      input.focus();
      input.setSelectionRange(pos, pos);
    }
  });
  document.addEventListener("submit", async (e) => {
    const form = e.target;
    if (
      ![
        "login",
        "editor",
        "settings-form",
        "import-form",
        "validate-form",
      ].includes(form.id)
    )
      return;
    e.preventDefault();
    if (busy) return;
    if (form.id === "login") {
      const d = formData(form);
      busy = true;
      try {
        await api("login", { Username: d.Username, Password: d.Password });
        loginError = "";
        await refresh();
      } catch (err) {
        loginError = err.message;
        renderLogin();
      } finally {
        busy = false;
      }
      return;
    }
    if (form.id === "editor") {
      const type = form.dataset.type,
        id = form.dataset.id,
        prev = id ? item(type, id) : {},
        next = structuredClone(config()),
        d = formData(form),
        x = { ...prev, ...d, ID: id || "" };
      if (type === "clients") {
        x.Enabled = form.elements.Enabled.checked;
        for (const k of ["MTU", "Keepalive", "QuotaGB"])
          x[k] = Number(d[k] || 0);
        if (id && !x.PrivateKey) x.PrivateKey = "";
      }
      if (type === "outbounds" || type === "rules")
        x.Enabled = form.elements.Enabled.checked;
      if (type === "rules") {
        x.Inbounds = new FormData(form).getAll("Inbounds");
        x.Sets = new FormData(form).getAll("Sets");
      }
      if (type === "outbounds" && !x.ExitNode) x.ExitSlot = "";
      if (type === "outbounds" && Boolean(x.Config) === Boolean(x.ExitNode)) {
        message(
          "Specify either a WireGuard configuration or an exit node, not both.",
          true,
        );
        return;
      }
      if (
        type === "clients" &&
        x.Expires &&
        x.Expires < new Date().toISOString().slice(0, 10)
      ) {
        message("Expiration date must be today or later.", true);
        return;
      }
      if (!Array.isArray(next[lists[type]])) next[lists[type]] = [];
      if (id)
        next[lists[type]][next[lists[type]].findIndex((v) => v.ID === id)] = x;
      else next[lists[type]].push(x);
      return save(next);
    }
    if (form.id === "settings-form") {
      const next = structuredClone(config()),
        d = formData(form),
        password = d.Password || "";
      delete d.Password;
      if (password && password.length < 16) {
        message("Use a password of at least 16 characters.", true);
        return;
      }
      for (const k of ["Port", "MTU", "Keepalive", "OutMTU", "OutKeepalive"])
        d[k] = Number(d[k] || 0);
      d.Isolate = form.elements.Isolate.checked;
      d.PasswordHash = "";
      d.PrivateKey = "";
      next.Settings = { ...next.Settings, ...d };
      if (!Number.isInteger(d.Port) || d.Port < 0 || d.Port > 65535) {
        message("Enter a valid port between 0 and 65535.", true);
        return;
      }
      return save(next, password);
    }
    if (form.id === "import-form") {
      const file = form.elements.backup.files[0];
      if (!file) return;
      try {
        const c = JSON.parse(await file.text());
        if (
          !c ||
          typeof c !== "object" ||
          !c.Settings ||
          !["Prefixes", "Inbounds", "Outbounds", "Sets", "Rules"].every(
            (k) => c[k] == null || Array.isArray(c[k]),
          )
        )
          throw new Error(
            "This file is not a valid Tunnelbroker configuration.",
          );
        if (!confirm("Replace the current configuration with this backup?"))
          return;
        busy = true;
        await api("import", c);
        close();
        await refresh();
        message("Backup restored.");
      } catch (err) {
        message(err.message, true);
      } finally {
        busy = false;
      }
      return;
    }
    if (form.id === "validate-form") {
      const target = document.getElementById("validate-result");
      try {
        const result = await api("validate", {
          Config: form.elements.Config.value,
        });
        target.innerHTML = `<div class="notice info" style="margin-top:16px">Configuration validated.</div>${statsHtml(result.Stats || result)}`;
      } catch (err) {
        target.innerHTML = `<div style="margin-top:16px">${notice(err.message)}</div>`;
      }
    }
  });
  window.addEventListener("hashchange", () => {
    const next = location.hash.slice(1);
    page = keys.includes(next) ? next : "overview";
    search = "";
    menuOpen = false;
    close();
    if (state) render();
  });
  page = keys.includes(location.hash.slice(1))
    ? location.hash.slice(1)
    : "overview";
  refresh();
  setInterval(() => {
    if (state && document.visibilityState === "visible" && !busy) refresh(true);
  }, 30000);
})();
