"use strict";
// EyeHound report: draws the three views from the JSON block written by report.py. Names come from the AD: they are
// only ever set as text (textContent), never as HTML.
(function () {
  const D = JSON.parse(document.getElementById("eyehound-data").textContent);
  const SEV = ["critical", "high", "moderate", "low", "info"];
  const COLORS = {critical: "#d9264a", high: "#f2711c", moderate: "#e0a800", low: "#3b82f6", info: "#94a3b8"};
  const KINDS = {
    User: ["#17a673", "U"], Group: ["#e5a50a", "G"], Computer: ["#e2574c", "C"], Domain: ["#0ea5e9", "D"],
    GPO: ["#8b5cf6", "P"], OU: ["#f97316", "O"], Container: ["#64748b", "Ct"], CertTemplate: ["#a855f7", "T"],
    EnterpriseCA: ["#7c3aed", "CA"], RootCA: ["#6d28d9", "CA"], AIACA: ["#6d28d9", "CA"], NTAuthStore: ["#6d28d9", "NT"],
    IssuancePolicy: ["#9333ea", "IP"], AZUser: ["#2563eb", "U"], AZGroup: ["#1d4ed8", "G"], AZDevice: ["#1e40af", "D"],
    AZServicePrincipal: ["#3b82f6", "SP"], AZApp: ["#60a5fa", "A"], AZTenant: ["#0284c7", "T"], AZRole: ["#4f46e5", "R"],
    Accounts: ["#0b86b8", "∗"], More: ["#cbd5e1", "+"],
  };
  const ui = {tab: "paths", env: "*", rule: null, item: null, open: null, q: "", hq: "", sel: null};
  const rank = s => (SEV.indexOf(s) < 0 ? 9 : SEV.indexOf(s));
  const ran = r => r.status === "ok" || r.status === "baseline";
  const inEnv = i => ui.env === "*" || i.env === ui.env;
  const sevOf = (i, r) => i.severity || r.severity;
  const pct = x => (x == null ? "-" : (x >= 99.95 ? "100" : x.toFixed(1)) + " %");

  // --- DOM helpers ---------------------------------------------------------------------------------------------
  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    set(e, attrs);
    for (const k of kids.flat(Infinity)) if (k != null && k !== false) e.append(k instanceof Node ? k : String(k));
    return e;
  }
  function s(tag, attrs, ...kids) {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    set(e, attrs);
    for (const k of kids.flat(Infinity)) if (k != null && k !== false) e.append(k instanceof Node ? k : String(k));
    return e;
  }
  function set(e, attrs) {
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else if (k === "class") e.setAttribute("class", v);
      else e.setAttribute(k, v);
    }
  }
  const pill = sev => h("span", {class: "pill s-" + (sev || "info")}, sev || "info");
  const meter = (value, color) => h("div", {class: "meter"}, h("i", {style: `width:${Math.min(100, value || 0)}%;background:${color}`}));

  // --- data for the current domain ------------------------------------------------------------------------------
  function count(r) {
    return ui.env === "*" ? (r.count || 0) : ((r.by_env || {})[ui.env] || 0);
  }
  function items(r) {
    return (r.items || []).filter(inEnv);
  }
  function hist(byEnv) {
    return ((byEnv || {})[ui.env] || []);
  }
  function delta(points) {
    if (points.length < 2) return null;
    return points[points.length - 1][1] - points[points.length - 2][1];
  }
  function moved(d) {
    if (!d) return "";
    return h("span", {class: d > 0 ? "up" : "down"}, (d > 0 ? "▲ " : "▼ ") + Math.abs(d));
  }
  function exposureOf(env) {
    const by = (D.exposure || {}).by_environment || {};
    const rows = Object.entries(by).filter(([e]) => env === "*" || e === env).map(([, v]) => v);
    if (!rows.length) return null;
    const n = rows.reduce((a, v) => a + v.principals, 0), of = rows.reduce((a, v) => a + v.of, 0);
    return {principals: n, of: of, percent: of ? 100 * n / of : 0};
  }
  function attackTypes() {
    // the alert rules with findings here, the worst first
    return D.rules.filter(r => ran(r) && r.kind === "alert" && !r.counts && items(r).length).map(r => {
      const found = items(r);
      const worst = Math.min(...found.map(i => rank(sevOf(i, r))));
      const top = Math.max(-1, ...found.map(i => (i.exposure || {}).percent ?? -1));
      return {rule: r, items: found, sev: SEV[worst] || r.severity, top: top < 0 ? null : top,
              fresh: found.filter(i => i.new).length};
    }).sort((a, b) => rank(a.sev) - rank(b.sev) || (b.top ?? -1) - (a.top ?? -1) || b.items.length - a.items.length);
  }

  // --- charts ---------------------------------------------------------------------------------------------------
  function chart(points, label, w = 640, ht = 190) {
    const values = points.map(p => p[1]);
    if (values.length < 2) return h("p", {class: "muted small"}, "Only one run so far. The curve starts with the next one.");
    // counts from zero: a change of one account must not look like a fall
    const lo = 0, hi = Math.max(1, ...values) * 1.1;
    const L = 44, R = 12, T = 12, B = 26, step = (w - L - R) / (values.length - 1);
    const y = v => T + (1 - (v - lo) / (hi - lo)) * (ht - T - B);
    const pts = values.map((v, i) => [L + i * step, y(v)]);
    const line = pts.map(p => p.join(",")).join(" ");
    const g = s("svg", {viewBox: `0 0 ${w} ${ht}`, role: "img", "aria-label": `${label}: ${values[0]} to ${values.at(-1)}`});
    for (const v of [0, Math.round(hi / 2), Math.round(hi / 1.1)]) {
      g.append(s("line", {x1: L, x2: w - R, y1: y(v), y2: y(v), stroke: "#e2e8f0"}),
               s("text", {x: L - 8, y: y(v) + 4, "text-anchor": "end", "font-size": 11, fill: "#64748b"}, String(Math.round(v))));
    }
    g.append(s("polygon", {points: `${L},${ht - B} ${line} ${w - R},${ht - B}`, fill: "#19b8f0", "fill-opacity": .12}),
             s("polyline", {points: line, fill: "none", stroke: "#0b86b8", "stroke-width": 2.5}),
             s("circle", {cx: pts.at(-1)[0], cy: pts.at(-1)[1], r: 4.5, fill: "#0b86b8"}));
    for (const i of [0, Math.floor((values.length - 1) / 2), values.length - 1]) {
      g.append(s("text", {x: L + i * step, y: ht - 6, "font-size": 11, fill: "#64748b",
                          "text-anchor": i === 0 ? "start" : (i === values.length - 1 ? "end" : "middle")}, points[i][0]));
    }
    return g;
  }
  function spark(points, w = 110, ht = 26) {
    const values = points.map(p => p[1]);
    if (values.length < 2) return "";
    const hi = Math.max(...values), lo = Math.min(...values), step = w / (values.length - 1);
    const y = v => (hi === lo ? ht / 2 : ht - 3 - (v - lo) / (hi - lo) * (ht - 6));
    return s("svg", {width: w, height: ht, viewBox: `0 0 ${w} ${ht}`},
             s("polyline", {points: values.map((v, i) => `${i * step},${y(v)}`).join(" "), fill: "none", stroke: "#0b86b8",
                            "stroke-width": 1.6}));
  }

  // --- the attack path graph ------------------------------------------------------------------------------------
  function split(name, kind) {
    // "DOMAIN USERS@CORP.LOCAL" -> ["DOMAIN USERS", "@CORP.LOCAL"], a computer "HOST.CORP.LOCAL" -> ["HOST", ".CORP.LOCAL"]
    name = name || "";
    const at = name.lastIndexOf("@");
    if (at > 0) return [name.slice(0, at), name.slice(at)];
    const dot = name.indexOf(".");
    if (kind === "Computer" && dot > 0) return [name.slice(0, dot), name.slice(dot)];
    return [name, ""];
  }
  const cut = (t, n) => (t.length > n ? t.slice(0, n - 1) + "…" : t);
  // a name for a table cell: the domain apart, an unresolved SID "(CORP.LOCAL) S-1-5-21-a-b-c-1234" -> "S-1-5-21-…-1234"
  function short(name, kind) {
    let [main, rest] = split(name, kind);
    const m = /^\((.+)\) (S-1-.+)$/.exec(main);
    if (m) [main, rest] = [m[2], ` (${m[1]})`];
    return [main.replace(/^(S-1-5-21-)\d+-\d+-\d+-/, "$1…-"), rest];
  }

  function graphModel(item, rule) {
    const nodes = new Map(), edges = [];
    const add = (id, n, col) => {
      if (!nodes.has(id)) nodes.set(id, Object.assign({id: id, col: col}, n));
      return nodes.get(id);
    };
    if (item.object) {
      add(item.object.id, Object.assign({main: true}, item.object), 0);
      return {nodes, edges};
    }
    const src = item.source, known = (D.paths.nodes || {}), up = (D.paths.holders || {})[src.id];
    add(src.id, Object.assign({main: true}, src), 2);
    if (up) {
      for (const [n, m, kind] of up.edges) {
        add(n, known[n] || {name: n, kind: ""}, m === src.id ? 1 : 0);
        edges.push({a: n, b: m, kind: kind});
      }
      // what is not drawn: one node per column, its links dashed
      const sums = {};
      for (const [m, more] of Object.entries(up.more || {})) {
        const at = nodes.get(m);
        if (!at) continue;
        const col = Math.max(0, at.col - 1);
        sums[col] = (sums[col] || 0) + more;
        edges.push({a: "more:" + col, b: m, kind: "", dashed: true});
      }
      for (const [col, n] of Object.entries(sums)) {
        add("more:" + col, {name: `+${n.toLocaleString("en")} more`, sub: "links not drawn", kind: "More", more: true}, Number(col));
      }
      const exp = item.exposure;
      if (!up.edges.length && exp && exp.principals > 1) {
        add("all", {name: `${exp.principals} accounts`, sub: "every member", kind: "Accounts"}, 1);
        edges.push({a: "all", b: src.id, kind: "MemberOf", dashed: true});
      }
    }
    // the item's edge: named after the attack when the edge is only the right that opens it (ESC2: Enroll)
    const label = rule.edge_label ? `${rule.edge_label} (${item.edge})` : item.edge;
    const shown = (item.targets || []).slice(0, 8);
    for (const t of shown) {
      add("t:" + t.id, t, 3);
      edges.push({a: src.id, b: "t:" + t.id, kind: label, hot: true});
    }
    if ((item.target_count || 0) > shown.length) {
      add("t:more", {name: `+${item.target_count - shown.length} more`, kind: "More", more: true}, 3);
      edges.push({a: src.id, b: "t:more", kind: label, hot: true, dashed: true});
    }
    // what a target leads to (a certificate template: its CAs, NTAuth, the domain)
    const after = D.paths.after || {};
    let level = shown.map(t => [t.id, "t:" + t.id]);
    for (let col = 4; level.length && col < 8; col++) {
      const next = [];
      for (const [oid, at] of level) {
        for (const [to, kind] of after[oid] || []) {
          if (!nodes.has(to)) next.push([to, to]);
          add(to, known[to] || {name: to, kind: ""}, col);
          if (!edges.some(e => e.a === at && e.b === to)) edges.push({a: at, b: to, kind: kind});
        }
      }
      level = next;
    }
    return {nodes, edges};
  }

  // the layout is dagre's (vendor/dagre, MIT): nodes in ranks from left to right, ordered to cross as few edges as
  // possible, each edge label given its own place. We draw it: circles, curves through dagre's points, labels.
  // pick(what) is called with {edge}, {node} or null (the background) when the user clicks
  function graph(item, rule, pick) {
    const {nodes, edges} = graphModel(item, rule);
    const labelW = t => t.length * 6.2 + 14;
    // the second line: the node's domain only when it is not the finding's (it would repeat on every node)
    const here = String(item.env || "").toUpperCase();
    for (const n of nodes.values()) {
      const [main, rest] = n.more ? [n.name, ""] : split(n.name || n.id, n.kind);
      n.main1 = main;
      n.line2 = n.sub || (rest && rest.slice(1).toUpperCase() !== here ? rest : "");
    }
    const nameW = n => Math.max(64, Math.min(20, String(n.main1).length) * 7.6, Math.min(24, String(n.line2).length) * 6.4) + 12;
    const R = 32, BOX = 2 * R + 34;          // a node's box: its circle (halo included), then two lines of text
    const g = new dagre.graphlib.Graph({multigraph: true});
    g.setGraph({rankdir: "LR", nodesep: 16, edgesep: 14, ranksep: 26, marginx: 20, marginy: 20});
    g.setDefaultEdgeLabel(() => ({}));
    for (const [key, n] of nodes) g.setNode(key, {width: nameW(n), height: BOX});   // the map's key, not the object id
    // how far each object is from the holder: an edge that goes away from it (a session from the holder, a cycle)
    // is laid out the other way and drawn the way it goes, so everything flows towards the holder and its targets
    const src = item.source && item.source.id, far = new Map(src ? [[src, 0]] : []);
    for (let todo = src ? [src] : []; todo.length;) {
      const at = todo.shift();
      for (const e of edges) if (e.b === at && !far.has(e.a) && !String(e.a).startsWith("more:")) { far.set(e.a, far.get(at) + 1); todo.push(e.a); }
    }
    const drawn = edges.filter(e => nodes.has(e.a) && nodes.has(e.b) && e.a !== e.b);
    drawn.forEach((e, k) => {
      e.back = far.has(e.a) && far.has(e.b) && far.get(e.a) < far.get(e.b);
      e.name = "e" + k;
      const [v, w] = e.back ? [e.b, e.a] : [e.a, e.b];
      g.setEdge(v, w, Object.assign({minlen: 1}, e.kind ? {width: labelW(e.kind), height: 22, labelpos: "c"} : {}), e.name);
    });
    dagre.layout(g);
    const lift = BOX / 2 - R;                 // dagre works on box centres, the circles sit higher
    const W = Math.max(320, g.graph().width), H = Math.max(200, g.graph().height);
    for (const [key, n] of nodes) { const b = g.node(key); n.x = b.x; n.y = b.y - lift; }
    const color = COLORS[sevOf(item, rule)] || "#0b86b8";
    const svg = s("svg", {viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "attack path of the finding"});
    svg.size = [W, H];
    const main = [...nodes.values()].find(n => n.main), aim = [...nodes.values()].find(n => n.col === 3);
    svg.focus = main ? (main.x + (aim ? aim.x : main.x)) / 2 : W / 2;
    svg.append(s("defs", {},
      s("marker", {id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse"},
        s("path", {d: "M0,0 L10,5 L0,10 z", fill: "#94a3b8"})),
      s("marker", {id: "arrow-hot", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse"},
        s("path", {d: "M0,0 L10,5 L0,10 z", fill: color})),
      s("marker", {id: "arrow-hl", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse"},
        s("path", {d: "M0,0 L10,5 L0,10 z", fill: "#dc2626"}))));
    // an edge under the mouse, or the one clicked, is shown with the rest of its path (every edge after it) in red
    let pinned = null;
    const light = on => {
      on = on || pinned;
      const lit = new Set();
      if (on) {
        lit.add(on);
        const seen = new Set([on.b]), todo = [on.b];
        while (todo.length) {
          const at = todo.pop();
          for (const x of drawn) if (x.a === at && !x.back) { lit.add(x); if (!seen.has(x.b)) { seen.add(x.b); todo.push(x.b); } }
        }
      }
      for (const x of drawn) {
        const hl = lit.has(x);
        x.els.forEach(el => el.classList.toggle("hl", hl));
        x.line.setAttribute("marker-end", hl ? "url(#arrow-hl)" : x.marker);
      }
    };
    svg.pin = e => { pinned = e; light(null); };
    const choose = e => ev => { ev.stopPropagation(); pinned = e; light(null); pick({edge: e}); };
    const toward = (from, to, r) => {
      const vx = to[0] - from[0], vy = to[1] - from[1], d = Math.hypot(vx, vy) || 1;
      return [from[0] + vx / d * r, from[1] + vy / d * r];
    };
    const tags = [];
    for (const e of drawn) {
      const a = nodes.get(e.a), b = nodes.get(e.b);
      e.from = a; e.to = b;
      const info = g.edge(e.back ? e.b : e.a, e.back ? e.a : e.b, e.name);
      let mid = (info.points || []).slice(1, -1).map(p => [p.x, p.y - lift]);
      if (e.back) mid = mid.reverse();
      const ra = a.main ? 27 : 22, rb = (b.main ? 27 : 22) + 3;
      const first = mid[0] || [b.x, b.y], last = mid.at(-1) || [a.x, a.y];
      const pts = [toward([a.x, a.y], first, ra), ...mid, toward([b.x, b.y], last, rb)];
      // one smooth curve through the points: each piece leaves and arrives level
      let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
      for (let q = 1; q < pts.length; q++) {
        const [x0, y0] = pts[q - 1], [x1, y1] = pts[q], c = (x1 - x0) / 2;
        d += ` C${(x0 + c).toFixed(1)},${y0.toFixed(1)} ${(x1 - c).toFixed(1)},${y1.toFixed(1)} ${x1.toFixed(1)},${y1.toFixed(1)}`;
      }
      e.marker = `url(#${e.hot ? "arrow-hot" : "arrow"})`;
      e.line = s("path", {d: d, fill: "none", stroke: e.hot ? color : "#94a3b8", "stroke-width": e.hot ? 2.4 : 1.6,
                          "stroke-dasharray": e.dashed ? "5 4" : null, "marker-end": e.marker});
      e.els = [e.line];
      const hit = s("path", {d: d, fill: "none", stroke: "transparent", "stroke-width": 14, class: "hit"});
      for (const el of [hit]) {
        el.addEventListener("mouseenter", () => light(e));
        el.addEventListener("mouseleave", () => light(null));
        if (e.kind && !e.dashed) el.addEventListener("click", choose(e));
      }
      svg.append(e.line, hit);
      if (e.kind && info.x != null) {
        const w = labelW(e.kind), x = info.x, y = info.y - lift;
        const tag = s("g", {class: "tag"}, s("rect", {x: x - w / 2, y: y - 10, width: w, height: 19, rx: 9.5, fill: "#fff",
                                                      stroke: e.hot ? color : "#cbd5e1"}),
                      s("text", {x: x, y: y + 3.5, "text-anchor": "middle", "font-size": 10.5, "font-weight": 700,
                                 fill: e.hot ? color : "#475569"}, e.kind));
        tag.addEventListener("mouseenter", () => light(e));
        tag.addEventListener("mouseleave", () => light(null));
        if (!e.dashed) tag.addEventListener("click", choose(e));
        e.els.push(...tag.children);
        tags.push(tag);
      }
    }
    svg.append(...tags);                      // labels above every line
    for (const n of nodes.values()) {
      const [fill, glyph] = KINDS[n.kind] || ["#475569", (n.kind || "?").slice(0, 1)];
      const r = n.main ? 25 : 20, t0 = n.t0 || n.tier_zero;
      const gn = s("g", {class: "node", transform: `translate(${n.x},${n.y})`, style: n.more ? null : "cursor:pointer"});
      if (!n.more) gn.addEventListener("click", ev => { ev.stopPropagation(); pinned = null; light(null); pick({node: n}); });
      gn.append(s("title", {}, `${n.name || n.id}${n.kind && !n.more ? " (" + n.kind + ")" : ""}${t0 ? ", Tier Zero" : ""}`));
      if (n.main) gn.append(s("circle", {r: r + 7, fill: "#19b8f0", "fill-opacity": .18}));
      gn.append(s("circle", {r: r, fill: n.more ? "#f1f5f9" : fill, stroke: n.more ? "#94a3b8" : (t0 ? "#f5b301" : "#fff"),
                             "stroke-width": t0 ? 4 : 2, "stroke-dasharray": n.more ? "4 3" : null}));
      gn.append(s("text", {y: 4.5, "text-anchor": "middle", "font-size": glyph.length > 1 ? 11 : 14, "font-weight": 800,
                           fill: n.more ? "#475569" : "#fff"}, glyph));
      if (t0) {
        gn.append(s("rect", {x: r - 12, y: -r - 6, width: 22, height: 14, rx: 4, fill: "#f5b301"}),
                  s("text", {x: r - 1, y: -r + 4.5, "text-anchor": "middle", "font-size": 9, "font-weight": 800, fill: "#3b2a00"}, "T0"));
      }
      gn.append(s("text", {y: r + 16, "text-anchor": "middle", "font-size": 12, "font-weight": 700, fill: "#0f172a"}, cut(n.main1, 20)));
      if (n.line2) gn.append(s("text", {y: r + 30, "text-anchor": "middle", "font-size": 10.5, fill: "#64748b"}, cut(n.line2, 24)));
      svg.append(gn);
    }
    return svg;
  }

  // pan and zoom: the svg fills its box, the view starts fitted (never bigger than 1.3 times), drag to move, wheel
  // or the buttons to zoom. A click on the background (no drag) calls back(null)
  function zoomable(box, svg, back) {
    const [W, H] = svg.size;
    let v = null;
    const show = () => svg.setAttribute("viewBox", `${v.x} ${v.y} ${v.w} ${v.h}`);
    const fit = all => {
      // at first never smaller than 0.8: a long chain starts around the holder and its target, the rest a drag
      // away; the Fit button shows it all
      const cw = box.clientWidth || 800, ch = box.clientHeight || 500, k = Math.max(all ? 0 : 0.8, Math.min(cw / W, ch / H, 1.3));
      v = {w: cw / k, h: ch / k};
      v.x = v.w >= W ? (W - v.w) / 2 : Math.min(Math.max(svg.focus - v.w / 2, 0), W - v.w);
      v.y = v.h >= H ? (H - v.h) / 2 : Math.min(Math.max(0, H / 2 - v.h / 2), H - v.h);
      show();
    };
    const zoom = (f, px, py) => {
      px = px == null ? v.x + v.w / 2 : px; py = py == null ? v.y + v.h / 2 : py;
      const w = Math.min(Math.max(v.w * f, 120), Math.max(W, H) * 6);
      f = w / v.w;
      v = {x: px - (px - v.x) * f, y: py - (py - v.y) * f, w: v.w * f, h: v.h * f};
      show();
    };
    const at = ev => { const r = svg.getBoundingClientRect(); return [v.x + (ev.clientX - r.left) / r.width * v.w, v.y + (ev.clientY - r.top) / r.height * v.h]; };
    svg.addEventListener("wheel", ev => { ev.preventDefault(); const [x, y] = at(ev); zoom(ev.deltaY > 0 ? 1.15 : 1 / 1.15, x, y); }, {passive: false});
    let drag = null;
    svg.addEventListener("pointerdown", ev => {
      if (ev.target.closest(".node, .tag, .hit")) return;
      drag = {x: ev.clientX, y: ev.clientY, v: Object.assign({}, v), moved: false};
      svg.setPointerCapture(ev.pointerId);
      svg.classList.add("drag");
    });
    svg.addEventListener("pointermove", ev => {
      if (!drag) return;
      const r = svg.getBoundingClientRect(), dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      v.x = drag.v.x - dx / r.width * v.w; v.y = drag.v.y - dy / r.height * v.h;
      show();
    });
    svg.addEventListener("pointerup", () => { if (drag && !drag.moved) back(null); drag = null; svg.classList.remove("drag"); });
    new ResizeObserver(() => fit()).observe(box);
    fit();
    return {fit, zoom};
  }

  // --- views -------------------------------------------------------------------------------------------------------
  function header() {
    const eye = s("svg", {width: 34, height: 22, viewBox: "0 0 34 22", "aria-hidden": "true"},
      s("path", {d: "M1 11 Q17 -5 33 11 Q17 27 1 11 Z", fill: "none", stroke: "#19b8f0", "stroke-width": 1.8}),
      s("circle", {cx: 17, cy: 11, r: 6.2, fill: "none", stroke: "#19b8f0", "stroke-width": 1.6}),
      s("circle", {cx: 17, cy: 11, r: 3, fill: "#19b8f0"}),
      ...[[1, 11], [33, 11], [17, 3], [17, 19], [8, 6], [26, 6], [8, 16], [26, 16]].map(([x, y]) =>
        s("circle", {cx: x, cy: y, r: 1.5, fill: "#19b8f0"})));
    const tabs = [["paths", "Attack paths"], ["posture", "Posture"], ["hygiene", "Hygiene"]].map(([id, label]) =>
      h("button", {class: ui.tab === id ? "on" : null, onclick: () => { ui.tab = id; location.hash = id; render(); }}, label));
    const pick = h("select", {class: "env", "aria-label": "Domain", onchange: e => { ui.env = e.target.value; ui.rule = ui.item = ui.open = ui.sel = null; render(); }},
      h("option", {value: "*"}, "All domains"), D.envs.map(e => h("option", {value: e}, e)));
    pick.value = ui.env;
    return h("header", {}, h("div", {class: "bar"},
      h("div", {class: "brand"}, eye, h("span", {}, h("span", {class: "eye"}, "Eye"), "Hound")),
      h("nav", {class: "tabs"}, tabs), h("div", {class: "spacer"}), pick,
      h("div", {class: "asof"}, `Data as of ${(D.run.data_as_of || "").replace("T", " ").slice(0, 16)}, run ${D.run.id}`, h("br"),
        h("a", {href: "findings.csv", download: "eyehound-findings.csv", title: "Every finding, one row each"}, "Download all findings (CSV)"))));
  }

  function bannerList() {
    return D.banners.filter(b => !b.env || ui.env === "*" || b.env === ui.env)
      .map(b => h("div", {class: "banner " + b.level}, h("b", {}, b.title), h("br"), b.text));
  }

  // Attack paths: the finding types on the left; in the middle the graph of a finding and, under it, the findings
  // of the type; on the right what is selected (the finding, an edge or an object) and how to fix it
  function pathsView() {
    const types = attackTypes();
    if (!types.length) return h("div", {class: "card empty"}, "No attack path found" + (ui.env === "*" ? "." : " in " + ui.env + "."));
    const current = types.find(t => t.rule.id === ui.rule) || types[0];
    ui.rule = current.rule.id;
    const r = current.rule;
    const found = current.items.slice().sort((a, b) => rank(sevOf(a, r)) - rank(sevOf(b, r))
      || ((b.exposure || {}).percent || 0) - ((a.exposure || {}).percent || 0) || (b.new - a.new)
      || String(a.text).localeCompare(String(b.text)));
    const item = found.find(i => i.key === ui.item) || found[0];
    ui.item = item.key;
    const side = h("div", {class: "card side"},
      h("div", {class: "head"}, h("b", {}, "Finding types"), h("span", {class: "muted small"}, `${types.length}`)),
      types.map(t => h("div", {class: "type" + (t === current ? " on" : ""), onclick: () => { ui.rule = t.rule.id; ui.item = null; ui.q = ""; ui.sel = null; render(); }},
        h("span", {class: "sev-dot", style: `background:${COLORS[t.sev]}`}),
        h("div", {}, h("div", {class: "name"}, t.rule.name),
          h("div", {class: "sub"}, `${t.items.length} finding${t.items.length > 1 ? "s" : ""}`, t.fresh ? h("span", {class: "new"}, `${t.fresh} NEW`) : "")),
        h("div", {class: "pct", title: "highest exposure"}, t.top == null ? "" : pct(t.top)))));
    const gslot = h("div", {class: "gslot"}), pslot = h("div", {class: "pslot"});
    const center = h("div", {class: "center"}, gslot, findingTable(found, r, gslot, pslot));
    showFinding(gslot, pslot, item, r);
    return h("div", {class: "paths"}, side, h("div", {class: "stage"}, center, pslot));
  }

  // the findings of the type, one row each: who holds the right, the right and its target, where, how exposed
  function findingTable(found, r, gslot, pslot) {
    const rows = h("tbody", {class: "rows"});
    const fill = () => {
      rows.replaceChildren();
      const q = ui.q.toLowerCase();
      for (const i of found.filter(i => !q || String(i.text).toLowerCase().includes(q))) {
        const e = i.exposure, sev = sevOf(i, r), [who, dom] = short(headline(i), i.source && i.source.kind);
        rows.append(h("tr", {class: "row" + (i.key === ui.item ? " on" : ""), onclick: ev => {
            ui.item = i.key;
            rows.querySelectorAll(".row.on").forEach(x => x.classList.remove("on"));
            ev.currentTarget.classList.add("on");
            showFinding(gslot, pslot, i, r);
          }},
          h("td", {title: sev}, h("span", {class: "sev-dot", style: `background:${COLORS[sev]}`})),
          h("td", {class: "t", title: headline(i)}, who, i.new ? h("span", {class: "new"}, "NEW") : "", h("span", {class: "dom"}, dom)),
          h("td", {title: i.source ? action(i, r) : ""}, i.source ? action(i, r, true) : ""),
          h("td", {class: "num", title: e ? `${e.principals} of ${e.of} accounts` : sev},
            e ? h("b", {style: `color:${COLORS[sev]}`}, pct(e.percent)) : h("span", {class: "muted"}, sev),
            e ? h("span", {class: "muted small"}, ` ${e.principals} / ${e.of}`) : "")));
      }
      if (!rows.children.length) rows.append(h("tr", {}, h("td", {colspan: 4, class: "muted"}, "No finding matches.")));
    };
    fill();
    const tbl = h("div", {class: "tbl"}, h("table", {},
      h("colgroup", {}, ["sev", "who", "what", "exp"].map(c => h("col", {class: c}))),
      h("thead", {}, h("tr", {}, ["", "Holder", "Right and target", "Exposure"].map(x => h("th", {}, x)))),
      rows));
    setTimeout(() => { const on = rows.querySelector(".row.on"); if (on && on.offsetTop > tbl.clientHeight - 30) tbl.scrollTop = on.offsetTop - 70; });
    const search = h("input", {placeholder: "Search", value: ui.q, "aria-label": "Search the findings",
                               oninput: ev => { ui.q = ev.target.value; fill(); }});
    return h("div", {class: "card flist"},
      h("div", {class: "fhead"}, h("b", {}, `${found.length} finding${found.length > 1 ? "s" : ""}`),
        h("span", {class: "muted small"}, r.name), search),
      tbl);
  }

  // the graph and the side panel of one finding (a click in the list redraws only these: the list keeps its scroll)
  function showFinding(gslot, pslot, item, rule) {
    ui.sel = null;
    const panel = h("div", {class: "card panel"});
    const tell = sel => { ui.sel = sel; svg.pin(sel && sel.edge ? sel.edge : null); fillPanel(panel, item, rule); };
    const svg = graph(item, rule, tell);
    const canvas = h("div", {class: "canvas"}, svg);
    let view = null;
    const full = h("button", {class: "gbtn", title: "Hide the lists and give the graph the whole window (Esc to leave)",
                              onclick: () => toggleFull()}, "Full screen");
    const bar = h("div", {class: "gbar"},
      h("div", {class: "who"}, pill(sevOf(item, rule)), item.new ? h("span", {class: "new"}, "NEW") : "",
        h("b", {}, headline(item)), item.source ? h("span", {class: "muted"}, action(item, rule)) : ""),
      full);
    const tools = h("div", {class: "gtools"},
      h("button", {title: "Zoom in", onclick: () => view.zoom(1 / 1.3)}, "+"),
      h("button", {title: "Zoom out", onclick: () => view.zoom(1.3)}, "−"),
      h("button", {title: "Fit the graph to the view", onclick: () => view.fit(true)}, "Fit"));
    const hint = h("div", {class: "ghint"}, item.source
      ? "Left to right: who can reach the holder, the holder, what it controls in Tier Zero. Hover an edge to follow its path, click it to see how to fix it. Drag to move, scroll to zoom."
      : "This finding is about one object.");
    const graphBox = h("div", {class: "card gcard"}, bar, canvas, tools, hint);
    gslot.replaceChildren(graphBox);
    pslot.replaceChildren(panel);
    fillPanel(panel, item, rule);
    view = zoomable(canvas, svg, tell);
  }

  function toggleFull() {
    const paths = document.querySelector(".paths");
    if (!paths) return;
    const on = !paths.classList.contains("focus");
    paths.classList.toggle("focus", on);
    document.body.classList.toggle("noscroll", on);
    const b = paths.querySelector(".gbar .gbtn");
    if (b) b.textContent = on ? "Exit full screen" : "Full screen";
  }
  document.addEventListener("keydown", ev => {
    if (ev.key === "Escape" && document.querySelector(".paths.focus")) toggleFull();
  });

  const field = (l, v, wide, plain) => h("div", {class: "f" + (wide ? " wide" : "") + (plain ? " plain" : "")}, h("div", {class: "l"}, l), h("div", {class: "v"}, String(v)));

  function fillPanel(panel, item, rule) {
    const sel = ui.sel, back = h("button", {class: "link", onclick: () => { ui.sel = null; const svg = document.querySelector(".canvas svg"); if (svg && svg.pin) svg.pin(null); fillPanel(panel, item, rule); }}, "Back to the finding");
    if (sel && sel.edge) {
      const e = sel.edge, kind = e.hot ? item.edge : e.kind;
      const fix = e.hot ? (rule.edge_fix || {})[item.edge] : (rule.edge_fix || {})[kind] || (D.edge_fix || {})[kind];
      const who = n => (n.more ? n.name : (n.name || n.id)) + (n.kind && !n.more ? ` (${n.kind})` : "");
      panel.replaceChildren(h("div", {class: "kicker"}, "Edge"), back,
        h("h3", {class: "big"}, e.kind),
        h("div", {class: "facts"}, field("From", who(e.from), true, true), field("To", who(e.to), true, true)),
        h("div", {class: "sect"}, h("h4", {}, "How to fix it"),
          fix ? h("p", {class: "fix"}, fix) : h("p", {class: "muted"}, "No remediation line for this edge kind. Its BloodHound help page explains it.")),
        e.hot ? h("p", {class: "muted small"}, "This is the edge of the finding: removing it closes this finding.")
          : h("p", {class: "muted small"}, "This edge is upstream of the holder: removing it cuts this path only, the finding stays while another path reaches the holder."));
      return;
    }
    if (sel && sel.node) {
      const n = sel.node, [main, rest] = split(n.name || n.id, n.kind), t0 = n.t0 || n.tier_zero;
      const f = [field("Kind", n.kind || "unknown"), field("Tier Zero", t0 ? "yes" : "no")];
      if (rest) f.push(field(n.kind && n.kind.startsWith("AZ") ? "Tenant" : "Domain", rest.slice(1)));
      if (n.id && !String(n.id).startsWith("t:") && n.id !== n.name) f.push(field("Object id", n.id, true));
      if (n.main) f.push(field("Role", "the holder of this finding", true));
      panel.replaceChildren(h("div", {class: "kicker"}, "Object"), back, h("h3", {class: "big"}, main), rest ? h("div", {class: "muted small"}, rest.slice(1)) : "",
        h("div", {class: "facts"}, f));
      return;
    }
    const e = item.exposure, f = [];
    if (e) {
      const where = e.from ? e.from.join(", ") : (e.forest ? `the forest of ${item.env}` : item.env);
      f.push(field("Exposure", `${pct(e.percent)} of ${where}`, true), field("Accounts with a path", `${e.principals} of ${e.of}`));
      if (e.direct_controllers != null) f.push(field("Direct controllers", e.direct_controllers));
      if (e.all_domains > e.principals) f.push(field("Across every domain", `${e.all_domains} accounts`));
      if (e.forest) f.push(field("Forest", e.forest.join(", "), true, true));
    }
    f.push(field("Domain", item.env + (item.named_domain ? ` (${item.named_domain})` : "")), field("First seen", item.first_seen));
    if (item.why) f.push(field("Severity", item.why, true, true));
    const fix = (rule.edge_fix || {})[item.edge];
    const [main1, rest1] = item.source ? split(headline(item), item.source.kind) : [headline(item), ""];
    const out = [h("div", {class: "kicker"}, "Finding"), h("h3", {class: "big"}, main1), rest1 ? h("div", {class: "muted small"}, rest1.slice(1)) : "",
      item.source ? h("div", {class: "muted"}, action(item, rule)) : "",
      h("div", {class: "facts"}, f)];
    if (fix) out.push(h("div", {class: "sect"}, h("h4", {}, `How to fix this ${item.edge}`), h("p", {class: "fix"}, fix)));
    if ((item.targets || []).length > 1) {
      out.push(h("details", {class: "more sect"}, h("summary", {}, `${item.target_count} targets`),
        h("div", {class: "tlist"}, item.targets.map(t => h("div", {}, t.name || t.id, t.t0 ? " (Tier Zero)" : ""))),
        item.target_count > item.targets.length ? h("p", {class: "muted small"}, `${item.target_count - item.targets.length} more not shown`) : ""));
    }
    out.push(h("div", {class: "sect about"}, h("h4", {}, "About this finding type"),
      h("div", {class: "title"}, h("b", {}, rule.name)),
      h("div", {class: "muted small"}, [rule.category, rule.by_exposure ? "severity set by exposure" : null].filter(Boolean).join(", ")),
      rule.description ? about(rule.description) : "",
      rule.remediation ? h("details", {class: "more"}, h("summary", {}, "How to fix this kind of finding"), h("div", {class: "fix", style: "margin-top:6px"}, rule.remediation)) : "",
      rule.references.length ? h("details", {class: "more"}, h("summary", {}, "References"),
        h("ul", {}, rule.references.map(u => h("li", {}, h("a", {href: u, target: "_blank", rel: "noopener noreferrer"}, u))))) : ""));
    panel.replaceChildren(...out);
  }

  // a finding in words: the holder, then what it can do and on what (the raw text when there is no edge)
  function headline(i) {
    return i.source ? (i.source.name || i.source.id) : i.text;
  }
  function action(i, rule, brief) {
    if (!i.source) return "";
    const edge = rule.edge_label ? `${rule.edge_label} (${i.edge})` : i.edge;
    const t = i.targets || [], name = t[0] ? (t[0].name || t[0].id) : "";
    const on = i.target_count > 1 ? `${i.target_count} objects` : (brief && name ? short(name, t[0].kind)[0] : name);
    return on ? `${edge} on ${on}` : edge;
  }

  // a rule's description: its first sentence, the rest folded (some explain a lot)
  function about(text) {
    const m = /^(.{40,}?[.:])\s+(.+)$/s.exec(text);
    if (!m || m[2].length < 80) return h("p", {style: "margin:10px 0 0;line-height:1.5"}, text);
    return h("div", {style: "margin:10px 0 0;line-height:1.5"}, h("p", {style: "margin:0"}, m[1]),
      h("details", {class: "more"}, h("summary", {}, "More"), h("p", {style: "margin:6px 0 0"}, m[2])));
  }

  function postureView() {
    const exp = exposureOf(ui.env), out = [];
    const alerts = D.rules.filter(r => ran(r) && r.kind === "alert" && !r.counts);
    const bySev = {};
    let fresh = 0;
    for (const r of alerts) for (const i of items(r)) {
      bySev[sevOf(i, r)] = (bySev[sevOf(i, r)] || 0) + 1;
      if (i.new) fresh++;
    }
    const gone = alerts.reduce((a, r) => a + r.gone_items.filter(inEnv).length, 0);
    const expHist = hist((D.exposure || {}).history);
    const t0 = D.rules.find(r => r.id === "tier-zero-principals" && ran(r));
    const kpi = (label, value, note, move) => h("div", {class: "card kpi"}, h("div", {class: "l"}, label),
      h("div", {}, h("span", {class: "v"}, value), " ", move || ""), h("div", {class: "muted small"}, note));
    out.push(h("div", {class: "grid kpis"},
      kpi("Exposure", exp ? pct(exp.percent) : "-", exp ? `${exp.principals} of ${exp.of} accounts outside Tier Zero have a path into Tier Zero` : "not measured this run", moved(delta(expHist))),
      t0 ? kpi("Tier Zero", count(t0), "principals in Tier Zero", moved(delta(hist(t0.history)))) : "",
      kpi("Critical findings", `${bySev.critical || 0}`, `${bySev.high || 0} high, ${Object.entries(bySev).filter(([k]) => k !== "critical" && k !== "high").reduce((a, [, n]) => a + n, 0)} moderate, low or info`),
      kpi("Since the last run", h("span", {}, h("span", {class: fresh ? "up" : ""}, `${fresh} new`), ", ", h("span", {class: gone ? "down" : ""}, `${gone} fixed`)), "findings that appeared or went away")));
    out.push(h("div", {class: "grid two"},
      h("div", {class: "card"}, h("h2", {}, "Exposed accounts over time"),
        h("p", {class: "muted small", style: "margin-top:-6px"}, "Enabled users and computers outside Tier Zero with an attack path into Tier Zero."),
        chart(expHist, "exposed accounts")),
      topFixes()));
    out.push(domainsTable());
    const curves = D.trends.filter(id => id !== "exposure").map(id => D.rules.find(r => r.id === id)).filter(r => r && ran(r));
    if (curves.length) {
      out.push(h("div", {}, h("h2", {}, "Trends"), h("div", {class: "grid trends"}, curves.map(r => {
        const p = hist(r.history);
        return h("div", {class: "card"}, h("div", {class: "muted", style: "font-weight:600"}, r.name),
          h("div", {}, h("span", {style: "font-size:24px;font-weight:800"}, count(r)), " ", moved(delta(p))), chart(p, r.name, 320, 120));
      }))));
    }
    return out;
  }

  function topFixes() {
    const tf = (D.exposure || {}).top_fixes;
    const rows = ((tf || {}).objects || []).filter(o => ui.env === "*" || o.environment === ui.env).slice(0, 6);
    const box = h("div", {class: "card fixes"}, h("h2", {}, "Top fixes"),
      h("p", {class: "muted small", style: "margin-top:-6px;line-height:1.5"}, "The attack paths of these accounts all go through these objects, so fixing one of them cuts every path behind it. Start here."));
    if (!rows.length) return box.append(h("p", {class: "muted"}, "No data for this domain.")), box;
    for (const [i, o] of rows.entries()) {
      const rights = Object.entries(o.rights || {}).slice(0, 2).map(([k, n]) => `${n} ${k}`).join(", ") || "holds a choke point";
      box.append(h("div", {class: "f"}, h("div", {class: "n"}, h("b", {}, `${i + 1}. ${o.name || o.objectid}`), h("b", {}, ui.env === "*" ? pct(o.percent) : `${o.principals}`)),
        meter(ui.env === "*" ? o.percent : 100 * o.principals / ((exposureOf(ui.env) || {}).principals || 1), "#19b8f0"),
        h("div", {class: "muted small", style: "margin-top:3px"}, [`${o.principals} account${o.principals === 1 ? "" : "s"}`, o.environment, rights].filter(Boolean).join(", "))));
    }
    return box;
  }

  function domainsTable() {
    const by = (D.exposure || {}).by_environment || {};
    const alerts = D.rules.filter(r => ran(r) && r.kind === "alert" && !r.counts);
    const rows = D.envs.filter(e => ui.env === "*" || e === ui.env).map(env => {
      const sev = {};
      for (const r of alerts) for (const i of r.items) if (i.env === env) sev[sevOf(i, r)] = (sev[sevOf(i, r)] || 0) + 1;
      return {env, e: by[env], sev};
    }).sort((a, b) => ((b.e || {}).percent ?? -1) - ((a.e || {}).percent ?? -1));
    const sevColor = p => (p >= 95 ? COLORS.critical : p >= 80 ? COLORS.high : p >= 40 ? COLORS.moderate : COLORS.low);
    return h("div", {class: "card", style: "padding:6px 6px 2px"}, h("h2", {style: "margin:10px 12px"}, "Domains"),
      h("table", {}, h("tr", {}, ["domain", "exposure", "", "accounts", "critical", "high", "other", "local groups read", "sessions read", "exposed, last runs"].map(t => h("th", {}, t))),
        rows.map(({env, e, sev}) => h("tr", {class: "click", onclick: () => { ui.env = env; render(); }},
          h("td", {}, h("b", {}, env), D.stale[env] ? h("div", {class: "small", style: "color:#a15c00"}, `not collected for ${D.stale[env]} days`) : ""),
          h("td", {style: "width:22%"}, e ? meter(e.percent, sevColor(e.percent)) : h("span", {class: "muted"}, "-")),
          h("td", {class: "num"}, e ? pct(e.percent) : ""), h("td", {class: "num"}, e ? `${e.principals} / ${e.of}` : ""),
          h("td", {class: "num", style: `color:${COLORS.critical}`}, sev.critical || ""), h("td", {class: "num", style: `color:${COLORS.high}`}, sev.high || ""),
          h("td", {class: "num muted"}, Object.entries(sev).filter(([k]) => k !== "critical" && k !== "high").reduce((a, [, n]) => a + n, 0) || ""),
          h("td", {class: "num"}, readCell((D.quality || {})[env], "local_groups")), h("td", {class: "num"}, readCell((D.quality || {})[env], "sessions")),
          h("td", {}, spark(((D.exposure || {}).history || {})[env] || []))))));
  }

  function readCell(q, what) {
    // BloodHound's data quality: the share of the domain's computers with local group data, or with sessions
    if (!q) return h("span", {class: "muted"}, "-");
    const low = what === "local_groups" && q.local_groups < 0.5;
    return h("span", {title: `Share of the domain's ${q.computers} computers BloodHound has this data for`,
      style: low ? "color:#a15c00;font-weight:600" : ""}, `${Math.round(q[what] * 100)} %`);
  }

  function hygieneView() {
    const shown = D.rules.filter(r => ran(r) && (r.kind === "posture" || r.counts) && count(r))
      .sort((a, b) => rank(a.severity) - rank(b.severity) || count(b) - count(a));
    const quiet = D.rules.filter(r => ran(r) && !count(r));
    const notRun = D.rules.filter(r => !ran(r));
    const table = h("table", {}, h("tr", {}, ["severity", "rule", "category", "count", "since last run", "last runs"].map(t => h("th", {}, t))));
    for (const r of shown) {
      const p = hist(r.history);
      const change = r.counts ? moved(delta(p)) : h("span", {}, r.appeared ? h("span", {class: "up"}, `+${r.appeared} `) : "", r.gone ? h("span", {class: "down"}, `−${r.gone}`) : "");
      table.append(h("tr", {class: "click" + (ui.open === r.id ? " open" : ""), onclick: () => { ui.open = ui.open === r.id ? null : r.id; ui.hq = ""; render(); }},
        h("td", {}, pill(r.severity)), h("td", {}, h("b", {}, r.name), h("div", {class: "muted small"}, r.id)),
        h("td", {class: "muted"}, r.category || ""), h("td", {class: "num"}, count(r) + (r.truncated ? " (cut)" : "")),
        h("td", {}, change), h("td", {}, spark(p))));
      if (ui.open === r.id) table.append(h("tr", {}, h("td", {colspan: 6}, ruleBody(r))));
    }
    return [h("div", {class: "card", style: "padding:6px 6px 2px"}, h("h2", {style: "margin:10px 12px"}, "Hygiene"),
        h("p", {class: "muted small", style: "margin:-4px 12px 8px"}, "These rules are counted at every run and raise no alerts. The goal is to bring the numbers down. Click a rule to see what it found."),
        shown.length ? table : h("div", {class: "empty"}, "No hygiene finding.")),
      quiet.length ? h("details", {class: "card more"}, h("summary", {}, `${quiet.length} rules with no findings`),
        h("p", {class: "muted", style: "line-height:1.6"}, quiet.map(r => r.name).join(", "))) : "",
      notRun.length ? h("details", {class: "card more"}, h("summary", {}, `Rules not run: ${notRun.length}`),
        h("table", {}, notRun.map(r => h("tr", {}, h("td", {}, h("b", {}, r.name), h("div", {class: "muted small"}, r.id)),
          h("td", {}, r.status), h("td", {class: "muted"}, r.reason || ""))))) : ""];
  }

  function ruleBody(r) {
    const box = h("div", {class: "inner"});
    if (r.description) box.append(h("p", {style: "margin:0 0 8px;line-height:1.5"}, r.description));
    if (r.remediation) box.append(h("p", {class: "fix", style: "margin:0 0 8px"}, h("b", {}, "How to fix: "), r.remediation));
    if (r.counts) {
      const rows = Object.entries(r.by_env).filter(([e]) => ui.env === "*" || e === ui.env).sort((a, b) => b[1] - a[1]);
      box.append(h("p", {class: "muted small"}, "This rule counts objects per domain and does not list them."),
        h("table", {}, rows.map(([e, n]) => h("tr", {}, h("td", {}, e), h("td", {class: "num"}, n), h("td", {}, spark((r.history || {})[e] || []))))));
      return box;
    }
    const list = items(r), body = h("tbody");
    const fill = () => {
      body.replaceChildren();
      const q = ui.hq.toLowerCase();
      for (const i of list.filter(i => !q || String(i.text).toLowerCase().includes(q))) {
        body.append(h("tr", {}, h("td", {style: "overflow-wrap:anywhere"}, i.text, i.new ? h("span", {class: "new"}, "NEW") : ""),
          h("td", {class: "muted"}, i.env), h("td", {class: "muted"}, i.first_seen)));
      }
    };
    fill();
    box.append(h("input", {placeholder: `Search ${list.length} findings`, value: ui.hq, onclick: e => e.stopPropagation(),
                           oninput: e => { ui.hq = e.target.value; fill(); },
                           style: "width:100%;padding:8px 10px;border:1px solid #e2e8f0;border-radius:8px;font:inherit;margin:4px 0 8px"}),
      h("div", {style: "max-height:420px;overflow-y:auto"}, h("table", {}, h("tr", {}, h("th", {}, "finding"), h("th", {}, "domain"), h("th", {}, "first seen")), body)),
      count(r) > list.length ? h("p", {class: "muted small"}, `${count(r) - list.length} more not shown (in the API: /api/items/${r.id})`) : "");
    return box;
  }

  function render() {
    const y = window.scrollY, side = document.querySelector(".side"), at = side ? side.scrollTop : 0;
    document.body.classList.remove("noscroll");
    const main = h("main", {class: ui.tab === "paths" ? "wide" : null}, bannerList(),
      ui.tab === "paths" ? pathsView() : ui.tab === "posture" ? h("div", {class: "grid"}, postureView()) : h("div", {class: "grid"}, hygieneView()));
    document.body.replaceChildren(header(), main);
    window.scrollTo(0, y);
    const again = document.querySelector(".side");
    if (again) {
      again.scrollTop = at;
      const on = again.querySelector(".type.on"), top = again.querySelector(".head").offsetHeight;
      if (on && (on.offsetTop < again.scrollTop + top || on.offsetTop > again.scrollTop + again.clientHeight - 60)) again.scrollTop = on.offsetTop - top;
    }
  }

  const start = location.hash.slice(1);
  if (["paths", "posture", "hygiene"].includes(start)) ui.tab = start;
  render();
})();
