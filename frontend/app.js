const api = (path, opts = {}) =>
  fetch(path, { headers: { "Content-Type": "application/json" }, ...opts }).then((r) => r.json());

const cls = (s) => (s || "").replace(/\s+/g, "");
let lastIncidentId = null;

// ---- lanzar ataques -------------------------------------------------------
document.querySelectorAll(".atk").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const attack = btn.dataset.attack;
    btn.disabled = true;
    await api(`/api/attack/${attack}`, { method: "POST", body: JSON.stringify({}) });
    flashPipeline("st-detect");
    setTimeout(() => (btn.disabled = false), 800);
  });
});

document.getElementById("btn-restore").addEventListener("click", async (e) => {
  e.target.disabled = true;
  await api("/api/honeypot/restore", { method: "POST" });
  e.target.disabled = false;
});

document.getElementById("btn-evaluate").addEventListener("click", async (e) => {
  e.target.disabled = true;
  e.target.textContent = "⏳ Evaluando...";
  const m = await api("/api/evaluate", { method: "POST" });
  renderMetrics(m);
  e.target.textContent = "📊 Evaluar (30 episodios)";
  e.target.disabled = false;
});

// ---- pipeline visual ------------------------------------------------------
const STAGES = ["st-detect", "st-classify", "st-policy", "st-action", "st-verify"];
function flashPipeline(startId) {
  const start = STAGES.indexOf(startId);
  STAGES.slice(start).forEach((id, i) => {
    setTimeout(() => {
      document.getElementById(id).classList.add("active");
      setTimeout(() => document.getElementById(id).classList.remove("active"), 600);
    }, i * 250);
  });
}

// ---- polling de estado ----------------------------------------------------
async function poll() {
  try {
    const s = await api("/api/status");
    renderBadges(s);
    renderIncidents(s.recent_incidents);
    renderLive(s.live_log);
    renderRules(s.active_rules);
    renderBlocked(s.blocked_ips);
  } catch (_) {}
}

function renderBadges(s) {
  const eng = document.getElementById("badge-engine");
  eng.textContent = "motor: " + s.engine;
  eng.className = "badge " + (s.engine === "gemini" ? "llm" : "");
  document.getElementById("badge-fw").textContent = "firewall: " + s.firewall_mode;
  const ag = document.getElementById("badge-agent");
  ag.textContent = "agente: " + (s.running ? "activo" : "detenido");
  ag.className = "badge " + (s.running ? "on" : "");
  const n = (s.blocked_ips || []).length;
  const bb = document.getElementById("badge-blocked");
  bb.textContent = "IPs bloqueadas: " + n;
  bb.className = "badge " + (n > 0 ? "danger" : "");
}

function renderBlocked(list) {
  const box = document.getElementById("blocked");
  if (!list || !list.length) {
    box.innerHTML = '<p class="empty">Ninguna IP bloqueada.</p>';
    return;
  }
  box.innerHTML = list
    .map((b) => {
      const label = b.action === "aislamiento_subred" ? "aislada" : "bloqueada";
      const os = b.os_status ? `<div class="os">${b.os_status}</div>` : "";
      return `<div class="bip">
        <span><span class="ip">${b.ip}</span> · ${label}${os}</span>
        <span>${b.remaining}s</span>
      </div>`;
    })
    .join("");
}

function renderIncidents(list) {
  const box = document.getElementById("incidents");
  if (!list || !list.length) return;
  if (list[0].incident_id !== lastIncidentId) {
    lastIncidentId = list[0].incident_id;
    flashPipeline("st-classify");
  }
  box.innerHTML = list
    .map((inc) => {
      const verif = inc.policy_approved
        ? inc.verified
          ? `<span class="ok">✔ ${inc.verification_note}</span>`
          : `<span class="veto">✖ ${inc.verification_note}</span>`
        : `<span class="veto">⛔ ${inc.policy_note}</span>`;
      return `<div class="inc ${cls(inc.threat_class)}">
        <div class="inc-head">
          <span class="inc-id">${inc.incident_id} · ${inc.threat_class}</span>
          <span>
            <span class="chip sev-${inc.severity}">${inc.severity}</span>
            <span class="chip engine">${inc.engine}</span>
            <span class="chip">conf ${(inc.confidence * 100).toFixed(0)}%</span>
          </span>
        </div>
        <div class="inc-reason">${inc.reasoning || ""}</div>
        <div class="inc-action"><b>Acción:</b> ${inc.action_detail} ·
          <b>MTTC:</b> ${inc.mttc_seconds}s · <b>origen:</b> ${inc.src_ip || "—"}</div>
        <div class="inc-action">${verif}</div>
      </div>`;
    })
    .join("");
}

function renderLive(log) {
  const box = document.getElementById("live");
  if (!log) return;
  box.innerHTML = log
    .map((it) => {
      if (it.kind === "incident")
        return `<div class="inc">⟫ ${it.incident_id} ${it.threat_class} → ${it.action}</div>`;
      if (it.kind === "error") return `<div class="veto">! ${it.detail}</div>`;
      return `<div class="ev">· ${it.event_type} ${it.src_ip} ${it.signature || it.detail || ""}</div>`;
    })
    .join("");
}

function renderRules(rules) {
  const box = document.getElementById("rules");
  if (!rules || !rules.length) {
    box.innerHTML = '<p class="empty">Ninguna regla activa.</p>';
    return;
  }
  box.innerHTML = rules
    .map(
      (r) => `<div class="rule"><span>${r.rule_id} · <b>${r.action}</b> → ${r.target_ip}</span>
        <span>${r.remaining}s restantes</span></div>`
    )
    .join("");
}

function renderMetrics(m) {
  const box = document.getElementById("metrics");
  const C = m.clases;
  let table = "<table><tr><th>Real \\ Predicha</th>" + C.map((c) => `<th>${c}</th>`).join("") + "</tr>";
  C.forEach((r) => {
    table += `<tr><th>${r}</th>` + C.map((p) => {
      const v = m.matriz_confusion[r][p];
      return `<td class="${r === p && v ? "diag" : ""}">${v}</td>`;
    }).join("") + "</tr>";
  });
  table += "</table>";

  const kpis = `<div class="kpi-row">
    <div class="kpi"><b>${(m.exactitud * 100).toFixed(2)}%</b><small>Exactitud global</small></div>
    <div class="kpi"><b>${m.f1_macro.toFixed(3)}</b><small>F1-score macro</small></div>
    <div class="kpi"><b>${m.mttc_promedio}s</b><small>MTTC promedio</small></div>
    <div class="kpi"><b>${m.total_episodios}</b><small>Instancias evaluadas</small></div>
  </div>`;

  box.innerHTML = kpis + table;
}

poll();
setInterval(poll, 1000);

// --------------------------------------------------------------------------
// Autodeteccion de bloqueo del PROPIO navegador (lado atacante).
// - En AMBOS modos (sim y windows): /api/me responde blocked=true y se muestra
//   la pantalla roja. En modo windows el bloqueo real corta el resto del
//   trafico del atacante, pero se deja abierto el puerto del panel a proposito
//   para que pueda ver este aviso (misma experiencia que en sim).
// - Fallback: si /api/me dejara de responder de forma sostenida (p. ej. un
//   bloqueo total), tras varios fallos se asume bloqueo y se muestra el banner.
// --------------------------------------------------------------------------
const alertEl = document.getElementById("block-alert");
const alertDetail = document.getElementById("block-alert-detail");
const alertRemaining = document.getElementById("block-alert-remaining");
let hadConnection = false;
let failStreak = 0;

function showBlockAlert(ip, remaining, osNote) {
  alertDetail.textContent =
    `La IP ${ip || "de este equipo"} fue bloqueada por el agente tras detectar actividad maliciosa.`;
  const parts = [];
  if (remaining) parts.push(`El bloqueo se levantará automáticamente en ~${Math.ceil(remaining)} s.`);
  if (osNote) parts.push(osNote);
  alertRemaining.textContent = parts.join(" ");
  alertEl.classList.remove("hidden");
}
function hideBlockAlert() {
  alertEl.classList.add("hidden");
}

async function checkSelf() {
  try {
    const r = await fetch("/api/me", { cache: "no-store" });
    const me = await r.json();
    hadConnection = true;
    failStreak = 0;
    if (me.blocked) {
      showBlockAlert(me.ip, me.rule ? me.rule.remaining : null, me.rule ? me.rule.os_status : "");
    } else {
      hideBlockAlert();
    }
  } catch (_) {
    // Sin respuesta. Si antes habia conexion, probablemente el firewall real
    // corto el trafico de esta IP: mostramos el banner tras varios fallos.
    failStreak++;
    if (hadConnection && failStreak >= 3) {
      showBlockAlert(null, null,
        "Se perdió la conexión con el servidor: el firewall probablemente bloqueó tu tráfico.");
    }
  }
}

checkSelf();
setInterval(checkSelf, 1500);
