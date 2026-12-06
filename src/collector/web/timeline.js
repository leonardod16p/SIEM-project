"use strict";

const byId = (id) => document.getElementById(id);
const controls = Object.fromEntries([
    "filters", "kind", "ip", "search", "start", "end", "refresh", "error",
    "page", "rows", "empty", "pager", "latest", "older",
].map((name) => [name, byId("timeline-" + name)]));
const timeFormat = new Intl.DateTimeFormat("pt-BR", {
    day: "2-digit", month: "2-digit", year: "numeric",
    hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3,
});
const timeBasis = {
    captured: "Horário da captura",
    observed: "Horário em que o monitor observou o processo",
    reported: "Horário registrado pelo Windows",
};
const directionLabels = { sent: "Saída", received: "Entrada", same: "Mesmo IP" };
const number = new Intl.NumberFormat("pt-BR");

let filters = new URLSearchParams();
let before = null;
let next = null;
let pending = null;
let visibleRecords = "";

function showError(message = "") {
    controls.error.textContent = message;
    controls.error.hidden = !message;
}

function ipLink(ip, label = ip) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "ip-link";
    button.textContent = label;
    button.title = "Colocar " + ip + " em foco";
    button.addEventListener("click", () => {
        controls.ip.value = ip;
        controls.filters.requestSubmit();
    });
    return button;
}

function endpoint(ip, port) {
    if (!ip) return "—";
    const label = port == null ? ip : (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port;
    return ipLink(ip, label);
}

function renderRow(record) {
    const row = document.createElement("tr");
    const time = document.createElement("time");
    const date = new Date(record.timestamp_us / 1000);
    time.dateTime = date.toISOString();
    time.textContent = timeFormat.format(date);
    time.title = timeBasis[record.time_basis];
    row.insertCell().append(time);

    const source = document.createElement("span");
    source.className = "protocol";
    source.dataset.protocol = record.kind;
    source.textContent = record.source_label;
    row.insertCell().append(source);

    row.insertCell().textContent = record.network
        ? [record.network.protocol, record.network.length + " B", directionLabels[record.direction]]
            .filter(Boolean).join(" · ")
        : record.action;
    const detail = row.insertCell();
    detail.className = "timeline-subject";
    if (record.network) {
        const { source_ip, source_port, destination_ip, destination_port } = record.network;
        detail.append(endpoint(source_ip, source_port), " → ", endpoint(destination_ip, destination_port));
    } else {
        detail.textContent = record.executable || record.windows?.provider || record.host || "—";
    }
    detail.title = detail.textContent;

    const url = new URLSearchParams({
        source: record.source, session: record.session_id, record: record.record_id,
    });
    const link = document.createElement("a");
    link.className = "record-link";
    link.href = "/?" + url;
    link.textContent = "Sessão " + record.session_id;
    link.setAttribute("aria-label", "Abrir registro " + record.record_id + " da sessão " + record.session_id);
    row.insertCell().append(link);
    return row;
}

function render({ events, before: cursor, ip, summary }) {
    const keys = (ip || "") + "/" + events.map(({ key }) => key).join(",");
    if (keys !== visibleRecords) {
        controls.rows.replaceChildren(...events.map(renderRow));
        visibleRecords = keys;
    }
    controls.empty.hidden = events.length > 0;
    controls.empty.textContent = filters.size
        ? "Nenhum registro corresponde aos filtros." : "Os registros coletados aparecerão aqui.";
    controls.page.textContent = events.length ? events.length + " nesta página" : "";
    next = cursor;
    controls.pager.hidden = !before && !next;
    controls.latest.disabled = !before;
    controls.older.disabled = !next;
    if (!ip || summary) renderSummary(ip, summary);
}

function renderSummary(ip, summary) {
    byId("ip-summary").hidden = !summary;
    if (!summary) return;
    byId("ip-title").textContent = "Atividade de " + ip;
    const visiblePeers = summary.peers.filter(({ peer }) => peer).length;
    byId("ip-description").textContent = number.format(summary.peer_count) + " IPs distintos · "
        + number.format(summary.bytes) + " B observados"
        + (summary.peer_count > visiblePeers ? " · " + number.format(visiblePeers) + " IPs exibidos" : "");
    for (const [id, value] of Object.entries({
        packets: summary.packets, sent: summary.sent, received: summary.received, same: summary.same_ip,
    })) {
        byId("ip-" + id).textContent = number.format(value);
    }
    const rows = summary.peers.map((peer) => {
        const row = document.createElement("tr");
        row.insertCell().append(peer.same_ip ? "Mesmo IP" : peer.peer ? ipLink(peer.peer) : "IP indisponível");
        for (const value of [peer.sent, peer.received, peer.packets, peer.bytes + " B"]) {
            const cell = row.insertCell();
            cell.className = "size";
            cell.textContent = typeof value === "number" ? number.format(value) : value;
        }
        return row;
    });
    byId("ip-peers").replaceChildren(...rows);
}

async function load({ automatic = false } = {}) {
    if (automatic && pending) return;
    pending?.abort();
    const request = new AbortController();
    pending = request;
    const query = new URLSearchParams(filters);
    if (before) query.set("before", before);
    try {
        const response = await fetch("/api/timeline?" + query, { signal: request.signal });
        const result = await response.json();
        if (request.signal.aborted) return;
        if (!response.ok) throw new Error(result.error || "Não foi possível consultar o histórico.");
        showError();
        render(result);
    } catch (error) {
        if (request.signal.aborted) return;
        showError(error.message);
    } finally {
        if (pending === request) pending = null;
    }
}

function showPage(cursor = null) {
    before = cursor;
    load();
}

controls.filters.addEventListener("submit", (event) => {
    event.preventDefault();
    const start = controls.start.value ? new Date(controls.start.value).getTime() : null;
    const end = controls.end.value ? new Date(controls.end.value).getTime() : null;
    if (Number.isNaN(start) || Number.isNaN(end) || (start !== null && end !== null && start > end)) {
        showError("Confira o período. A data inicial deve vir antes da final.");
        return;
    }
    filters = new URLSearchParams();
    const ip = controls.ip.value.trim();
    if (ip) {
        filters.set("ip", ip);
        controls.kind.value = "packet";
    }
    if (controls.kind.value) filters.set("kind", controls.kind.value);
    if (controls.search.value.trim()) filters.set("search", controls.search.value.trim());
    if (start !== null) filters.set("since", start * 1000);
    if (end !== null) filters.set("until", end * 1000 + 999999);
    showPage();
});
controls.refresh.addEventListener("click", () => showPage());
controls.latest.addEventListener("click", () => showPage());
controls.older.addEventListener("click", () => showPage(next));
byId("ip-clear").addEventListener("click", () => {
    controls.ip.value = "";
    controls.kind.value = "";
    controls.filters.requestSubmit();
});
load();
setInterval(() => {
    if (!before && !document.hidden) load({ automatic: true });
}, 5000);
