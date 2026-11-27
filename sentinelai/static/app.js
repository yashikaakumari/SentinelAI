"use strict";

// All scanned content is added with textContent, so it can never run as HTML.
const $ = (id) => document.getElementById(id);
let currentScan = null;

function readKey() {
  try {
    return sessionStorage.getItem("sentinel-key") || "";
  } catch {
    return "";
  }
}

let apiKey = readKey();

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function showMessage(text) {
  $("message").textContent = text;
  $("message").hidden = !text;
  if (text) $("message").scrollIntoView({ block: "nearest" });
}

async function request(path, options = {}) {
  const headers = { ...options.headers };
  if (apiKey) headers["X-API-Key"] = apiKey;
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      // The response was not JSON, so keep the general message.
    }
    throw new Error(detail);
  }
  return response;
}

function postJson(path, data) {
  return request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
}

// Run an action, disable the button while it runs and show any error.
async function run(button, action) {
  showMessage("");
  if (button) button.disabled = true;
  try {
    await action();
  } catch (error) {
    showMessage(error.message);
  } finally {
    if (button) button.disabled = false;
  }
}

async function loadHistory() {
  const scans = await (await request("/api/scans")).json();
  const items = scans.map((scan) => {
    const label = `${scan.grade}  ${scan.name} (findings: ${scan.finding_count})`;
    const button = element("button", label, "link");
    button.type = "button";
    button.addEventListener("click", () => run(button, () => openScan(scan.id)));
    const item = element("li");
    item.append(button);
    return item;
  });
  if (items.length === 0) items.push(element("li", "No scans yet"));
  $("history").replaceChildren(...items);
}

async function openScan(id) {
  showScan(await (await request(`/api/scans/${id}`)).json());
}

function showScan(scan) {
  currentScan = scan;
  $("empty").hidden = true;
  $("scan").hidden = false;
  $("answer").hidden = true;
  $("question").value = "";
  $("filter").value = "";
  $("grade").textContent = scan.grade;
  $("scan-name").textContent = scan.name;
  $("scan-summary").textContent =
    `Score ${scan.score}/100. Findings: ${scan.findings.length}. Files scanned: ${scan.files_scanned}.`;
  const badges = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((level) => {
    const count = scan.findings.filter((f) => f.severity === level).length;
    return element("span", `${level} ${count}`, `badge ${level}`);
  });
  $("counts").replaceChildren(...badges);
  $("warnings").replaceChildren(...scan.warnings.map((text) => element("li", text)));
  showFindings();
}

function answerText(answer) {
  const note = answer.note ? `\n\n${answer.note}` : "";
  return `${answer.text}${note}\n\nSource: ${answer.source}`;
}

function findingCard(scanId, finding) {
  const card = element("article", undefined, "finding");
  card.append(
    element("span", finding.severity, `badge ${finding.severity}`),
    element("h3", finding.title),
    element("p", `${finding.path}, line ${finding.line} | ${finding.rule_id} | ${finding.cwe}`),
  );
  if (finding.detail) card.append(element("p", finding.detail));
  card.append(element("pre", finding.snippet));

  const button = element("button", "Explain and fix");
  button.type = "button";
  const output = element("pre");
  output.hidden = true;
  button.addEventListener("click", () =>
    run(button, async () => {
      const path = `/api/scans/${scanId}/findings/${finding.id}/explain`;
      const answer = await (await request(path, { method: "POST" })).json();
      output.textContent = answerText(answer);
      output.hidden = false;
    }),
  );
  card.append(button, output);
  return card;
}

function showFindings() {
  const level = $("filter").value;
  const visible = currentScan.findings.filter((f) => !level || f.severity === level);
  const cards = visible.map((finding) => findingCard(currentScan.id, finding));
  if (cards.length === 0) cards.push(element("p", "No findings to show."));
  $("findings").replaceChildren(...cards);
}

async function downloadReport(format) {
  const response = await request(`/api/scans/${currentScan.id}/report?format=${format}`);
  const url = URL.createObjectURL(await response.blob());
  const link = element("a");
  link.href = url;
  link.download = `sentinelai-report.${format}`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function onSubmit(formId, action) {
  $(formId).addEventListener("submit", (event) => {
    event.preventDefault();
    run(event.submitter, action);
  });
}

onSubmit("code-form", async () => {
  const data = { filename: $("filename").value.trim(), code: $("code").value };
  showScan(await (await postJson("/api/scans/code", data)).json());
  await loadHistory();
});

onSubmit("upload-form", async () => {
  const form = new FormData();
  form.append("file", $("file").files[0]);
  const response = await request("/api/scans/upload", { method: "POST", body: form });
  showScan(await response.json());
  await loadHistory();
});

onSubmit("ask-form", async () => {
  const path = `/api/scans/${currentScan.id}/ask`;
  const answer = await (await postJson(path, { question: $("question").value })).json();
  $("answer").textContent = answerText(answer);
  $("answer").hidden = false;
});

onSubmit("key-form", async () => {
  apiKey = $("api-key").value;
  try {
    sessionStorage.setItem("sentinel-key", apiKey);
  } catch {
    // Storage can be blocked. The key then lasts until the page is reloaded.
  }
  await loadHistory();
});

$("filter").addEventListener("change", showFindings);

document.querySelectorAll("[data-report]").forEach((button) => {
  button.addEventListener("click", () =>
    run(button, () => downloadReport(button.dataset.report)),
  );
});

$("delete").addEventListener("click", () =>
  run($("delete"), async () => {
    await request(`/api/scans/${currentScan.id}`, { method: "DELETE" });
    currentScan = null;
    $("scan").hidden = true;
    $("empty").hidden = false;
    await loadHistory();
  }),
);

run(null, async () => {
  const health = await (await fetch("/health")).json();
  $("mode").textContent = `Copilot: ${health.copilot}`;
  $("auth").hidden = !health.auth_required;
  if (!health.auth_required || apiKey) await loadHistory();
});
