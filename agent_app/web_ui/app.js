const state = {
  runs: [],
  selectedRunId: null,
  pollTimer: null,
};

const runForm = document.getElementById("run-form");
const runSubmit = document.getElementById("run-submit");
const runFeedback = document.getElementById("run-feedback");
const runList = document.getElementById("run-list");
const refreshRunsButton = document.getElementById("refresh-runs");
const activeRunLabel = document.getElementById("active-run-label");
const runStats = document.getElementById("run-stats");
const activeEvent = document.getElementById("active-event");
const timelineContainer = document.getElementById("timeline");
const resultSummary = document.getElementById("result-summary");
const reportBody = document.getElementById("report-body");

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  refreshRuns();
});

function bindEvents() {
  runForm.addEventListener("submit", handleRunSubmit);
  refreshRunsButton.addEventListener("click", refreshRuns);
}

async function handleRunSubmit(event) {
  event.preventDefault();
  runSubmit.disabled = true;
  runFeedback.textContent = "正在创建运行任务...";

  const hints = document
    .getElementById("target-hints")
    .value
    .split("\n")
    .map((item) => item.trim())
    .filter(Boolean);

  const payload = {
    target_url: document.getElementById("target-url").value.trim(),
    hints,
    insecure: document.getElementById("insecure-toggle").checked,
  };

  try {
    const response = await fetch("/api/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      throw new Error(await readErrorMessage(response));
    }
    const created = await response.json();
    state.selectedRunId = created.run_id;
    runFeedback.textContent = `运行 ${created.run_id} 已启动，正在等待首个状态更新。`;
    await refreshRuns();
    await loadRun(created.run_id);
    startPolling();
  } catch (error) {
    runFeedback.textContent = `启动失败：${error.message}`;
  } finally {
    runSubmit.disabled = false;
  }
}

async function refreshRuns() {
  const response = await fetch("/api/runs");
  const payload = await response.json();
  state.runs = payload.runs || [];
  if (!state.selectedRunId && state.runs.length) {
    state.selectedRunId = state.runs[0].run_id;
  }
  renderRunList();
  if (state.selectedRunId) {
    await loadRun(state.selectedRunId);
  }
}

function renderRunList() {
  if (!state.runs.length) {
    runList.innerHTML = '<div class="empty-state">还没有历史运行。</div>';
    return;
  }

  runList.innerHTML = state.runs
    .map((run) => {
      const isActive = run.run_id === state.selectedRunId ? "active" : "";
      return `
        <article class="run-card ${isActive}" data-run-id="${escapeHtml(run.run_id)}">
          <h3>${escapeHtml(formatRunTitle(run))}</h3>
          <p>${escapeHtml(run.target_url || "暂无目标地址")}</p>
          <div class="meta-row">
            ${tag(run.status_label || run.status || "未知")}
            ${tag(run.phase_label || run.phase || "未开始")}
            ${run.flag ? tag("Flag 已出现") : ""}
          </div>
        </article>
      `;
    })
    .join("");

  document.querySelectorAll(".run-card").forEach((card) => {
    card.addEventListener("click", async () => {
      state.selectedRunId = card.dataset.runId;
      renderRunList();
      await loadRun(state.selectedRunId);
      startPolling();
    });
  });
}

async function loadRun(runId) {
  const [snapshot, report] = await Promise.all([
    fetchJson(`/api/runs/${runId}`),
    fetchJson(`/api/runs/${runId}/report`).catch(() => ({ report_md: "" })),
  ]);

  renderSnapshot(snapshot, report.report_md || "");
  if (snapshot.status === "running" || snapshot.status === "pending") {
    startPolling();
  } else {
    stopPolling();
  }
}

function renderSnapshot(snapshot, reportMd) {
  const target = snapshot.target || {};
  const planning = snapshot.planning || {};
  const metrics = snapshot.metrics || {};
  const result = snapshot.result || {};

  activeRunLabel.textContent = target.url || "尚未选择运行";
  runStats.innerHTML = [
    tag(result.final_status_label || snapshot.status_label || "运行中"),
    tag(`${metrics.turn_count || 0} 轮`),
    tag(`${metrics.tool_call_count || 0} 次工具`),
  ].join("");

  renderActiveEvent(snapshot.active_event || {});
  renderTimeline(snapshot.timeline || []);
  renderResultSummary(snapshot);
  renderReport(reportMd || result.summary || "");
}

function renderActiveEvent(event) {
  if (!event || !event.title) {
    activeEvent.className = "active-event empty-state";
    activeEvent.textContent = "当前没有活动事件。";
    return;
  }

  activeEvent.className = "active-event";
  activeEvent.innerHTML = `
    <strong>${escapeHtml(event.title)}</strong>
    <div>${escapeHtml(event.summary || "")}</div>
  `;
}

function renderTimeline(timeline) {
  if (!timeline.length) {
    timelineContainer.className = "timeline empty-state";
    timelineContainer.textContent = "还没有可展示的时间线。";
    return;
  }

  timelineContainer.className = "timeline";
  timelineContainer.innerHTML = timeline
    .map((item) => {
      const itemClass = item.kind === "tool_result"
        ? item.ok ? "timeline-item tool-success" : "timeline-item tool-fail"
        : "timeline-item";
      return `
        <section class="${itemClass}">
          <h3>${escapeHtml(item.title || item.kind || "事件")}</h3>
          <p>${escapeHtml(item.summary || "")}</p>
          <div class="timeline-meta">${(item.meta || []).map(tag).join("")}</div>
        </section>
      `;
    })
    .join("");
}

function renderResultSummary(snapshot) {
  const result = snapshot.result || {};
  const error = snapshot.error || "";
  const flagStatus = String(result.flag_status || "").trim();
  const flagText = formatFlagText(result);
  const statusText = formatStatusText(snapshot, result);
  const summaryText = result.display_summary || error || "等待新的进展。";
  const cards = [
    {
      title: "运行状态",
      text: statusText,
    },
    {
      title: "当前阶段",
      text: snapshot.planning?.phase_label || snapshot.planning?.phase || "未开始",
    },
    {
      title: "Flag",
      text: flagText,
    },
    {
      title: "下一步 / 结论",
      text: summaryText,
    },
  ];

  if (flagStatus === "candidate" && result.verification_note) {
    cards.push({
      title: "结果口径",
      text: result.verification_note,
    });
  }

  resultSummary.className = "result-summary";
  resultSummary.innerHTML = cards
    .map((card) => `
      <div class="summary-card">
        <strong>${escapeHtml(card.title)}</strong>
        <p>${escapeHtml(card.text)}</p>
      </div>
    `)
    .join("");
}

function formatStatusText(snapshot, result) {
  const parts = [
    snapshot.status_label || snapshot.status || "未知",
    result.final_status_label || "处理中",
  ];
  if (String(result.flag_status || "").trim() === "candidate") {
    parts[1] += "（候选 Flag）";
  }
  return parts.join(" / ");
}

function formatFlagText(result) {
  const flag = String(result.flag || "").trim() || String((result.flag_candidates || [])[0] || "").trim();
  if (!flag) {
    return "暂无";
  }
  if (String(result.flag_status || "").trim() === "candidate") {
    return `${flag}（候选）`;
  }
  return flag;
}

function renderReport(markdown) {
  if (!markdown.trim()) {
    reportBody.className = "report-body empty-state";
    reportBody.textContent = "报告尚未生成。";
    return;
  }
  reportBody.className = "report-body";
  reportBody.innerHTML = renderMarkdown(markdown);
}

function renderMarkdown(markdown) {
  const escaped = escapeHtml(markdown);
  const codeBlocks = [];
  const fenced = escaped.replace(/```([\s\S]*?)```/g, (_, code) => {
    const token = `__CODEBLOCK_${codeBlocks.length}__`;
    codeBlocks.push(`<pre><code>${code.trim()}</code></pre>`);
    return token;
  });
  const inlineCode = fenced.replace(/`([^`]+)`/g, "<code>$1</code>");
  const lines = inlineCode.split("\n");
  const output = [];
  let inList = false;

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (!line.trim()) {
      if (inList) {
        output.push("</ul>");
        inList = false;
      }
      continue;
    }
    const codeMatch = line.match(/^__CODEBLOCK_(\d+)__$/);
    if (codeMatch) {
      if (inList) {
        output.push("</ul>");
        inList = false;
      }
      output.push(codeBlocks[Number(codeMatch[1])] || "");
      continue;
    }
    if (line.startsWith("# ")) {
      if (inList) {
        output.push("</ul>");
        inList = false;
      }
      output.push(`<h1>${line.slice(2)}</h1>`);
      continue;
    }
    if (line.startsWith("## ")) {
      if (inList) {
        output.push("</ul>");
        inList = false;
      }
      output.push(`<h2>${line.slice(3)}</h2>`);
      continue;
    }
    if (line.startsWith("### ")) {
      if (inList) {
        output.push("</ul>");
        inList = false;
      }
      output.push(`<h3>${line.slice(4)}</h3>`);
      continue;
    }
    if (line.startsWith("- ")) {
      if (!inList) {
        output.push("<ul>");
        inList = true;
      }
      output.push(`<li>${line.slice(2)}</li>`);
      continue;
    }
    if (inList) {
      output.push("</ul>");
      inList = false;
    }
    output.push(`<p>${line}</p>`);
  }

  if (inList) {
    output.push("</ul>");
  }
  return output.join("");
}

function startPolling() {
  if (state.pollTimer) {
    return;
  }
  state.pollTimer = window.setInterval(async () => {
    if (!state.selectedRunId) {
      return;
    }
    try {
      await refreshRuns();
    } catch (error) {
      runFeedback.textContent = `刷新失败：${error.message}`;
    }
  }, 1800);
}

function stopPolling() {
  if (state.pollTimer) {
    window.clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

async function fetchJson(url) {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(await readErrorMessage(response));
  }
  return response.json();
}

async function readErrorMessage(response) {
  try {
    const payload = await response.json();
    if (typeof payload.detail === "string" && payload.detail.trim()) {
      return payload.detail;
    }
  } catch (error) {
    // Ignore JSON parse failures and fall back to plain text.
  }
  const text = await response.text();
  return text || `请求失败（HTTP ${response.status}）`;
}

function formatRunTitle(run) {
  const description = String(run.description || "").trim();
  if (description && description !== "课堂演示运行") {
    return description;
  }

  const targetUrl = String(run.target_url || "").trim();
  if (!targetUrl) {
    return run.run_id || "未命名运行";
  }

  try {
    const parsed = new URL(targetUrl);
    const path = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname.replace(/\/$/, "") : "";
    return `${parsed.host}${path}`;
  } catch (error) {
    return targetUrl;
  }
}

function tag(text) {
  return `<span class="tag">${escapeHtml(String(text || ""))}</span>`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
