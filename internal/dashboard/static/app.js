(function () {
  "use strict";

  const tokenMeta = document.querySelector('meta[name="mcp-guard-token"]');
  const apiToken = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const VIEW_META = {
    overview: {
      title: "Overview",
      icon: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="5" height="5" rx="1"></rect><rect x="9" y="2" width="5" height="5" rx="1"></rect><rect x="2" y="9" width="5" height="5" rx="1"></rect><rect x="9" y="9" width="5" height="5" rx="1"></rect></svg>'
    },
    traffic: {
      title: "Traffic feed",
      icon: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><line x1="2.5" y1="4" x2="13.5" y2="4"></line><line x1="2.5" y1="8" x2="13.5" y2="8"></line><line x1="2.5" y1="12" x2="10" y2="12"></line></svg>'
    },
    approvals: {
      title: "Approvals",
      icon: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6"></circle><path d="M5.5 8.2l1.7 1.7 3.3-3.5"></path></svg>'
    },
    pins: {
      title: "Tool pins",
      icon: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9.5 2.5l4 4-2 2-1.5-.5-2.5 2.5.5 1.5-1.2 1.2-3.3-3.3L4.7 8.7l1.5.5 2.5-2.5-.5-1.5 1.3-2.7z"></path><line x1="2.5" y1="13.5" x2="5.5" y2="10.5"></line></svg>'
    },
    harness: {
      title: "Harness",
      icon: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="3" width="11" height="10" rx="2"></rect><line x1="5.5" y1="6.5" x2="10.5" y2="6.5"></line><line x1="5.5" y1="9.5" x2="8.5" y2="9.5"></line></svg>'
    }
  };

  const state = {
    view: "overview",
    selectedHarnessId: null,
    window: "24h",
    events: [],
    approvals: [],
    pins: [],
    harnesses: [],
    stats: {
      total_calls: 0,
      allowed_count: 0,
      blocked_count: 0,
      redacted_count: 0,
      warned_count: 0,
      rug_pull_count: 0,
      active_servers: []
    },
    telemetry: null,
    trafficAction: "ALL",
    trafficServer: "",
    pinStatusFilter: "ALL",
    search: "",
    expandedOverviewId: null,
    expandedTrafficId: null,
    defaultTimeoutSeconds: 60,
    telemetryStale: false,
    approvalErrors: {}
  };

  let telemetryAbort = null;
  let lastModalOpener = null;
  let rafRenderScheduled = false;
  const dirtyViews = new Set();

  const els = {
    shell: document.getElementById("app-shell"),
    btnSidebarToggle: document.getElementById("btn-sidebar-toggle"),
    btnMobileMenu: document.getElementById("btn-mobile-menu"),
    globalSearch: document.getElementById("global-search"),
    navApprovalsCount: document.getElementById("nav-approvals-count"),
    navPinsCount: document.getElementById("nav-pins-count"),
    harnessesNav: document.getElementById("harnesses-nav"),
    connDot: document.getElementById("conn-dot"),
    connAddr: document.getElementById("conn-addr"),
    btnWebNotify: document.getElementById("btn-web-notify"),
    topbarIcon: document.getElementById("topbar-icon"),
    topbarTitle: document.getElementById("topbar-title"),
    btnExport: document.getElementById("btn-export"),
    exportMenu: document.getElementById("export-menu"),
    btnScanOpen: document.getElementById("btn-scan-open"),
    windowSwitcher: document.getElementById("window-switcher"),
    ovCalls: document.getElementById("ov-calls"),
    ovCallsSub: document.getElementById("ov-calls-sub"),
    ovBlocked: document.getElementById("ov-blocked"),
    ovBlockedSub: document.getElementById("ov-blocked-sub"),
    ovPinnedOk: document.getElementById("ov-pinned-ok"),
    ovPinnedTotal: document.getElementById("ov-pinned-total"),
    ovPinnedSub: document.getElementById("ov-pinned-sub"),
    telemetryStage: document.getElementById("telemetry-stage"),
    telemetrySvg: document.getElementById("telemetry-svg"),
    telemetryTooltip: document.getElementById("telemetry-tooltip"),
    gateCountMeta: document.getElementById("gate-count-meta"),
    pendingGateBody: document.getElementById("pending-gate-body"),
    overviewTableBody: document.getElementById("overview-table-body"),
    btnViewAllTraffic: document.getElementById("btn-view-all-traffic"),
    trafficCountLabel: document.getElementById("traffic-count-label"),
    trafficActionFilters: document.getElementById("traffic-action-filters"),
    trafficServerSelect: document.getElementById("traffic-server-select"),
    btnClearHarnessFilter: document.getElementById("btn-clear-harness-filter"),
    trafficTableBody: document.getElementById("traffic-table-body"),
    approvalsPendingMeta: document.getElementById("approvals-pending-meta"),
    approvalsFullList: document.getElementById("approvals-full-list"),
    approvalsHistoryBody: document.getElementById("approvals-history-body"),
    pinsSummaryLabel: document.getElementById("pins-summary-label"),
    pinsStatusFilters: document.getElementById("pins-status-filters"),
    pinsFullList: document.getElementById("pins-full-list"),
    harnessDetailTitle: document.getElementById("harness-detail-title"),
    harnessDetailPath: document.getElementById("harness-detail-path"),
    harnessServersBody: document.getElementById("harness-servers-body"),
    btnHarnessScan: document.getElementById("btn-harness-scan"),
    scanModal: document.getElementById("scan-modal"),
    btnScanClose: document.getElementById("btn-scan-close"),
    scanTargetSelect: document.getElementById("scan-target-select"),
    btnScanRun: document.getElementById("btn-scan-run"),
    scanResults: document.getElementById("scan-results")
  };

  let telemetryRefreshTimer = null;
  let telemetryRequestSeq = 0;
  let eventSequence = 0;
  const inFlightApprovals = new Set();
  let webNotifyEnabled = false;
  let knownApprovalIds = new Set();

  function syncWebNotifyButton() {
    if (!els.btnWebNotify) return;
    const supported = typeof Notification !== "undefined";
    if (!supported) {
      els.btnWebNotify.classList.add("hidden");
      return;
    }
    const active = webNotifyEnabled && Notification.permission === "granted";
    els.btnWebNotify.classList.toggle("notify-on", active);
    els.btnWebNotify.setAttribute("aria-pressed", String(active));
    els.btnWebNotify.title = active ? "Background browser alerts enabled" : "Enable background browser alerts";
  }

  function initWebNotifyPreference() {
    try {
      webNotifyEnabled = localStorage.getItem("mcp_guard_web_notify") === "1";
    } catch (_) {
      webNotifyEnabled = false;
    }
    syncWebNotifyButton();
  }

  function fireWebNotification(title, body, targetView) {
    if (!webNotifyEnabled || typeof Notification === "undefined") return;
    if (Notification.permission !== "granted" || !document.hidden) return;
    try {
      const n = new Notification(title, {
        body: body,
        icon: "/static/icon.svg",
        tag: "mcp-guard-" + targetView
      });
      n.onclick = function () {
        window.focus();
        if (targetView) setView(targetView);
        n.close();
      };
    } catch (_) {}
  }

  function applyHashRoute() {
    const raw = (window.location.hash || "").replace(/^#/, "").toLowerCase();
    if (raw === "overview" || raw === "traffic" || raw === "approvals" || raw === "pins") {
      setView(raw);
    }
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatNumber(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function formatTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function formatVerdict(action) {
    switch ((action || "").toUpperCase()) {
      case "RUG_PULL": return { label: "Rug pull", dot: "danger" };
      case "BLOCKED": return { label: "Blocked", dot: "danger" };
      case "DENIED": return { label: "Denied", dot: "danger" };
      case "REDACTED": return { label: "Redacted", dot: "amber" };
      case "WARNED": return { label: "Warned", dot: "amber" };
      case "PENDING": return { label: "Pending", dot: "amber" };
      case "ALLOWED": return { label: "Allowed", dot: "ok" };
      case "APPROVED": return { label: "Approved", dot: "ok" };
      case "PINNED": return { label: "Pinned", dot: "ok" };
      default: return { label: sentenceCase(action || "Event"), dot: "muted" };
    }
  }

  function formatPinStatus(status) {
    switch ((status || "").toLowerCase()) {
      case "rug_pull": return { label: "Rug pull", dot: "danger" };
      case "revoked": return { label: "Revoked", dot: "danger" };
      case "quarantined": return { label: "Quarantined", dot: "amber" };
      case "approved": return { label: "Approved", dot: "ok" };
      case "tofu": return { label: "Verified (TOFU)", dot: "ok" };
      default: return { label: sentenceCase(status || "Unknown"), dot: "muted" };
    }
  }

  function sentenceCase(s) {
    if (!s) return "";
    const clean = String(s).replace(/_/g, " ").toLowerCase();
    return clean.charAt(0).toUpperCase() + clean.slice(1);
  }

  function summarizeRule(ev) {
    if (ev.details && ev.details.secret_types && Array.isArray(ev.details.secret_types)) {
      return ev.details.secret_types.join(", ");
    }
    if (ev.action === "RUG_PULL") {
      if (ev.details && ev.details.diff) {
        const added = ev.details.diff.split("\n").find(function (l) { return l.startsWith("+ "); });
        if (added) return "SHA-256 mismatch · " + added.slice(2, 48).trim();
      }
      return "SHA-256 mismatch";
    }
    if (ev.reason) return ev.reason;
    return ev.rule || "-";
  }

  function renderDiff(diffText) {
    if (!diffText) return "";
    const lines = String(diffText).split("\n");
    return '<div class="diff-view">' + lines.map(function (line) {
      let cls = "ctx";
      if (line.startsWith("--- ") || line.startsWith("+++ ")) cls = "hdr";
      else if (line.startsWith("- ")) cls = "del";
      else if (line.startsWith("+ ")) cls = "add";
      return '<span class="diff-line ' + cls + '">' + escapeHtml(line || " ") + "</span>";
    }).join("") + "</div>";
  }

  /* Lossless JSON formatter preserving exact >53-bit numeric lexemes like 9007199254740993 (MG-086). */
  function formatArgsPretty(raw) {
    if (!raw) return "";
    const src = String(raw).trim();
    if (!src || (src[0] !== "{" && src[0] !== "[")) {
      return src;
    }
    let out = "";
    let indent = 0;
    let inStr = false;
    let esc = false;
    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      if (inStr) {
        out += ch;
        if (esc) {
          esc = false;
        } else if (ch === "\\") {
          esc = true;
        } else if (ch === '"') {
          inStr = false;
        }
        continue;
      }
      if (ch === '"') {
        inStr = true;
        out += ch;
      } else if (ch === "{" || ch === "[") {
        let j = i + 1;
        while (j < src.length && /\s/.test(src[j])) j++;
        if (j < src.length && ((ch === "{" && src[j] === "}") || (ch === "[" && src[j] === "]"))) {
          out += ch + src[j];
          i = j;
        } else {
          indent++;
          out += ch + "\n" + "  ".repeat(indent);
        }
      } else if (ch === "}" || ch === "]") {
        indent = Math.max(0, indent - 1);
        out += "\n" + "  ".repeat(indent) + ch;
      } else if (ch === ",") {
        out += ",\n" + "  ".repeat(indent);
      } else if (ch === ":") {
        out += ": ";
      } else if (!/\s/.test(ch)) {
        out += ch;
      }
    }
    return out;
  }

  function renderEventDetailRow(ev, colspan) {
    const boxes = [];
    if (ev.request_preview) {
      boxes.push('<div class="detail-box"><div class="detail-box-label">Request preview</div><pre>' + escapeHtml(formatArgsPretty(ev.request_preview)) + "</pre></div>");
    }
    if (ev.response_preview) {
      boxes.push('<div class="detail-box"><div class="detail-box-label">Response preview</div><pre>' + escapeHtml(formatArgsPretty(ev.response_preview)) + "</pre></div>");
    }
    if (ev.reason || ev.rule) {
      const metaObj = Object.assign({
        method: ev.method,
        category: ev.category,
        rule: ev.rule,
        reason: ev.reason
      }, ev.details || {});
      delete metaObj.diff;
      boxes.push('<div class="detail-box"><div class="detail-box-label">Inspection details</div><pre>' + escapeHtml(JSON.stringify(metaObj, null, 2)) + "</pre></div>");
    }
    const diffHtml = ev.details && ev.details.diff ? renderDiff(ev.details.diff) : "";
    return (
      '<tr class="detail-row"><td colspan="' + colspan + '">' +
        '<div class="detail-stack">' +
          '<div class="detail-grid">' + boxes.join("") + "</div>" +
          diffHtml +
        "</div>" +
      "</td></tr>"
    );
  }

  /* Sidebar & Navigation */
  function setView(viewName, harnessId) {
    state.view = viewName;
    if (viewName === "harness" && harnessId) {
      state.selectedHarnessId = harnessId;
    } else if (viewName !== "harness") {
      state.selectedHarnessId = null;
    }

    document.querySelectorAll(".view-section").forEach(function (sec) {
      sec.classList.toggle("hidden", sec.id !== "view-" + viewName);
    });
    document.querySelectorAll(".nav-item[data-view]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-view") === viewName);
    });
    document.querySelectorAll(".nav-item[data-harness]").forEach(function (btn) {
      btn.classList.toggle("active", viewName === "harness" && btn.getAttribute("data-harness") === state.selectedHarnessId);
    });

    const meta = VIEW_META[viewName] || VIEW_META.overview;
    els.topbarIcon.innerHTML = meta.icon;
    if (viewName === "harness" && state.selectedHarnessId) {
      const h = state.harnesses.find(function (x) { return x.id === state.selectedHarnessId; });
      els.topbarTitle.textContent = h ? h.name : "Harness";
      renderHarnessDetail();
    } else {
      els.topbarTitle.textContent = meta.title;
    }

    els.shell.classList.remove("mobile-open");
    if (dirtyViews.has(viewName)) {
      dirtyViews.delete(viewName);
      if (viewName === "overview") renderOverviewTable();
      else if (viewName === "traffic") renderTrafficFeed();
      else if (viewName === "approvals") renderApprovalsHistory();
      else if (viewName === "pins") renderPinsView();
    }
    if (viewName === "overview") {
      requestAnimationFrame(renderTelemetryChart);
    }
  }

  /* Coalesce rapid SSE updates into one rAF render pass and skip hidden views (MG-085). */
  function scheduleEventRender() {
    ["overview", "traffic", "approvals"].forEach(function (v) {
      if (v !== state.view) dirtyViews.add(v);
    });
    if (rafRenderScheduled) return;
    rafRenderScheduled = true;
    requestAnimationFrame(function () {
      rafRenderScheduled = false;
      if (state.view === "overview") renderOverviewTable();
      else if (state.view === "traffic") renderTrafficFeed();
      else if (state.view === "approvals") renderApprovalsHistory();
    });
  }

  function renderSidebarCounts() {
    const pendingCount = state.approvals.length;
    els.navApprovalsCount.textContent = String(pendingCount);
    els.navApprovalsCount.classList.toggle("alert", pendingCount > 0);

    const rugPulls = state.pins.filter(function (p) { return p.status === "rug_pull"; }).length;
    els.navPinsCount.textContent = String(state.pins.length);
    els.navPinsCount.classList.toggle("alert", rugPulls > 0);
  }

  function renderHarnessesNav() {
    if (!Array.isArray(state.harnesses) || state.harnesses.length === 0) {
      els.harnessesNav.innerHTML = "";
      return;
    }

    els.harnessesNav.innerHTML = state.harnesses.map(function (h) {
      let dotCls = "muted";
      if (h.installed && (h.wrapped_servers > 0 || h.active_in_hub)) {
        dotCls = "ok";
      } else if (h.installed && h.total_servers > 0) {
        dotCls = "amber";
      } else if (h.installed) {
        dotCls = "ok";
      }
      const activeCls = state.view === "harness" && state.selectedHarnessId === h.id ? " active" : "";
      return (
        '<button class="nav-item' + activeCls + '" data-harness="' + escapeHtml(h.id) + '" type="button">' +
          '<span class="harness-dot-box"><span class="status-dot ' + dotCls + '"></span></span>' +
          '<span class="nav-label">' + escapeHtml(h.name) + "</span>" +
          '<span class="nav-count">' + escapeHtml(String(h.total_servers || 0)) + "</span>" +
        "</button>"
      );
    }).join("");

    populateScanTargets();
  }

  /* Overview Stat Cards */
  function renderOverviewStats() {
    const summary = state.telemetry && state.telemetry.summary ? state.telemetry.summary : null;
    const totalCalls = summary ? summary.total_today : (state.stats.total_calls || 0);
    const allowedCount = summary ? summary.allowed_total : (state.stats.allowed_count || 0);
    const blockedCount = summary ? summary.blocked_total : (state.stats.blocked_count || 0);
    const rugPulls = summary ? summary.rug_pull_count : (state.stats.rug_pull_count || 0);
    const redactedCount = summary ? summary.redacted_total : (state.stats.redacted_count || 0);

    els.ovCalls.textContent = formatNumber(totalCalls);
    if (state.telemetryStale) {
      els.ovCallsSub.textContent = "Stale telemetry · retrying";
    } else if (summary && summary.delta_pct !== null && summary.delta_pct !== undefined) {
      const sign = summary.delta_pct >= 0 ? "+" : "";
      els.ovCallsSub.textContent = sign + summary.delta_pct + "% vs previous window";
    } else {
      els.ovCallsSub.textContent = formatNumber(allowedCount) + " allowed · " + formatNumber(redactedCount) + " redacted";
    }

    els.ovBlocked.textContent = formatNumber(blockedCount);
    if (rugPulls > 0) {
      els.ovBlockedSub.textContent = rugPulls + (rugPulls === 1 ? " rug pull quarantined" : " rug pulls quarantined");
      els.ovBlockedSub.classList.add("danger");
    } else {
      els.ovBlockedSub.textContent = "0 rug pulls quarantined";
      els.ovBlockedSub.classList.remove("danger");
    }

    const totalPins = state.pins.length;
    const verifiedPins = state.pins.filter(function (p) {
      return p.status === "approved" || p.status === "tofu";
    }).length;
    els.ovPinnedOk.textContent = formatNumber(verifiedPins);
    els.ovPinnedTotal.textContent = " / " + formatNumber(totalPins);
    els.ovPinnedSub.textContent = totalPins === 0 ? "No tools pinned yet" : "SHA-256 verified";
  }

  /* Smooth SVG Telemetry Chart with Incident Stems */
  function renderTelemetryChart() {
    const svg = els.telemetrySvg;
    const stage = els.telemetryStage;
    if (!svg || !stage) return;

    const rect = stage.getBoundingClientRect();
    const width = Math.max(320, Math.floor(rect.width - 40));
    const height = Math.max(180, Math.floor(rect.height - 16));
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    const padTop = 16;
    const padBottom = 28;
    const padLeft = 12;
    const padRight = 18;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;
    const baseY = padTop + plotH;

    const tel = state.telemetry;
    const buckets = tel && Array.isArray(tel.buckets) && tel.buckets.length > 1
      ? tel.buckets
      : defaultEmptyBuckets();

    const maxVal = Math.max(4, buckets.reduce(function (m, b) {
      return Math.max(m, b.total || 0);
    }, 0) * 1.25);

    const n = buckets.length;
    const stepX = plotW / (n - 1);
    const points = buckets.map(function (b, idx) {
      const x = padLeft + idx * stepX;
      const val = b.total || 0;
      const y = baseY - (val / maxVal) * plotH;
      return { x: x, y: y, bucket: b, idx: idx };
    });

    // Horizontal dashed grid lines
    let gridHtml = "";
    const gridLevels = [0.25, 0.5, 0.75, 1.0];
    gridLevels.forEach(function (frac) {
      const gy = (padTop + plotH * (1 - frac)).toFixed(1);
      gridHtml += '<line x1="' + padLeft + '" y1="' + gy + '" x2="' + (width - padRight) + '" y2="' + gy + '" stroke="rgba(237,237,237,0.06)" stroke-width="1" stroke-dasharray="2 4"></line>';
    });
    gridHtml += '<line x1="' + padLeft + '" y1="' + baseY + '" x2="' + (width - padRight) + '" y2="' + baseY + '" stroke="rgba(237,237,237,0.08)" stroke-width="1"></line>';

    // Smooth Catmull-Rom cubic Bezier curve
    const linePath = catmullRomPath(points, baseY);
    const areaPath = linePath + " L " + points[points.length - 1].x.toFixed(1) + " " + baseY + " L " + points[0].x.toFixed(1) + " " + baseY + " Z";

    // Incident stems (blocked/rug_pull = crimson, redacted = amber)
    let stemsHtml = "";
    points.forEach(function (pt) {
      const b = pt.bucket;
      const blocked = (b.blocked || 0);
      const redacted = (b.redacted || 0);
      if (blocked === 0 && redacted === 0) return;

      if (redacted > 0 && blocked > 0) {
        const yRed = Math.min(baseY - 14, pt.y + 6);
        const yBlk = Math.min(baseY - 18, pt.y);
        stemsHtml += renderStem(pt.x - 5, baseY, yRed, "#e8a23b", pt.idx);
        stemsHtml += renderStem(pt.x + 5, baseY, yBlk, "#e5484d", pt.idx);
      } else if (blocked > 0) {
        const yBlk = Math.min(baseY - 18, pt.y);
        stemsHtml += renderStem(pt.x, baseY, yBlk, "#e5484d", pt.idx);
      } else if (redacted > 0) {
        const yRed = Math.min(baseY - 16, pt.y);
        stemsHtml += renderStem(pt.x, baseY, yRed, "#e8a23b", pt.idx);
      }
    });

    // Time labels along X axis (~5-6 evenly spaced labels)
    let axisHtml = "";
    const labelStride = Math.max(1, Math.floor((n - 1) / 5));
    for (let i = 0; i < n; i += labelStride) {
      const pt = points[i];
      let anchor = "middle";
      if (i === 0) anchor = "start";
      else if (i >= n - 1) anchor = "end";
      axisHtml += '<text x="' + pt.x.toFixed(1) + '" y="' + (height - 6) + '" text-anchor="' + anchor + '" fill="#85858b" font-family="var(--mono)" font-size="11">' + escapeHtml(pt.bucket.label) + "</text>";
    }
    if ((n - 1) % labelStride !== 0) {
      const lastPt = points[n - 1];
      axisHtml += '<text x="' + lastPt.x.toFixed(1) + '" y="' + (height - 6) + '" text-anchor="end" fill="#85858b" font-family="var(--mono)" font-size="11">' + escapeHtml(lastPt.bucket.label) + "</text>";
    }

    // Invisible hover hit columns
    let hitHtml = "";
    const hitW = Math.max(14, stepX);
    points.forEach(function (pt) {
      const hx = Math.max(0, pt.x - hitW / 2).toFixed(1);
      hitHtml += '<rect class="telemetry-hit" data-idx="' + pt.idx + '" x="' + hx + '" y="' + padTop + '" width="' + hitW.toFixed(1) + '" height="' + plotH + '" fill="transparent" style="cursor:crosshair"></rect>';
    });

    svg.innerHTML =
      "<defs>" +
        '<linearGradient id="tel-area-grad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="#ededed" stop-opacity="0.08"></stop>' +
          '<stop offset="100%" stop-color="#ededed" stop-opacity="0"></stop>' +
        "</linearGradient>" +
      "</defs>" +
      gridHtml +
      '<path d="' + areaPath + '" fill="url(#tel-area-grad)"></path>' +
      '<path d="' + linePath + '" fill="none" stroke="rgba(237,237,237,0.45)" stroke-width="1.5" stroke-linecap="round"></path>' +
      stemsHtml +
      '<line id="tel-hover-line" x1="0" y1="' + padTop + '" x2="0" y2="' + baseY + '" stroke="rgba(237,237,237,0.16)" stroke-width="1" opacity="0"></line>' +
      axisHtml +
      hitHtml;

    svg._points = points;
  }

  function renderStem(x, baseY, topY, color, idx) {
    const xf = x.toFixed(1);
    const yf = topY.toFixed(1);
    return (
      '<g data-idx="' + idx + '">' +
        '<line x1="' + xf + '" y1="' + baseY + '" x2="' + xf + '" y2="' + yf + '" stroke="' + color + '" stroke-width="1.5" stroke-opacity="0.85"></line>' +
        '<circle cx="' + xf + '" cy="' + yf + '" r="3.5" fill="' + color + '"></circle>' +
      "</g>"
    );
  }

  function catmullRomPath(pts, maxY) {
    if (pts.length === 0) return "";
    if (pts.length === 1) return "M " + pts[0].x.toFixed(1) + " " + pts[0].y.toFixed(1);
    let d = "M " + pts[0].x.toFixed(1) + " " + pts[0].y.toFixed(1);
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[Math.max(0, i - 1)];
      const p1 = pts[i];
      const p2 = pts[i + 1];
      const p3 = pts[Math.min(pts.length - 1, i + 2)];
      const cp1x = p1.x + (p2.x - p0.x) / 6;
      const cp1y = Math.min(maxY, Math.max(8, p1.y + (p2.y - p0.y) / 6));
      const cp2x = p2.x - (p3.x - p1.x) / 6;
      const cp2y = Math.min(maxY, Math.max(8, p2.y - (p3.y - p1.y) / 6));
      d += " C " + cp1x.toFixed(1) + " " + cp1y.toFixed(1) + ", " + cp2x.toFixed(1) + " " + cp2y.toFixed(1) + ", " + p2.x.toFixed(1) + " " + p2.y.toFixed(1);
    }
    return d;
  }

  function defaultEmptyBuckets() {
    const out = [];
    const now = Date.now();
    for (let i = 11; i >= 0; i--) {
      const d = new Date(now - i * 2 * 3600 * 1000);
      out.push({
        label: d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit" }),
        allowed: 0, blocked: 0, redacted: 0, rug_pull: 0, total: 0
      });
    }
    return out;
  }

  /* Pending Gate (Overview right card + Approvals view) */
  function renderPendingGate() {
    const list = state.approvals || [];
    els.gateCountMeta.textContent = list.length > 0 ? list.length + " waiting" : "";
    els.approvalsPendingMeta.textContent = list.length + " waiting";

    if (list.length === 0) {
      const timeoutLabel = (state.defaultTimeoutSeconds || 60) + "s";
      els.pendingGateBody.innerHTML =
        '<div class="gate-empty">' +
          '<div class="gate-empty-title"><span class="status-dot ok"></span>All clear</div>' +
          '<div class="gate-empty-sub">Fail-closed gate armed · ' + escapeHtml(timeoutLabel) + " timeout</div>" +
        "</div>";
      els.approvalsFullList.innerHTML = '<div class="empty-block">No pending HITL approval requests</div>';
      return;
    }

    const top = list[0];
    els.pendingGateBody.innerHTML = renderGateCardMarkup(top, true);
    els.approvalsFullList.innerHTML = list.map(function (req, idx) {
      return '<div class="stack-item">' + renderGateCardMarkup(req, idx === 0) + "</div>";
    }).join("");
  }

  function renderGateCardMarkup(req, showHotkeys) {
    const now = Date.now();
    const remSec = Math.max(0, Math.ceil((new Date(req.expires_at).getTime() - now) / 1000));
    const target = req.tool ? req.server + " · " + req.tool : req.server + " · " + (req.resource_uri || req.method);
    const argsStr = formatArgsPretty(req.arguments || req.reason || "");
    const errMsg = state.approvalErrors[req.id] || "";
    const digestHint = !req.arguments && req.arguments_digest
      ? "args sha256:" + String(req.arguments_digest).slice(0, 16)
      : (!req.resource_uri && req.resource_digest ? "resource sha256:" + String(req.resource_digest).slice(0, 16) : "");

    return (
      '<div class="gate-inset" data-approval-id="' + escapeHtml(req.id) + '">' +
        '<div class="gate-row-top">' +
          '<span class="gate-target">' + escapeHtml(target) + "</span>" +
          '<span class="gate-timer" data-expires="' + escapeHtml(req.expires_at) + '">' + remSec + "s</span>" +
        "</div>" +
        (argsStr ? '<pre class="gate-code">' + escapeHtml(argsStr) + "</pre>" : "") +
        (digestHint ? '<div class="gate-reason mono">' + escapeHtml(digestHint) + "</div>" : "") +
        (req.reason && req.arguments ? '<div class="gate-reason">' + escapeHtml(req.reason) + "</div>" : "") +
        (errMsg ? '<div class="gate-reason danger" role="alert">' + escapeHtml(errMsg) + "</div>" : "") +
      "</div>" +
      '<div class="gate-actions">' +
        '<button class="btn btn-primary" data-decision="allow_once" data-id="' + escapeHtml(req.id) + '" type="button">Allow once' + (showHotkeys ? '<kbd class="keycap">A</kbd>' : "") + "</button>" +
        (req.can_allow_session ? '<button class="btn btn-secondary" data-decision="allow_session" data-id="' + escapeHtml(req.id) + '" type="button">Session</button>' : "") +
        '<button class="btn btn-danger" data-decision="deny" data-id="' + escapeHtml(req.id) + '" type="button">Deny' + (showHotkeys ? '<kbd class="keycap">D</kbd>' : "") + "</button>" +
      "</div>"
    );
  }

  function renderApprovalsHistory() {
    const history = state.events.filter(function (ev) {
      return ev.category === "hitl" || ev.action === "APPROVED" || ev.action === "DENIED";
    });
    if (history.length === 0) {
      els.approvalsHistoryBody.innerHTML = '<tr class="empty-row"><td colspan="5">No HITL decisions recorded yet</td></tr>';
      return;
    }
    const rows = [];
    for (let i = history.length - 1; i >= Math.max(0, history.length - 40); i--) {
      const ev = history[i];
      const v = formatVerdict(ev.action);
      rows.push(
        "<tr>" +
          '<td class="mono">' + escapeHtml(formatTime(ev.timestamp)) + "</td>" +
          '<td><span class="verdict-cell"><span class="status-dot ' + v.dot + '"></span>' + escapeHtml(v.label) + "</span></td>" +
          '<td class="mono cell-primary">' + escapeHtml(ev.server || "-") + "</td>" +
          '<td class="mono">' + escapeHtml(ev.tool || ev.resource_uri || ev.method || "-") + "</td>" +
          "<td>" + escapeHtml(ev.reason || ev.rule || "-") + "</td>" +
        "</tr>"
      );
    }
    els.approvalsHistoryBody.innerHTML = rows.join("");
  }

  /* Overview Recent Interceptions & Traffic Feed */
  function renderOverviewTable() {
    const q = state.search.trim().toLowerCase();
    // Prefer notable interceptions (blocked, rug_pull, redacted, warned, denied); fall back to all recent events.
    let list = state.events.filter(function (ev) {
      const a = (ev.action || "").toUpperCase();
      return a === "RUG_PULL" || a === "BLOCKED" || a === "REDACTED" || a === "DENIED" || a === "WARNED";
    });
    if (list.length === 0) {
      list = state.events.slice();
    }
    if (q) {
      list = list.filter(function (ev) { return matchesSearch(ev, q); });
    }

    const slice = list.slice(-10).reverse();
    if (slice.length === 0) {
      els.overviewTableBody.innerHTML = '<tr class="empty-row"><td colspan="5">Listening for MCP traffic over stdio and Streamable HTTP</td></tr>';
      return;
    }

    const rows = [];
    slice.forEach(function (ev) {
      const v = formatVerdict(ev.action);
      const isExpanded = state.expandedOverviewId === ev.id;
      rows.push(
        '<tr class="event-row' + (isExpanded ? " selected" : "") + '" data-table="overview" data-event-id="' + escapeHtml(ev.id) + '">' +
          '<td class="mono">' + escapeHtml(formatTime(ev.timestamp)) + "</td>" +
          '<td><span class="verdict-cell"><span class="status-dot ' + v.dot + '"></span>' + escapeHtml(v.label) + "</span></td>" +
          '<td class="mono cell-primary">' + escapeHtml(ev.server || "-") + "</td>" +
          '<td class="mono">' + escapeHtml(ev.tool || ev.resource_uri || ev.method || "-") + "</td>" +
          '<td class="cell-rule mono">' + escapeHtml(summarizeRule(ev)) + "</td>" +
        "</tr>"
      );
      if (isExpanded) {
        rows.push(renderEventDetailRow(ev, 5));
      }
    });
    els.overviewTableBody.innerHTML = rows.join("");
  }

  function renderTrafficFeed() {
    syncServerDropdown();

    const act = state.trafficAction;
    const srv = state.trafficServer;
    const q = state.search.trim().toLowerCase();

    const filtered = state.events.filter(function (ev) {
      if (act !== "ALL" && (ev.action || "").toUpperCase() !== act) return false;
      if (srv && ev.server !== srv) return false;
      if (q && !matchesSearch(ev, q)) return false;
      return true;
    });

    els.trafficCountLabel.textContent = formatNumber(filtered.length) + (filtered.length === 1 ? " event" : " events");
    els.btnClearHarnessFilter.classList.toggle("hidden", !srv);

    if (filtered.length === 0) {
      els.trafficTableBody.innerHTML = '<tr class="empty-row"><td colspan="6">No matching audit events</td></tr>';
      return;
    }

    const rows = [];
    for (let i = filtered.length - 1; i >= 0; i--) {
      const ev = filtered[i];
      const v = formatVerdict(ev.action);
      const isExpanded = state.expandedTrafficId === ev.id;
      const lat = ev.latency_ms ? ev.latency_ms + " ms" : "-";
      rows.push(
        '<tr class="event-row' + (isExpanded ? " selected" : "") + '" data-table="traffic" data-event-id="' + escapeHtml(ev.id) + '">' +
          '<td class="mono">' + escapeHtml(formatTime(ev.timestamp)) + "</td>" +
          '<td><span class="verdict-cell"><span class="status-dot ' + v.dot + '"></span>' + escapeHtml(v.label) + "</span></td>" +
          '<td class="mono cell-primary">' + escapeHtml(ev.server || "-") + "</td>" +
          '<td class="mono">' + escapeHtml(ev.tool || ev.resource_uri || ev.method || "-") + "</td>" +
          '<td class="cell-rule mono">' + escapeHtml(summarizeRule(ev)) + "</td>" +
          '<td class="col-latency mono">' + escapeHtml(lat) + "</td>" +
        "</tr>"
      );
      if (isExpanded) {
        rows.push(renderEventDetailRow(ev, 6));
      }
    }
    els.trafficTableBody.innerHTML = rows.join("");
  }

  function syncServerDropdown() {
    const known = new Set(state.stats.active_servers || []);
    state.events.forEach(function (ev) { if (ev.server) known.add(ev.server); });
    const sorted = Array.from(known).sort();
    const opts = ['<option value="">All servers</option>'].concat(
      sorted.map(function (s) {
        return '<option value="' + escapeHtml(s) + '">' + escapeHtml(s) + "</option>";
      })
    );
    els.trafficServerSelect.innerHTML = opts.join("");
    if (sorted.indexOf(state.trafficServer) !== -1) {
      els.trafficServerSelect.value = state.trafficServer;
    }
  }

  function matchesSearch(ev, q) {
    const hay = [
      ev.server, ev.method, ev.tool, ev.resource_uri,
      ev.action, ev.category, ev.rule, ev.reason,
      ev.request_preview, ev.response_preview
    ].join(" ").toLowerCase();
    return hay.indexOf(q) !== -1;
  }

  /* Tool Pins View */
  function renderPinsView() {
    const all = (state.pins || []).slice();
    const verified = all.filter(function (p) { return p.status === "approved" || p.status === "tofu"; }).length;
    const rugPulls = all.filter(function (p) { return p.status === "rug_pull"; }).length;

    els.pinsSummaryLabel.textContent = verified + " / " + all.length + " verified" + (rugPulls > 0 ? " · " + rugPulls + " rug pull" : "");

    // Sort Rug Pull and Quarantined records to the top for immediate operator visibility.
    const priority = { rug_pull: 0, quarantined: 1, revoked: 2, tofu: 3, approved: 4 };
    all.sort(function (a, b) {
      const pa = priority[a.status] !== undefined ? priority[a.status] : 5;
      const pb = priority[b.status] !== undefined ? priority[b.status] : 5;
      if (pa !== pb) return pa - pb;
      return (a.server + "/" + a.tool).localeCompare(b.server + "/" + b.tool);
    });

    const q = state.search.trim().toLowerCase();
    const stFilter = state.pinStatusFilter;
    const filtered = all.filter(function (p) {
      if (stFilter === "verified") {
        if (p.status !== "approved" && p.status !== "tofu") return false;
      } else if (stFilter !== "ALL" && p.status !== stFilter) {
        return false;
      }
      if (q) {
        const hay = [p.server, p.tool, p.status, p.hash, p.pending_hash].join(" ").toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      els.pinsFullList.innerHTML = '<div class="empty-block">No pinned tools match the current filter</div>';
      return;
    }

    els.pinsFullList.innerHTML = filtered.map(function (p) {
      const st = formatPinStatus(p.status);
      const isRugPull = p.status === "rug_pull";
      const canApprove = p.status !== "approved";
      const canRevoke = p.status !== "revoked";
      return (
        '<div class="stack-item' + (isRugPull ? " is-rugpull" : "") + '">' +
          '<div class="stack-head">' +
            '<div class="stack-id">' +
              '<span class="verdict-cell"><span class="status-dot ' + st.dot + '"></span>' + escapeHtml(st.label) + "</span>" +
              '<span class="mono cell-primary">' + escapeHtml(p.server) + " / " + escapeHtml(p.tool) + "</span>" +
              '<span class="quiet-tag">' + escapeHtml(p.mode || "tofu") + "</span>" +
            "</div>" +
            '<div class="stack-actions">' +
              (canApprove ? '<button class="btn btn-primary btn-sm" data-pin-action="approve" data-server="' + escapeHtml(p.server) + '" data-tool="' + escapeHtml(p.tool) + '" data-pending-hash="' + escapeHtml(p.pending_hash || p.hash || "") + '" data-revision="' + escapeHtml(String(p.revision || 0)) + '" type="button">Approve</button>' : "") +
              (canRevoke ? '<button class="btn btn-danger btn-sm" data-pin-action="revoke" data-server="' + escapeHtml(p.server) + '" data-tool="' + escapeHtml(p.tool) + '" data-revision="' + escapeHtml(String(p.revision || 0)) + '" type="button">Revoke</button>' : "") +
            "</div>" +
          "</div>" +
          '<div class="pin-meta-row">' +
            "<span>Pinned: <strong>" + escapeHtml(p.hash || "none") + "</strong></span>" +
            (p.pending_hash ? '<span>Observed: <strong class="observed-hash">' + escapeHtml(p.pending_hash) + "</strong></span>" : "") +
          "</div>" +
          (p.diff ? renderDiff(p.diff) : "") +
        "</div>"
      );
    }).join("");
  }

  function isLocalProxyEndpoint(urlStr) {
    if (!urlStr) return false;
    try {
      const u = new URL(urlStr);
      const h = (u.hostname || "").toLowerCase();
      return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
    } catch (_) {
      return false;
    }
  }

  /* Harness Detail View (MG-111: distinguish direct remote, wrapper configured, and active) */
  function renderHarnessDetail() {
    const h = state.harnesses.find(function (x) { return x.id === state.selectedHarnessId; });
    if (!h) return;

    els.harnessDetailTitle.textContent = h.name;
    const errSuffix = Array.isArray(h.errors) && h.errors.length > 0 ? " · " + h.errors.length + " config error(s)" : "";
    els.harnessDetailPath.textContent = h.config_path + (h.installed ? errSuffix : " (not detected)" + errSuffix);

    if (!h.servers || h.servers.length === 0) {
      els.harnessServersBody.innerHTML = '<tr class="empty-row"><td colspan="5">No MCP servers configured in this harness</td></tr>';
      return;
    }

    els.harnessServersBody.innerHTML = h.servers.map(function (srv) {
      let prot;
      if (srv.transport === "remote") {
        prot = isLocalProxyEndpoint(srv.url)
          ? '<span class="verdict-cell"><span class="status-dot ok"></span>Local proxy URL</span>'
          : '<span class="verdict-cell"><span class="status-dot muted"></span>Direct remote (unverified)</span>';
      } else if (srv.wrapped) {
        prot = h.active_in_hub
          ? '<span class="verdict-cell"><span class="status-dot ok"></span>Protected (active)</span>'
          : '<span class="verdict-cell"><span class="status-dot ok"></span>Wrapper configured</span>';
      } else {
        prot = '<span class="verdict-cell"><span class="status-dot amber"></span>Unprotected</span>';
      }
      const target = srv.transport === "remote" ? (srv.url || "-") : (srv.command || "-");
      const canScan = srv.transport === "stdio";
      return (
        "<tr>" +
          '<td class="mono cell-primary">' + escapeHtml(srv.name) + "</td>" +
          '<td class="mono">' + escapeHtml(srv.transport) + "</td>" +
          "<td>" + prot + "</td>" +
          '<td class="mono cell-rule">' + escapeHtml(target) + "</td>" +
          '<td class="col-action">' +
            (canScan ? '<button class="btn btn-secondary btn-sm" data-quick-scan-harness="' + escapeHtml(h.id) + '" data-quick-scan-server="' + escapeHtml(srv.name) + '" type="button">Scan</button>' : '<span class="card-meta">-</span>') +
          "</td>" +
        "</tr>"
      );
    }).join("");
  }

  /* Scanner Modal */
  function populateScanTargets() {
    const current = els.scanTargetSelect.value;
    const opts = [
      '<option value="harnesses">All local AI harnesses (static config audit)</option>',
      '<option value="demo_evil">Built-in red-team evil server (dynamic tool poisoning audit)</option>'
    ];
    state.harnesses.forEach(function (h) {
      if (!h.installed || !Array.isArray(h.servers)) return;
      h.servers.forEach(function (srv) {
        if (srv.transport !== "stdio") return;
        const val = "server::" + h.id + "::" + srv.name;
        opts.push('<option value="' + escapeHtml(val) + '">' + escapeHtml(h.name + " · " + srv.name + " (dynamic stdio audit)") + "</option>");
      });
    });
    els.scanTargetSelect.innerHTML = opts.join("");
    if (current) {
      const exists = Array.from(els.scanTargetSelect.options).some(function (o) { return o.value === current; });
      if (exists) els.scanTargetSelect.value = current;
    }
  }

  function getModalFocusables() {
    return Array.from(
      els.scanModal.querySelectorAll('button:not([disabled]), select:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])')
    );
  }

  function openScanModal(presetValue) {
    lastModalOpener = document.activeElement;
    populateScanTargets();
    if (presetValue) {
      els.scanTargetSelect.value = presetValue;
    }
    els.scanModal.classList.remove("hidden");
    requestAnimationFrame(function () {
      if (els.scanTargetSelect) els.scanTargetSelect.focus();
    });
  }

  function closeScanModal() {
    els.scanModal.classList.add("hidden");
    if (lastModalOpener && typeof lastModalOpener.focus === "function") {
      lastModalOpener.focus();
    }
    lastModalOpener = null;
  }

  async function runScanFromModal() {
    const val = els.scanTargetSelect.value;
    let payload = { mode: "harnesses" };
    if (val === "demo_evil") {
      payload = { mode: "demo_evil" };
    } else if (val.startsWith("server::")) {
      const parts = val.split("::");
      payload = { mode: "server", harness: parts[1], server: parts.slice(2).join("::") };
    }

    els.btnScanRun.disabled = true;
    els.scanResults.innerHTML = '<div class="empty-block">Scanning target...</div>';

    try {
      const report = await postJSON("/api/scan", payload);
      renderScanReport(report);
    } catch (err) {
      els.scanResults.innerHTML = '<div class="empty-block">Scan failed: ' + escapeHtml(err.message) + "</div>";
    } finally {
      els.btnScanRun.disabled = false;
    }
  }

  function renderScanReport(report) {
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const tools = Array.isArray(report.tools) ? report.tools : [];
    const critHigh = (report.critical || 0) + (report.high || 0);
    const dotCls = critHigh > 0 ? "danger" : (report.medium || 0) > 0 ? "amber" : "ok";

    let html =
      '<div class="scan-summary-bar">' +
        '<span class="verdict-cell"><span class="status-dot ' + dotCls + '"></span>' + escapeHtml(report.target || "Scan complete") + "</span>" +
        '<span class="mono card-meta">critical ' + (report.critical || 0) + " · high " + (report.high || 0) + " · medium " + (report.medium || 0) + " · low " + (report.low || 0) + "</span>" +
      "</div>";

    if (tools.length > 0) {
      html += '<div class="detail-box"><div class="detail-box-label">Discovered tools (' + tools.length + ")</div><pre>" +
        escapeHtml(tools.map(function (t) {
          return t.name + "  sha256:" + String(t.sha256 || "").slice(0, 16) + "  (" + (t.issues > 0 ? t.issues + " issues" : "clean") + ")";
        }).join("\n")) + "</pre></div>";
    }

    if (findings.length === 0) {
      html += '<div class="empty-block">No security issues detected</div>';
    } else {
      html += findings.map(function (f) {
        const sev = (f.severity || "low").toLowerCase();
        const sDot = sev === "critical" || sev === "high" ? "danger" : sev === "medium" ? "amber" : "muted";
        return (
          '<div class="scan-finding">' +
            '<div class="scan-finding-top">' +
              '<span class="verdict-cell"><span class="status-dot ' + sDot + '"></span><span class="mono">' + escapeHtml(f.rule_id) + "</span></span>" +
              '<span class="quiet-tag">' + escapeHtml(sentenceCase(sev)) + "</span>" +
            "</div>" +
            '<div class="scan-finding-desc">' + escapeHtml(f.description) + "</div>" +
            '<div class="scan-finding-meta">' + escapeHtml((f.server || "") + (f.tool ? "/" + f.tool : "") + (f.location ? " · " + f.location : "") + (f.evidence ? " · " + f.evidence : "")) + "</div>" +
          "</div>"
        );
      }).join("");
    }
    els.scanResults.innerHTML = html;
  }

  /* Network & Live SSE */
  async function postJSON(url, body) {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-MCP-Guard-Token": apiToken
      },
      body: JSON.stringify(body)
    });
    if (!resp.ok) {
      const text = await resp.text();
      throw new Error(text.trim() || resp.statusText);
    }
    return resp.json();
  }

  function mergeEventIntoState(ev) {
    if (!ev) return;
    if (typeof ev.seq === "number" && ev.seq > 0) {
      if (ev.seq <= eventSequence) {
        if (ev.id && state.events.some(function (x) { return x.id === ev.id; })) {
          return;
        }
      } else {
        eventSequence = ev.seq;
      }
    }
    if (ev.id && state.events.some(function (x) { return x.id === ev.id; })) {
      return;
    }
    state.events.push(ev);
    if (state.events.length > 1000) state.events.shift();
  }

  function applyEventSnapshot(list, snapSeq) {
    if (!Array.isArray(list)) return;
    if (typeof snapSeq === "number" && snapSeq > 0 && snapSeq < eventSequence) {
      return;
    }
    const seen = new Set();
    const merged = [];
    list.forEach(function (ev) {
      if (!ev) return;
      if (ev.id) {
        if (seen.has(ev.id)) return;
        seen.add(ev.id);
      }
      if (typeof ev.seq === "number" && ev.seq > eventSequence) {
        eventSequence = ev.seq;
      }
      merged.push(ev);
    });
    if (typeof snapSeq === "number" && snapSeq > eventSequence) {
      eventSequence = snapSeq;
    }
    state.events = merged.slice(-1000);
  }

  async function fetchTelemetry() {
    const reqWindow = state.window;
    const reqGen = ++telemetryRequestSeq;
    if (telemetryAbort) {
      try { telemetryAbort.abort(); } catch (_) {}
    }
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    telemetryAbort = controller;
    try {
      const r = await fetch(
        "/api/telemetry?window=" + encodeURIComponent(reqWindow),
        controller ? { signal: controller.signal } : undefined
      );
      if (reqGen !== telemetryRequestSeq || reqWindow !== state.window) return;
      if (r.ok) {
        state.telemetry = await r.json();
        state.telemetryStale = false;
        renderOverviewStats();
        renderTelemetryChart();
      } else {
        state.telemetryStale = true;
        renderOverviewStats();
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (reqGen === telemetryRequestSeq) {
        state.telemetryStale = true;
        renderOverviewStats();
      }
    }
  }

  function scheduleTelemetryRefresh() {
    if (telemetryRefreshTimer) return;
    telemetryRefreshTimer = setTimeout(function () {
      telemetryRefreshTimer = null;
      fetchTelemetry();
    }, 250);
  }

  async function refreshAll() {
    const startSeq = eventSequence;
    try {
      const [evR, stR, apR, pnR, hrR, tlR] = await Promise.all([
        fetch("/api/events?limit=500"),
        fetch("/api/stats"),
        fetch("/api/approvals"),
        fetch("/api/pins"),
        fetch("/api/harnesses"),
        fetch("/api/telemetry?window=" + encodeURIComponent(state.window))
      ]);
      if (evR.ok && startSeq === eventSequence) {
        applyEventSnapshot(await evR.json(), 0);
      }
      if (stR.ok) state.stats = await stR.json();
      if (apR.ok) state.approvals = await apR.json();
      if (pnR.ok) state.pins = await pnR.json();
      if (hrR.ok) state.harnesses = await hrR.json();
      if (tlR.ok) state.telemetry = await tlR.json();
      renderAll();
    } catch (err) {
      console.error("Refresh failed:", err);
    }
  }

  function renderAll() {
    renderSidebarCounts();
    renderHarnessesNav();
    renderOverviewStats();
    renderTelemetryChart();
    renderPendingGate();
    renderApprovalsHistory();
    renderOverviewTable();
    renderTrafficFeed();
    renderPinsView();
    if (state.view === "harness") {
      renderHarnessDetail();
    }
  }

  function connectSSE() {
    els.connAddr.textContent = window.location.host || "127.0.0.1:4040";
    const es = new EventSource("/api/stream");
    es.onopen = function () {
      els.connDot.className = "status-dot ok";
      els.connAddr.textContent = window.location.host || "127.0.0.1:4040";
    };
    es.onerror = function () {
      els.connDot.className = "status-dot amber";
      els.connAddr.textContent = "Reconnecting";
    };
    es.addEventListener("init", function (e) {
      const data = JSON.parse(e.data);
      if (typeof data.default_timeout_seconds === "number" && data.default_timeout_seconds > 0) {
        state.defaultTimeoutSeconds = data.default_timeout_seconds;
      }
      if (Array.isArray(data.events)) {
        applyEventSnapshot(data.events, typeof data.last_seq === "number" ? data.last_seq : 0);
      }
      if (data.stats) state.stats = data.stats;
      if (Array.isArray(data.approvals)) {
        state.approvals = data.approvals;
        knownApprovalIds = new Set(data.approvals.map(function (a) { return a.id; }));
      }
      if (Array.isArray(data.pins)) state.pins = data.pins;
      renderAll();
      scheduleTelemetryRefresh();
    });
    es.addEventListener("event", function (e) {
      const ev = JSON.parse(e.data);
      mergeEventIntoState(ev);
      scheduleEventRender();
      scheduleTelemetryRefresh();

      const act = (ev.action || "").toUpperCase();
      if (act === "RUG_PULL") {
        fireWebNotification("MCP-Guard: Rug pull blocked", (ev.server || "") + "/" + (ev.tool || "") + " mutated its signature", "pins");
      } else if (act === "BLOCKED") {
        fireWebNotification("MCP-Guard: Threat blocked", (ev.server || "") + "/" + (ev.tool || "") + ": " + (ev.reason || ev.rule || ""), "traffic");
      } else if (act === "REDACTED") {
        fireWebNotification("MCP-Guard: Secret redacted", "Sensitive credentials redacted in " + (ev.server || "") + "/" + (ev.tool || ""), "traffic");
      }
    });
    es.addEventListener("stats", function (e) {
      state.stats = JSON.parse(e.data);
      renderOverviewStats();
    });
    es.addEventListener("approvals", function (e) {
      const nextList = JSON.parse(e.data);
      state.approvals = nextList;
      renderSidebarCounts();
      renderPendingGate();

      const freshIds = new Set();
      nextList.forEach(function (req) {
        freshIds.add(req.id);
        if (!knownApprovalIds.has(req.id)) {
          fireWebNotification("MCP-Guard: Approval required", (req.server || "") + " -> " + (req.tool || req.method || ""), "approvals");
        }
      });
      knownApprovalIds = freshIds;
    });
    es.addEventListener("pins", function (e) {
      state.pins = JSON.parse(e.data);
      renderSidebarCounts();
      renderOverviewStats();
      renderPinsView();
      scheduleTelemetryRefresh();
    });
  }

  /* Interactions */
  function setApprovalButtonsDisabled(id, disabled) {
    document.querySelectorAll('button[data-decision][data-id="' + CSS.escape(id) + '"]').forEach(function (b) {
      b.disabled = disabled;
    });
  }

  async function resolveApproval(id, decision) {
    if (!id || inFlightApprovals.has(id)) return;
    inFlightApprovals.add(id);
    delete state.approvalErrors[id];
    setApprovalButtonsDisabled(id, true);
    try {
      await postJSON("/api/approvals/resolve", { id: id, decision: decision });
      delete state.approvalErrors[id];
    } catch (err) {
      console.error("Resolve approval failed:", err);
      state.approvalErrors[id] = "Decision failed: " + (err && err.message ? err.message : "network error");
      const r = await fetch("/api/approvals").catch(function () { return null; });
      if (r && r.ok) {
        state.approvals = await r.json();
        renderSidebarCounts();
        renderPendingGate();
      } else {
        renderPendingGate();
      }
    } finally {
      inFlightApprovals.delete(id);
    }
  }

  els.btnSidebarToggle.addEventListener("click", function () {
    els.shell.classList.toggle("sidebar-collapsed");
    requestAnimationFrame(renderTelemetryChart);
  });

  els.btnMobileMenu.addEventListener("click", function () {
    if (window.innerWidth <= 860) {
      els.shell.classList.toggle("mobile-open");
    } else {
      els.shell.classList.remove("sidebar-collapsed");
      requestAnimationFrame(renderTelemetryChart);
    }
  });

  document.querySelector(".brand").addEventListener("click", function (e) {
    e.preventDefault();
    setView("overview");
  });

  document.querySelectorAll(".nav-item[data-view]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      setView(btn.getAttribute("data-view"));
    });
  });

  els.harnessesNav.addEventListener("click", function (e) {
    const btn = e.target.closest("button[data-harness]");
    if (!btn) return;
    setView("harness", btn.getAttribute("data-harness"));
  });

  els.btnViewAllTraffic.addEventListener("click", function () {
    setView("traffic");
  });

  els.globalSearch.addEventListener("input", function () {
    state.search = els.globalSearch.value;
    renderOverviewTable();
    renderTrafficFeed();
    renderPinsView();
  });

  els.windowSwitcher.addEventListener("click", function (e) {
    const btn = e.target.closest("button[data-window]");
    if (!btn) return;
    state.window = btn.getAttribute("data-window");
    els.windowSwitcher.querySelectorAll(".window-btn").forEach(function (b) {
      b.classList.toggle("active", b === btn);
    });
    fetchTelemetry();
  });

  /* Export dropdown */
  els.btnExport.addEventListener("click", function (e) {
    e.stopPropagation();
    const isHidden = els.exportMenu.classList.toggle("hidden");
    els.btnExport.setAttribute("aria-expanded", String(!isHidden));
  });

  els.exportMenu.addEventListener("click", function (e) {
    const btn = e.target.closest("button[data-export]");
    if (!btn) return;
    const fmt = btn.getAttribute("data-export");
    els.exportMenu.classList.add("hidden");
    els.btnExport.setAttribute("aria-expanded", "false");
    window.location.href = "/api/audit/export?format=" + encodeURIComponent(fmt);
  });

  document.addEventListener("click", function () {
    if (!els.exportMenu.classList.contains("hidden")) {
      els.exportMenu.classList.add("hidden");
      els.btnExport.setAttribute("aria-expanded", "false");
    }
  });

  /* Scan modal */
  els.btnScanOpen.addEventListener("click", function () { openScanModal(); });
  els.btnScanClose.addEventListener("click", closeScanModal);
  els.scanModal.addEventListener("click", function (e) {
    if (e.target === els.scanModal) closeScanModal();
  });
  els.btnScanRun.addEventListener("click", runScanFromModal);
  els.btnHarnessScan.addEventListener("click", function () {
    openScanModal("harnesses");
    runScanFromModal();
  });

  els.harnessServersBody.addEventListener("click", function (e) {
    const btn = e.target.closest("button[data-quick-scan-harness]");
    if (!btn) return;
    const h = btn.getAttribute("data-quick-scan-harness");
    const s = btn.getAttribute("data-quick-scan-server");
    openScanModal("server::" + h + "::" + s);
    runScanFromModal();
  });

  /* Telemetry hover tooltip */
  els.telemetrySvg.addEventListener("mousemove", function (e) {
    const hit = e.target.closest("[data-idx]");
    const pts = els.telemetrySvg._points;
    const guide = document.getElementById("tel-hover-line");
    if (!hit || !pts) {
      els.telemetryTooltip.classList.add("hidden");
      if (guide) guide.setAttribute("opacity", "0");
      return;
    }
    const idx = Number(hit.getAttribute("data-idx"));
    const pt = pts[idx];
    if (!pt) return;

    const b = pt.bucket;
    if (guide) {
      guide.setAttribute("x1", pt.x.toFixed(1));
      guide.setAttribute("x2", pt.x.toFixed(1));
      guide.setAttribute("opacity", "1");
    }

    const parts = [];
    if (b.blocked > 0) parts.push(b.blocked + " blocked");
    if (b.redacted > 0) parts.push(b.redacted + " redacted");
    if (parts.length === 0) parts.push((b.allowed || 0) + " allowed");

    els.telemetryTooltip.innerHTML =
      escapeHtml(parts.join(" · ")) +
      '<span class="chart-tooltip-sub">' + escapeHtml(b.label) + " · " + (b.total || 0) + " total</span>";
    els.telemetryTooltip.style.left = Math.max(76, Math.min(els.telemetryStage.clientWidth - 76, pt.x + 20)) + "px";
    els.telemetryTooltip.style.top = Math.max(44, pt.y - 8) + "px";
    els.telemetryTooltip.classList.remove("hidden");
  });

  els.telemetrySvg.addEventListener("mouseleave", function () {
    els.telemetryTooltip.classList.add("hidden");
    const guide = document.getElementById("tel-hover-line");
    if (guide) guide.setAttribute("opacity", "0");
  });

  /* Row expand handlers */
  function handleTableRowClick(e) {
    const row = e.target.closest("tr.event-row");
    if (!row) return;
    const id = row.getAttribute("data-event-id");
    const table = row.getAttribute("data-table");
    if (table === "overview") {
      state.expandedOverviewId = state.expandedOverviewId === id ? null : id;
      renderOverviewTable();
    } else {
      state.expandedTrafficId = state.expandedTrafficId === id ? null : id;
      renderTrafficFeed();
    }
  }

  els.overviewTableBody.addEventListener("click", handleTableRowClick);
  els.trafficTableBody.addEventListener("click", handleTableRowClick);

  /* Traffic filters */
  els.trafficActionFilters.addEventListener("click", function (e) {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    state.trafficAction = btn.getAttribute("data-action");
    els.trafficActionFilters.querySelectorAll(".seg-btn").forEach(function (b) {
      b.classList.toggle("active", b === btn);
    });
    renderTrafficFeed();
  });

  els.trafficServerSelect.addEventListener("change", function () {
    state.trafficServer = els.trafficServerSelect.value;
    renderTrafficFeed();
  });

  els.btnClearHarnessFilter.addEventListener("click", function () {
    state.trafficServer = "";
    els.trafficServerSelect.value = "";
    renderTrafficFeed();
  });

  /* Pin filters & actions */
  els.pinsStatusFilters.addEventListener("click", function (e) {
    const btn = e.target.closest("button[data-pin-status]");
    if (!btn) return;
    state.pinStatusFilter = btn.getAttribute("data-pin-status");
    els.pinsStatusFilters.querySelectorAll(".seg-btn").forEach(function (b) {
      b.classList.toggle("active", b === btn);
    });
    renderPinsView();
  });

  els.pinsFullList.addEventListener("click", async function (e) {
    const btn = e.target.closest("button[data-pin-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-pin-action");
    const server = btn.getAttribute("data-server");
    const tool = btn.getAttribute("data-tool");
    const pendingHash = btn.getAttribute("data-pending-hash") || "";
    const revision = parseInt(btn.getAttribute("data-revision") || "0", 10) || 0;
    btn.disabled = true;
    try {
      const payload = { server: server, tool: tool };
      if (action === "approve") {
        if (pendingHash) payload.expected_pending_hash = pendingHash;
        if (revision > 0) payload.expected_revision = revision;
      } else if (action === "revoke") {
        if (revision > 0) payload.expected_revision = revision;
      } else if (action === "reset") {
        payload.all = false;
      }
      await postJSON("/api/pins/" + action, payload);
      const r = await fetch("/api/pins");
      if (r.ok) {
        state.pins = await r.json();
        renderSidebarCounts();
        renderOverviewStats();
        renderPinsView();
      }
    } catch (err) {
      console.error("Pin action failed:", err);
      const r = await fetch("/api/pins").catch(function () { return null; });
      if (r && r.ok) {
        state.pins = await r.json();
        renderSidebarCounts();
        renderOverviewStats();
        renderPinsView();
      } else {
        btn.disabled = false;
      }
    }
  });

  /* Approval buttons (Overview gate + Approvals view) */
  function handleApprovalClick(e) {
    const btn = e.target.closest("button[data-decision]");
    if (!btn) return;
    const id = btn.getAttribute("data-id");
    const decision = btn.getAttribute("data-decision");
    resolveApproval(id, decision);
  }

  els.pendingGateBody.addEventListener("click", handleApprovalClick);
  els.approvalsFullList.addEventListener("click", handleApprovalClick);

  function getVisibleActiveApproval() {
    if (state.view !== "overview" && state.view !== "approvals") return null;
    if (!els.scanModal.classList.contains("hidden")) return null;
    const container = state.view === "overview" ? els.pendingGateBody : els.approvalsFullList;
    if (!container) return null;
    const card = container.querySelector(".gate-inset[data-approval-id]");
    if (!card) return null;
    const id = card.getAttribute("data-approval-id");
    if (!id || inFlightApprovals.has(id)) return null;
    const req = (state.approvals || []).find(function (a) { return a.id === id; });
    if (!req) return null;
    const expMs = new Date(req.expires_at).getTime();
    if (!isNaN(expMs) && expMs <= Date.now()) return null;
    return req;
  }

  /* Keyboard shortcuts & modal focus trap (MG-048, MG-084) */
  document.addEventListener("keydown", function (e) {
    if (e.isComposing) return;
    const modalOpen = !els.scanModal.classList.contains("hidden");

    if (modalOpen) {
      if (e.key === "Escape") {
        e.preventDefault();
        closeScanModal();
        return;
      }
      if (e.key === "Tab") {
        const focusables = getModalFocusables();
        if (focusables.length > 0) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey) {
            if (document.activeElement === first || !els.scanModal.contains(document.activeElement)) {
              e.preventDefault();
              last.focus();
            }
          } else {
            if (document.activeElement === last || !els.scanModal.contains(document.activeElement)) {
              e.preventDefault();
              first.focus();
            }
          }
        }
        return;
      }
      // Suppress all background shortcuts (/, 1-4, A/D) while modal dialog is active.
      return;
    }

    const targetEl = e.target;
    const tag = (targetEl && targetEl.tagName || "").toLowerCase();
    const isTyping = tag === "input" || tag === "textarea" || tag === "select" || Boolean(targetEl && targetEl.isContentEditable);

    if (e.key === "Escape") {
      if (isTyping && targetEl === els.globalSearch) {
        els.globalSearch.blur();
      }
      return;
    }

    if (isTyping || e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key === "/") {
      e.preventDefault();
      els.globalSearch.focus();
      els.globalSearch.select();
      return;
    }
    if (e.key === "1") { setView("overview"); return; }
    if (e.key === "2") { setView("traffic"); return; }
    if (e.key === "3") { setView("approvals"); return; }
    if (e.key === "4") { setView("pins"); return; }

    if (e.repeat) return;

    const visibleReq = getVisibleActiveApproval();
    if (visibleReq) {
      if (e.key === "a" || e.key === "A") {
        e.preventDefault();
        resolveApproval(visibleReq.id, "allow_once");
      } else if (e.key === "d" || e.key === "D") {
        e.preventDefault();
        resolveApproval(visibleReq.id, "deny");
      }
    }
  });

  /* Live countdown tick for HITL timers */
  setInterval(function () {
    const now = Date.now();
    document.querySelectorAll(".gate-timer[data-expires]").forEach(function (el) {
      const exp = new Date(el.getAttribute("data-expires")).getTime();
      const rem = Math.max(0, Math.ceil((exp - now) / 1000));
      el.textContent = rem + "s";
    });
  }, 1000);

  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(function () {
      if (state.view === "overview") renderTelemetryChart();
    }).observe(els.telemetryStage);
  } else {
    window.addEventListener("resize", function () {
      if (state.view === "overview") renderTelemetryChart();
    });
  }

  if (els.btnWebNotify) {
    els.btnWebNotify.addEventListener("click", async function () {
      if (typeof Notification === "undefined") return;
      if (webNotifyEnabled) {
        webNotifyEnabled = false;
        try { localStorage.setItem("mcp_guard_web_notify", "0"); } catch (_) {}
        syncWebNotifyButton();
        return;
      }
      let perm = Notification.permission;
      if (perm === "default") {
        try { perm = await Notification.requestPermission(); } catch (_) {}
      }
      webNotifyEnabled = perm === "granted";
      try { localStorage.setItem("mcp_guard_web_notify", webNotifyEnabled ? "1" : "0"); } catch (_) {}
      syncWebNotifyButton();
    });
  }

  window.addEventListener("hashchange", applyHashRoute);

  initWebNotifyPreference();
  applyHashRoute();
  refreshAll();
  connectSSE();
})();
