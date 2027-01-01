(() => {
  const EMOJI_OPTIONS = {
    base: "/static/vendor/twemoji/assets/",
    folder: "svg",
    ext: ".svg",
  };
  const parseEmoji = (node) => {
    if (!window.twemoji || !node) return;
    window.twemoji.parse(node, EMOJI_OPTIONS);
  };
  document.querySelectorAll("[data-emoji]").forEach(parseEmoji);

  const formatBytes = (value, suffix = "") => {
    let number = Number(value) || 0;
    const units = ["B", "KB", "MB", "GB", "TB"];
    let index = 0;
    while (number >= 1024 && index < units.length - 1) { number /= 1024; index += 1; }
    return `${index === 0 ? number.toFixed(0) : number.toFixed(2)} ${units[index]}${suffix}`;
  };

  const GAUGE_ARC_LENGTH = 75;
  const gaugeDashArray = (progress) => `${(Math.min(1, Math.max(0, Number(progress) || 0)) * GAUGE_ARC_LENGTH).toFixed(2)} 100`;
  const gaugeState = new WeakMap();
  const gaugeTone = (value, low, medium) => (value <= low ? "gauge-green" : (value <= medium ? "gauge-orange" : "gauge-red"));
  const paintGauge = (gauge, progress, tone) => {
    gauge.classList.remove("gauge-green", "gauge-orange", "gauge-red");
    gauge.classList.add(tone);
    const arc = gauge.querySelector(".gauge-value");
    if (arc) arc.setAttribute("stroke-dasharray", gaugeDashArray(progress));
  };
  const formatMbps = (mbps) => {
    if (mbps >= 100) return Math.round(mbps).toString();
    if (mbps >= 10) return mbps.toFixed(1).replace(/\.0$/, "");
    return mbps.toFixed(2).replace(/\.00$/, "").replace(/0$/, "");
  };
  const firstFiniteNumber = (...values) => {
    for (const value of values) {
      if (value === null || value === undefined || value === "") continue;
      const number = Number(value);
      if (Number.isFinite(number)) return Math.max(0, number);
    }
    return 0;
  };
  // Series rx = 下行 (target -> client, inbound_bytes / inbound_bps) and
  // series tx = 上行 (client -> target, outbound_bytes / outbound_bps). The
  // NIC-side rx/tx counters are only a fallback for payloads that predate the
  // logical counters.
  const readLiveRates = (source = {}) => ({
    rx: firstFiniteNumber(source.inbound_bps, source.rx_bps),
    tx: firstFiniteNumber(source.outbound_bps, source.tx_bps),
  });
  const readTraffic = (source = {}) => ({
    rx: firstFiniteNumber(source.inbound, source.inbound_bytes, source.rx),
    tx: firstFiniteNumber(source.outbound, source.outbound_bytes, source.tx),
  });
  const updateBandwidthGauge = (kind, bps) => {
    const gauge = document.querySelector(`[data-bandwidth-gauge="${kind}"]`);
    if (!gauge) return;
    const target = Math.max(0, Number(bps) || 0) * 8 / 1000000;
    const previous = gaugeState.get(gauge) ?? 0;
    const started = performance.now();
    const duration = 520;
    const label = gauge.querySelector("b");
    const paint = (time) => {
      const ratio = Math.min(1, (time - started) / duration);
      const eased = 1 - Math.pow(1 - ratio, 3);
      const value = previous + (target - previous) * eased;
      const progress = Math.min(1, value / 500);
      paintGauge(gauge, progress, gaugeTone(value, 100, 300));
      if (label) label.textContent = formatMbps(value);
      gauge.setAttribute("aria-label", `${kind === "rx" ? "实时下行带宽" : "实时上行带宽"} ${formatMbps(value)} Mbps`);
      if (ratio < 1) requestAnimationFrame(paint);
      else gaugeState.set(gauge, target);
    };
    requestAnimationFrame(paint);
  };

  const updateTimeGreeting = () => {
    const hour = new Date().getHours();
    const greeting = hour < 5 ? "凌晨了，快睡吧" : hour < 11 ? "早上好" : hour < 13 ? "中午好" : hour < 18 ? "下午好" : "晚上好";
    document.querySelectorAll("[data-time-greeting]").forEach((node) => {
      node.textContent = `${greeting}，${node.dataset.username || ""}`;
    });
  };
  updateTimeGreeting();
  window.setInterval(updateTimeGreeting, 60_000);

  document.querySelectorAll("[data-bytes]").forEach((node) => { node.textContent = formatBytes(node.dataset.bytes); });
  document.querySelectorAll("[data-dialog-open]").forEach((button) => button.addEventListener("click", () => {
    document.getElementById(button.dataset.dialogOpen)?.showModal();
  }));
  document.querySelectorAll("[data-dialog-close]").forEach((button) => button.addEventListener("click", () => button.closest("dialog")?.close()));
  document.querySelectorAll("dialog").forEach((dialog) => dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  }));
  document.querySelectorAll("[data-copy-address], [data-copy-text]").forEach((button) => button.addEventListener("click", async () => {
    const text = button.dataset.copyText || button.dataset.copyAddress || "";
    if (!text) return;
    const defaultLabel = button.getAttribute("aria-label") || "复制";
    const defaultTitle = button.getAttribute("title") || defaultLabel;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const input = document.createElement("textarea");
      input.value = text;
      input.style.position = "fixed";
      input.style.opacity = "0";
      document.body.append(input);
      input.select();
      document.execCommand("copy");
      input.remove();
    }
    button.setAttribute("title", "已复制");
    button.setAttribute("aria-label", "已复制");
    window.setTimeout(() => { button.setAttribute("title", defaultTitle); button.setAttribute("aria-label", defaultLabel); }, 1400);
  }));

  const sidebar = document.querySelector(".sidebar");
  const sidebarBackdrop = document.querySelector(".sidebar-backdrop");
  const menuToggle = document.querySelector(".menu-toggle");
  const desktopSidebar = window.matchMedia("(min-width: 1025px)");
  const closeMobileSidebar = () => {
    sidebar?.classList.remove("open");
    document.body.classList.remove("mobile-nav-open");
    menuToggle?.setAttribute("aria-expanded", "false");
  };
  const applySidebar = (collapsed) => {
    document.body.classList.toggle("sidebar-collapsed", collapsed);
    closeMobileSidebar();
    menuToggle?.setAttribute("aria-expanded", String(!collapsed));
    menuToggle?.setAttribute("aria-label", collapsed ? "展开导航" : "收起导航");
    menuToggle?.setAttribute("title", collapsed ? "展开导航" : "收起导航");
  };
  if (sidebar && menuToggle) {
    const saved = window.localStorage.getItem("mochi-sidebar-collapsed") === "1";
    if (desktopSidebar.matches) applySidebar(saved);
    else closeMobileSidebar();
    menuToggle.addEventListener("click", () => {
      if (desktopSidebar.matches) {
        const next = !document.body.classList.contains("sidebar-collapsed");
        window.localStorage.setItem("mochi-sidebar-collapsed", next ? "1" : "0");
        applySidebar(next);
      } else {
        const open = !sidebar.classList.contains("open");
        sidebar.classList.toggle("open", open);
        document.body.classList.toggle("mobile-nav-open", open);
        menuToggle.setAttribute("aria-expanded", String(open));
      }
    });
    sidebarBackdrop?.addEventListener("click", closeMobileSidebar);
    sidebar.querySelectorAll("a").forEach((link) => link.addEventListener("click", closeMobileSidebar));
    desktopSidebar.addEventListener("change", () => {
      if (desktopSidebar.matches) applySidebar(window.localStorage.getItem("mochi-sidebar-collapsed") === "1");
      else closeMobileSidebar();
    });
  }

  const overview = document.querySelector("[data-overview-url]");
  let livePoints = [];
  let connectionPoints = [];
  let overviewBusy = false;
  const drawConnectionsSparkline = () => {
    document.querySelectorAll("[data-connections-sparkline]").forEach((svg) => {
      const line = svg.querySelector(".sparkline-line");
      const area = svg.querySelector(".sparkline-area");
      if (!line || !area || !connectionPoints.length) {
        line?.removeAttribute("d");
        area?.removeAttribute("d");
        return;
      }
      const width = 76;
      const height = 38;
      const bottom = height - 3;
      const maximum = Math.max(1, ...connectionPoints);
      const coordinates = connectionPoints.map((value, index) => ({
        x: index * width / Math.max(1, connectionPoints.length - 1),
        y: bottom - value / maximum * (height - 7),
      }));
      const path = coordinates.map((point, index) => `${index ? "L" : "M"}${point.x.toFixed(2)} ${point.y.toFixed(2)}`).join(" ");
      line.setAttribute("d", path);
      area.setAttribute("d", `${path} L${width} ${bottom} L0 ${bottom} Z`);
    });
  };
  const pad2 = (value) => String(value).padStart(2, "0");
  const formatUtcStamp = (value) => {
    const parsed = new Date(String(value || "").replace(" ", "T").replace(" UTC", "Z"));
    if (Number.isNaN(parsed.getTime())) return String(value || "");
    return `${parsed.getFullYear()}年${pad2(parsed.getMonth() + 1)}月${pad2(parsed.getDate())}日 ${pad2(parsed.getHours())}:${pad2(parsed.getMinutes())}`;
  };

  const renderMyPackages = (packages) => {
    const list = document.querySelector('[data-metric="my-package-rows"]');
    const empty = document.querySelector('[data-metric="my-package-empty"]');
    if (!list) return;
    const items = Array.isArray(packages) ? packages : [];
    list.replaceChildren();
    items.forEach((item) => {
      const row = document.createElement("li");
      const main = document.createElement("div");
      main.className = "package-row-main";
      const size = document.createElement("strong");
      size.textContent = `+${item.label}`;
      const meta = document.createElement("small");
      meta.textContent = `已用 ${item.used_label} · 到期 ${formatUtcStamp(item.expires_at)}${item.note ? ` · ${item.note}` : ""}`;
      main.append(size, meta);
      const state = document.createElement("span");
      state.className = `package-state${item.exhausted ? " exhausted" : ""}`;
      state.textContent = item.exhausted ? "已用尽" : "可用";
      row.append(main, state);
      list.append(row);
    });
    if (empty) empty.hidden = items.length > 0;
  };

  const renderMonthlyPackageChip = (totals) => {
    const bonus = Math.max(0, Number(totals.monthly_bonus_bytes) || 0);
    const chip = document.querySelector('[data-metric="monthly-package-chip"]');
    if (chip) {
      chip.hidden = bonus <= 0;
      if (bonus > 0) {
        chip.textContent = "流量包";
        chip.title = `本计费周期已追加 ${formatBytes(bonus)}，点击查看详情`;
      }
    }
    renderMyPackages(totals.monthly_packages);
  };

  const updateMonthlyQuota = (totals) => {
    renderMonthlyPackageChip(totals);
    const quota = Number(totals.monthly_quota_bytes) || 0;
    const usage = Math.max(0, Number(totals.monthly_bytes) || 0);
    const detail = document.querySelector('[data-metric="monthly-detail"]');
    const gauge = document.querySelector("[data-monthly-progress]");
    if (!detail || !gauge) return;
    const label = gauge.querySelector("b");
    if (!quota) {
      detail.textContent = `${formatBytes(usage)} / 不限额`;
      paintGauge(gauge, 0, "gauge-green");
      if (label) label.textContent = "--";
      gauge.setAttribute("aria-label", `本期已使用 ${formatBytes(usage)}，不限额`);
      return;
    }
    const percentage = usage / quota * 100;
    const displayed = Math.min(100, Math.max(0, percentage));
    detail.textContent = `${formatBytes(usage)} / ${formatBytes(quota)}`;
    paintGauge(gauge, displayed / 100, gaugeTone(percentage, 50, 80));
    if (label) label.textContent = Math.round(displayed).toString();
        gauge.setAttribute("aria-label", `本期已使用 ${formatBytes(usage)}，总额 ${formatBytes(quota)}，已用 ${percentage.toFixed(1)}%`);
  };
  const renderOverviewPackages = (packages) => {
    const grid = document.querySelector('[data-metric="ov-package-grid"]');
    if (!grid) return;
    const empty = document.querySelector('[data-metric="ov-package-empty"]');
    const items = Array.isArray(packages) ? packages : [];
    grid.replaceChildren();
    items.forEach((p) => {
      const a = document.createElement("a");
      a.className = "qpack";
      a.href = grid.dataset.packagesHref || "/packages";
      const top = document.createElement("div"); top.className = "qpack__top";
      const title = document.createElement("strong"); title.textContent = p.label;
      const tag = document.createElement("span"); tag.className = "tag-green"; tag.textContent = p.exhausted ? "已用完" : "使用中";
      top.append(title, tag);
      const big = document.createElement("div"); big.className = "qpack__big";
      const used = document.createElement("strong"); used.textContent = p.used_label;
      const sub = document.createElement("span"); sub.textContent = "已用 / " + p.label;
      big.append(used, sub);
      const meta = document.createElement("span"); meta.className = "qpack__meta";
      meta.textContent = "到期 " + (p.expires_at ? formatUtcStamp(p.expires_at) : "永不到期");
      a.append(top, big, meta);
      grid.append(a);
    });
    grid.hidden = items.length === 0;
    if (empty) empty.hidden = items.length > 0;
  };
  const renderPackagesPage = (packages) => {
    const grid = document.querySelector('[data-metric="pkg-grid"]');
    if (!grid) return;
    const empty = document.querySelector('[data-metric="pkg-empty"]');
    const items = Array.isArray(packages) ? packages : [];
    grid.replaceChildren();
    items.forEach((p) => {
      const card = document.createElement("div"); card.className = "pkg-card";
      const tag = document.createElement("span"); tag.className = "pkg-tag"; tag.textContent = p.label;
      const num = document.createElement("strong"); num.className = "pkg-num"; num.textContent = p.used_label + " ";
      const subSmall = document.createElement("small"); subSmall.className = "pkg-sub"; subSmall.textContent = "已用 / " + p.label; num.append(subSmall);
      const bar = document.createElement("progress"); bar.className = "bar"; bar.max = 100; bar.value = Number(p.percent) || 0;
      const state = document.createElement("span"); state.className = "pkg-sub"; state.textContent = p.exhausted ? "已用完" : ("剩余 " + (p.remaining_label || ""));
      const exp = document.createElement("span"); exp.className = "pkg-sub"; exp.textContent = "到期：" + (p.expires_at ? formatUtcStamp(p.expires_at) : "永不到期");
      card.append(tag, num, bar, state, exp);
      if (p.note) { const note = document.createElement("span"); note.className = "pkg-sub"; note.textContent = "备注：" + p.note; card.append(note); }
      grid.append(card);
    });
    grid.hidden = items.length === 0;
    if (empty) empty.hidden = items.length > 0;
  };
  const applyOverviewTotals = (totals) => {
    const T = totals || {};
    const setAll = (name, text) => document.querySelectorAll('[data-metric="' + name + '"]').forEach((node) => { node.textContent = text; });
    if (T.available_label !== undefined) setAll("available", T.available_label);
    if (T.remaining_label !== undefined) setAll("remaining", T.remaining_label);
    if (T.cycle_total_label !== undefined) setAll("cycle-total", T.cycle_total_label);
    if (T.package_count !== undefined) setAll("package-count", T.package_count + " 个");
    if (T.lifetime_label !== undefined) setAll("total-used", T.lifetime_label);
    if (T.used_percent_text !== undefined) setAll("used-percent", T.used_percent_text + "%");
    if (T.used_percent !== undefined) document.querySelectorAll('[data-metric="used-ring"]').forEach((el) => { el.setAttribute("stroke-dasharray", T.used_percent + " 100"); });
    if (T.rule_left !== undefined) setAll("rule-left-kv", String(T.rule_left));
    if (T.max_rules !== undefined) setAll("rule-max", T.max_rules ? String(T.max_rules) : "不限");
    if (T.rule_percent !== undefined) document.querySelectorAll('[data-metric="rule-progress"]').forEach((el) => { el.value = Number(T.rule_percent) || 0; });
    if (T.rule_left !== undefined && T.max_rules !== undefined) {
      const rc = Number(T.ov_rule_count !== undefined ? T.ov_rule_count : T.rule_count) || 0;
      setAll("rule-left-text", (T.max_rules && rc >= T.max_rules) ? "已达到规则上限" : ("还可创建 " + T.rule_left + " 条转发规则"));
    }
    renderOverviewPackages(T.monthly_packages);
    renderPackagesPage(T.monthly_packages);
  };
  async function loadOverview() {
    if (!overview || overviewBusy) return;
    overviewBusy = true;
    try {
      const response = await fetch(overview.dataset.overviewUrl, {headers: {"Accept": "application/json"}});
      if (!response.ok) throw new Error("overview request failed");
      const data = await response.json();
      const totalRates = readLiveRates(data.totals);
      const agentRx = (data.totals && typeof data.totals.agent_rx_bps === "number") ? data.totals.agent_rx_bps : totalRates.rx;
      const agentTx = (data.totals && typeof data.totals.agent_tx_bps === "number") ? data.totals.agent_tx_bps : totalRates.tx;
      document.querySelectorAll('[data-metric="rx"]').forEach((node) => { node.textContent = formatBytes(agentRx, "/s"); });
      document.querySelectorAll('[data-metric="tx"]').forEach((node) => { node.textContent = formatBytes(agentTx, "/s"); });
      if (data.totals) {
        document.querySelectorAll('[data-metric="today-bytes"]').forEach((node) => { node.textContent = formatBytes(data.totals.today_bytes || 0); });
        document.querySelectorAll('[data-metric="total-used"]').forEach((node) => { node.textContent = formatBytes(data.totals.total_used_bytes || 0); });
        const _tcpV = Number(data.totals.tcp_connections) || 0, _udpV = Number(data.totals.udp_connections) || 0;
        document.querySelectorAll('[data-metric="conn-tcp-total"]').forEach((node) => { node.textContent = String(_tcpV); });
        document.querySelectorAll('[data-metric="conn-udp-total"]').forEach((node) => { node.textContent = String(_udpV); });
        const _tb = document.querySelector('[data-conn-bar="tcp"]');
        if (_tb) { _tb.value = Math.min(_tcpV, 1000); _tb.className = "bar conn-gradient " + (_tcpV <= 300 ? "conn-green" : _tcpV <= 500 ? "conn-blue" : _tcpV <= 700 ? "conn-yellow" : "conn-red"); }
        const _ub = document.querySelector('[data-conn-bar="udp"]');
        if (_ub) { _ub.value = Math.min(_udpV, 500); _ub.className = "bar conn-gradient " + (_udpV <= 100 ? "conn-blue" : _udpV <= 300 ? "conn-yellow" : "conn-red"); }
        if (data.totals.agent_tcp_connections !== undefined) {
          const agentConn = (data.totals.agent_tcp_connections || 0) + (data.totals.agent_udp_connections || 0);
          document.querySelectorAll('[data-metric="connections"]').forEach((node) => { node.textContent = agentConn; });
        }
      }
      if (Array.isArray(data.rules)) {
        data.rules.forEach((r) => {
          const tr = document.querySelector('[data-rule-id="' + r.id + '"]');
          if (!tr) return;
          const box = tr.querySelector('.rule-latency');
          if (!box) return;
          const span = box.querySelector('.connectivity');
          const b = span ? span.querySelector('b') : null;
          if (!span || !b) return;
          if (r.paused) return;
          if (r.latency_ms !== null && r.latency_ms !== undefined) {
            span.className = 'connectivity ok';
            b.textContent = Number(r.latency_ms).toFixed(1) + ' ms';
          } else {
            span.className = 'connectivity pending';
            b.textContent = '无延迟';
          }
        });
      }
      updateBandwidthGauge("rx", totalRates.rx);
      updateBandwidthGauge("tx", totalRates.tx);
      document.querySelectorAll('[data-metric="monthly"]').forEach((node) => { node.textContent = formatBytes(data.totals.monthly_bytes); });
      document.querySelectorAll('[data-metric="connections"]').forEach((node) => { node.textContent = data.totals.connections; });
      document.querySelectorAll('[data-metric="tcp-connections"]').forEach((node) => { node.textContent = data.totals.tcp_connections; });
      document.querySelectorAll('[data-metric="udp-connections"]').forEach((node) => { node.textContent = data.totals.udp_connections; });
      document.querySelectorAll('[data-metric="rule-count"]').forEach((node) => { node.textContent = data.totals.rule_count; });
      document.querySelectorAll('[data-metric="previous-hour-rx"]').forEach((node) => {
        node.textContent = formatBytes(firstFiniteNumber(data.totals.previous_hour_inbound_bytes, data.totals.previous_hour_rx_bytes));
      });
      document.querySelectorAll('[data-metric="previous-hour-tx"]').forEach((node) => {
        node.textContent = formatBytes(firstFiniteNumber(data.totals.previous_hour_outbound_bytes, data.totals.previous_hour_tx_bytes));
      });
      connectionPoints.push(Math.max(0, Number(data.totals.connections) || 0));
      connectionPoints = connectionPoints.slice(-60);
      drawConnectionsSparkline();
      updateMonthlyQuota(data.totals);
      applyOverviewTotals(data.totals);
      data.rules.forEach((rule) => {
        const row = document.querySelector(`[data-rule-id="${rule.id}"]`);
        if (!row) return;
        const status = row.querySelector(".connectivity");
        if (rule.paused_reason) {
          status.className = "connectivity paused";
          status.querySelector("b").textContent = rule.paused_label;
        } else {
          status.className = `connectivity ${rule.reachable ? "online" : "offline"}`;
          status.querySelector("b").textContent = rule.reachable ? `${rule.latency_ms} ms` : "失联";
        }
        const totalIn = Math.max(0, Number(rule.total_inbound_bytes) || 0);
        const totalOut = Math.max(0, Number(rule.total_outbound_bytes) || 0);
        const upNode = row.querySelector(".usage-up");
        const downNode = row.querySelector(".usage-down");
        const totalNode = row.querySelector(".usage-total-value");
        if (upNode) upNode.textContent = `上行 ↑ ${formatBytes(totalOut)}`;
        if (downNode) downNode.textContent = `下行 ↓ ${formatBytes(totalIn)}`;
        if (totalNode) totalNode.textContent = formatBytes(totalIn + totalOut);
        row.querySelector(".connection-count").textContent = rule.connections;
      });
      const list = document.querySelector("[data-connection-list]");
      if (list) {
        list.replaceChildren();
        if (!data.rules.length) {
          const empty = document.createElement("div");
          empty.className = "empty-state";
          const message = document.createElement("p");
          message.textContent = "暂无转发规则";
          empty.append(message);
          list.append(empty);
        }
        data.rules.forEach((rule) => {
          const item = document.createElement("div");
          item.className = "connection-item";
          const details = document.createElement("div");
          const destination = document.createElement("strong");
          destination.textContent = `:${rule.listen_port} → ${rule.destination}`;
          const state = document.createElement("small");
          state.className = "block";
          state.textContent = `${rule.owner} · ${rule.paused_reason ? rule.paused_label : (rule.reachable ? `${rule.latency_ms} ms` : "目标不可达")}`;
          const note = document.createElement("small");
          note.className = "block connection-note";
          note.textContent = rule.note ? `备注：${rule.note}` : "备注：未备注";
          const count = document.createElement("strong");
          count.textContent = String(rule.connections);
          details.append(destination, state, note);
          parseEmoji(note);
          item.append(details, count);
          list.append(item);
        });
      }
      livePoints.push({time: Date.now(), rx: agentRx, tx: agentTx});
      livePoints = livePoints.slice(-120);
      if (document.querySelector('[data-chart-kind="bandwidth"]') && document.querySelector('[data-range] .active')?.dataset.rangeValue === "live") drawChart(livePoints.map((point) => ({period: new Date(point.time).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"}), rx: point.rx, tx: point.tx})), true);
    } catch (error) {
      document.querySelectorAll(".connectivity.pending b").forEach((node) => { node.textContent = "刷新失败"; });
    } finally {
      overviewBusy = false;
    }
  }

  const canvas = document.getElementById("history-chart");
  function drawChart(points, rates = false) {
    if (!canvas) return;
    const empty = canvas.parentElement.querySelector(".chart-empty");
    empty.style.display = points.length ? "none" : "grid";
    if (!points.length) return;
    const bars = document.querySelector('[data-chart-kind="traffic"]') !== null;
    canvas.style.width = "100%";
    const ratio = Math.min(2, window.devicePixelRatio || 1);
    const rect = canvas.getBoundingClientRect();
    const width = Math.max(1, rect.width);
    const height = Math.max(220, rect.height);
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const max = Math.max(1, ...points.flatMap((point) => [Number(point.rx), Number(point.tx)]));
    ctx.font = "11px system-ui";
    ctx.textBaseline = "middle";
    ctx.lineWidth = 1;
    const yTickCount = height < 260 ? 4 : 5;
    const rawYLabels = Array.from({length: yTickCount}, (_, step) => formatBytes(max * (1 - step / (yTickCount - 1)), rates ? "/s" : ""));
    const yLabels = rawYLabels.filter((label, index) => index === 0 || label !== rawYLabels[index - 1]);
    const yLabelWidth = Math.max(...yLabels.map((label) => ctx.measureText(label).width));
    const pad = {left: Math.ceil(yLabelWidth) + 12, right: 10, top: 12, bottom: 36};
    const plotWidth = Math.max(1, width - pad.left - pad.right);
    const plotHeight = Math.max(1, height - pad.top - pad.bottom);
    rawYLabels.forEach((label, step) => {
      if (step && label === rawYLabels[step - 1]) return;
      const y = pad.top + plotHeight * step / (yTickCount - 1);
      ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(width - pad.right, y);
      ctx.strokeStyle = "#e8ebf0"; ctx.stroke();
      ctx.fillStyle = "#8a95a5";
      ctx.textAlign = "right";
      ctx.fillText(label, pad.left - 8, y);
    });
    const drawXLabels = (centers) => {
      const bounds = points.map((point, index) => {
        const labelWidth = ctx.measureText(point.period).width;
        const x = Math.max(pad.left + labelWidth / 2, Math.min(width - pad.right - labelWidth / 2, centers[index]));
        return {index, x, left: x - labelWidth / 2, right: x + labelWidth / 2};
      });
      const selected = [];
      bounds.forEach((bound) => {
        const previous = selected[selected.length - 1];
        if (!previous || bound.left >= previous.right + 12) selected.push(bound);
      });
      const last = bounds[bounds.length - 1];
      if (last && selected[selected.length - 1]?.index !== last.index) {
        while (selected.length && last.left < selected[selected.length - 1].right + 12) selected.pop();
        selected.push(last);
      }
      ctx.fillStyle = "#8a95a5";
      ctx.textAlign = "center";
      ctx.textBaseline = "alphabetic";
      selected.forEach(({index, x}) => ctx.fillText(points[index].period, x, height - 9));
    };
    if (bars) {
      const groupWidth = plotWidth / points.length;
      const barWidth = Math.min(16, Math.max(4, groupWidth * 0.3));
      const centers = points.map((_, index) => pad.left + groupWidth * (index + 0.5));
      points.forEach((point, index) => {
        [["rx", "#1677ff", -barWidth], ["tx", "#16a765", 0]].forEach(([key, color, offset]) => {
          const barHeight = plotHeight * Number(point[key]) / max;
          ctx.fillStyle = color;
          ctx.fillRect(centers[index] + offset, height - pad.bottom - barHeight, barWidth, barHeight);
        });
      });
      drawXLabels(centers);
    } else {
      const centers = points.map((_, index) => pad.left + plotWidth * index / Math.max(1, points.length - 1));
      const plot = (key, color) => {
        ctx.beginPath();
        points.forEach((point, index) => {
          const y = height - pad.bottom - plotHeight * Number(point[key]) / max;
          index ? ctx.lineTo(centers[index], y) : ctx.moveTo(centers[index], y);
        });
        ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.stroke();
      };
      plot("rx", "#1677ff"); plot("tx", "#16a765");
      drawXLabels(centers);
    }
  }

  const periodLabel = (period, days) => {
    const normalized = period.includes("T") ? period : period.replace(" ", "T");
    const date = new Date(`${normalized}${normalized.length === 16 ? ":00" : "T00:00:00"}Z`);
    if (Number.isNaN(date.getTime())) return period;
    if (Number(days) >= 30) return date.toLocaleDateString([], {month: "2-digit", day: "2-digit"});
    return date.toLocaleString([], {month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false});
  };
  const historyPanel = document.querySelector("[data-history-url]");
  const historyBody = document.querySelector("[data-history-body]");
  const pageSizeSelect = historyPanel?.querySelector(".page-size-select");
  const pagePicker = historyPanel?.querySelector(".page-picker");
  const totalPagesNode = historyPanel?.querySelector(".total-pages");
  const prevPageButton = historyPanel?.querySelector(".prev-page");
  const nextPageButton = historyPanel?.querySelector(".next-page");
  let historyRows = [];
  let historyChartPoints = [];
  let historyPage = 1;
  let historyPageSize = 30;
  let historyInterval = 1;
  let historyBusy = false;
  let historyCacheKey = "";

  const renderHistoryPage = () => {
    if (!historyBody) return;
    const totalPages = Math.max(1, Math.ceil(historyRows.length / historyPageSize));
    historyPage = Math.min(historyPage, totalPages);
    historyBody.replaceChildren();
    if (!historyRows.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 4;
      cell.textContent = "暂无记录";
      row.append(cell);
      historyBody.append(row);
    } else {
      const start = (historyPage - 1) * historyPageSize;
      historyRows.slice(start, start + historyPageSize).forEach((point) => {
        const row = document.createElement("tr");
        const rate = historyPanel.dataset.chartKind === "bandwidth";
        const traffic = readTraffic(point);
        const values = rate
          ? [point.period, formatBytes(traffic.rx / historyInterval, "/s"), formatBytes(traffic.tx / historyInterval, "/s")]
          : [point.period, formatBytes(traffic.rx), formatBytes(traffic.tx)];
        values.forEach((value) => { const cell = document.createElement("td"); cell.textContent = value; row.append(cell); });
        const totalCell = document.createElement("td");
        const total = document.createElement("strong");
        const bytes = traffic.rx + traffic.tx;
        total.textContent = rate ? formatBytes(bytes / historyInterval, "/s") : formatBytes(bytes);
        totalCell.append(total);
        row.append(totalCell);
        historyBody.append(row);
      });
    }
    totalPagesNode.textContent = totalPages;
    pagePicker.replaceChildren(...Array.from({length: totalPages}, (_, index) => {
      const option = document.createElement("option");
      option.value = String(index + 1);
      option.textContent = String(index + 1);
      option.selected = index + 1 === historyPage;
      return option;
    }));
    prevPageButton.disabled = historyPage === 1;
    nextPageButton.disabled = historyPage === totalPages;
  };

  async function loadHistory(days = 1, preserve = false) {
    if (!historyPanel) return;
    const kind = historyPanel.dataset.chartKind;
    const targetDays = Number(days) || 1;
    const url = new URL(historyPanel.dataset.historyUrl, window.location.origin);
    url.searchParams.set("kind", kind);
    url.searchParams.set("days", String(days));
    historyBusy = true;
    try {
      const response = await fetch(url.toString(), { headers: { Accept: "application/json" } });
      if (!response.ok) return;
      const data = await response.json();
      const cacheKey = JSON.stringify(data.points || []) + "|" + String(data.interval_seconds || "");
      if (preserve && cacheKey === historyCacheKey) return;
      historyCacheKey = cacheKey;
      const rawPoints = (data.points || []).map((point) => {
        const traffic = readTraffic(point);
        return {...point, period: periodLabel(point.period, targetDays), rx: traffic.rx, tx: traffic.tx};
      });
      historyInterval = Number(data.interval_seconds) || 1;
      historyRows = rawPoints.slice().reverse();
      if (!preserve) historyPage = 1;
      renderHistoryPage();
      historyChartPoints = kind === "bandwidth"
        ? rawPoints.map((point) => ({...point, rx: point.rx / historyInterval, tx: point.tx / historyInterval}))
        : rawPoints;
      drawChart(historyChartPoints, kind === "bandwidth");
    } catch (error) {
    } finally {
      historyBusy = false;
    }
  }

  pageSizeSelect?.addEventListener("change", () => {
    historyPageSize = Number(pageSizeSelect.value) || 30;
    historyPage = 1;
    renderHistoryPage();
  });
  pagePicker?.addEventListener("change", () => {
    historyPage = Number(pagePicker.value) || 1;
    renderHistoryPage();
  });
  prevPageButton?.addEventListener("click", () => { if (historyPage > 1) { historyPage -= 1; renderHistoryPage(); } });
  nextPageButton?.addEventListener("click", () => {
    if (historyPage < Math.ceil(historyRows.length / historyPageSize)) { historyPage += 1; renderHistoryPage(); }
  });

  document.querySelectorAll("[data-range] button").forEach((button) => button.addEventListener("click", () => {
    button.parentElement.querySelectorAll("button").forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    const value = button.dataset.rangeValue;
    document.querySelector("[data-chart-caption]")?.replaceChildren(value === "live" ? "当前实时" : `最近 ${button.textContent}`);
    if (value === "live") drawChart(livePoints.map((point) => ({period: new Date(point.time).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"}), rx: point.rx, tx: point.tx})), true);
    else loadHistory(value);
  }));
  let resizeTimer;
  window.addEventListener("resize", () => {
    window.clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(() => {
      drawConnectionsSparkline();
      const active = document.querySelector("[data-range] .active")?.dataset.rangeValue;
      if (active === "live" && livePoints.length) {
        drawChart(livePoints.map((point) => ({period: new Date(point.time).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"}), rx: point.rx, tx: point.tx})), true);
      } else if (active && historyChartPoints.length) {
        drawChart(historyChartPoints, document.querySelector("[data-chart-kind]")?.dataset.chartKind === "bandwidth");
      }
    }, 120);
  }, {passive: true});
  loadOverview();
  const initialRange = document.querySelector("[data-range] .active")?.dataset.rangeValue;
  if (initialRange && initialRange !== "live") loadHistory(initialRange);
  if (overview) window.setInterval(loadOverview, 1000);
  window.setInterval(() => {
    const active = document.querySelector("[data-range] .active")?.dataset.rangeValue;
    if (historyPanel && active && active !== "live" && !historyBusy) loadHistory(active, true);
  }, 3000);

  // --- version dialog and in-panel update -------------------------------
  const versionDialog = document.getElementById("version-dialog");
  if (versionDialog) {
    const currentEl = versionDialog.querySelector("[data-version-current]");
    const latestEl = versionDialog.querySelector("[data-version-latest]");
    const noteEl = versionDialog.querySelector("[data-version-note]");
    const statusEl = versionDialog.querySelector("[data-version-status]");
    const checkBtn = versionDialog.querySelector("[data-version-check]");
    const updateBtn = versionDialog.querySelector("[data-version-update]");
    const linkEl = versionDialog.querySelector("[data-version-link]");
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
    const ACTIVE = /queued|checking|downloading|installing|restarting/;
    let pendingTag = "";
    let pollTimer = 0;

    const showStatus = (text, tone) => {
      if (!text) { statusEl.hidden = true; return; }
      statusEl.hidden = false;
      statusEl.textContent = text;
      statusEl.classList.toggle("warn", tone === "warn");
    };

    let noteTimer = 0;
    const flashNote = (text, warn) => {
      window.clearTimeout(noteTimer);
      noteEl.hidden = false;
      noteEl.textContent = text;
      noteEl.classList.toggle("warn", Boolean(warn));
      noteTimer = window.setTimeout(() => { noteEl.hidden = true; noteEl.textContent = ""; }, 4000);
    };

    const render = (data, announce) => {
      currentEl.textContent = "v" + data.current;
      const active = ACTIVE.test(String(data.status?.phase || ""));
      if (!data.latest_known) latestEl.textContent = "查询失败";
      else if (data.update_available) latestEl.textContent = "v" + data.latest;
      else latestEl.textContent = "已是最新";
      if (!data.latest_known) {
        if (announce) flashNote("无法连接 GitHub，请检查服务器出网。", true);
        updateBtn.hidden = true;
      } else if (data.update_available) {
        if (announce) flashNote("有新版本可用。", true);
        pendingTag = "v" + data.latest;
        updateBtn.hidden = !(data.can_update && !active);
      } else {
        if (announce) flashNote("当前已是最新版本。");
        updateBtn.hidden = true;
      }
      if (data.release_url) linkEl.href = data.release_url;
      if (active && data.can_update) {
        showStatus(String(data.status.message || "更新进行中…"));
        startPolling();
      }
    };

    const loadVersion = async (refresh, announce) => {
      try {
        const response = await fetch("/api/version" + (refresh ? "?refresh=1" : ""), {headers: {Accept: "application/json"}});
        if (!response.ok) throw new Error("status " + response.status);
        render(await response.json(), announce);
        return true;
      } catch (_) {
        latestEl.textContent = "查询失败";
        if (announce) flashNote("面板暂时无法获取版本信息。", true);
        return false;
      }
    };

    const poll = async () => {
      try {
        const response = await fetch("/api/update-status", {headers: {Accept: "application/json"}});
        const status = await response.json();
        const phase = String(status.phase || "idle");
        if (phase === "done") {
          showStatus("更新完成，页面即将刷新。");
          window.clearInterval(pollTimer);
          window.setTimeout(() => window.location.reload(), 2500);
          return;
        }
        if (phase === "failed") {
          showStatus(String(status.message || "更新失败"), "warn");
          window.clearInterval(pollTimer);
          updateBtn.disabled = false;
          loadVersion(true, false);
          return;
        }
        if (ACTIVE.test(phase)) showStatus(String(status.message || "更新进行中…"));
      } catch (_) { /* the panel restarts during the update; keep polling */ }
    };

    const startPolling = () => {
      if (pollTimer) return;
      pollTimer = window.setInterval(poll, 2000);
    };

    document.querySelectorAll('[data-dialog-open="version-dialog"]').forEach((button) => {
      button.addEventListener("click", () => loadVersion(false, false));
    });

    checkBtn?.addEventListener("click", async () => {
      checkBtn.disabled = true;
      checkBtn.textContent = "查询中…";
      await loadVersion(true, true);
      checkBtn.disabled = false;
      checkBtn.textContent = "检查最新版";
    });

    updateBtn?.addEventListener("click", async () => {
      if (!pendingTag) return;
      if (!window.confirm("将下载并安装 " + pendingTag + "，面板会重启数秒。继续？")) return;
      updateBtn.disabled = true;
      showStatus("正在启动更新任务…");
      const body = new URLSearchParams({csrf_token: csrf, tag: pendingTag});
      try {
        const response = await fetch("/api/update", {
          method: "POST",
          headers: {"Content-Type": "application/x-www-form-urlencoded", Accept: "application/json"},
          body,
        });
        const data = await response.json();
        showStatus(data.message, data.ok ? undefined : "warn");
        if (data.ok) { startPolling(); poll(); } else { updateBtn.disabled = false; }
      } catch (_) {
        showStatus("更新请求发送失败。", "warn");
        updateBtn.disabled = false;
      }
    });
  }

  // --- hide/show listen ports and target addresses ----------------------
  const maskToggle = document.querySelector("[data-toggle-mask]");
  if (maskToggle) {
    const KEY = "mochi-mask-sensitive";
    const applyMask = (masked) => {
      document.querySelectorAll("[data-sensitive]").forEach((cell) => {
        if (masked) {
          if (!cell.dataset.originalHtml) cell.dataset.originalHtml = cell.innerHTML;
          cell.innerHTML = '<span class="masked-value">••••••</span>';
        } else if (cell.dataset.originalHtml) {
          cell.innerHTML = cell.dataset.originalHtml;
        }
      });
      maskToggle.setAttribute("aria-pressed", String(masked));
      const label = masked ? "显示地址与端口" : "隐藏地址与端口";
      maskToggle.setAttribute("aria-label", label);
      maskToggle.setAttribute("title", label);
      window.localStorage.setItem(KEY, masked ? "1" : "0");
    };
    maskToggle.addEventListener("click", () => applyMask(maskToggle.getAttribute("aria-pressed") !== "true"));
    if (window.localStorage.getItem(KEY) === "1") applyMask(true);
  }

  // --- password fields: reveal, copy, generate, confirm on submit -------
  const copySecret = async (text) => {
    if (!text) return false;
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      const input = document.createElement("textarea");
      input.value = text;
      input.style.position = "fixed";
      input.style.opacity = "0";
      document.body.append(input);
      input.select();
      const ok = document.execCommand("copy");
      input.remove();
      return ok;
    }
  };

  document.querySelectorAll("[data-secret-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      const field = button.closest(".secret-row")?.querySelector("[data-secret-input]");
      if (!field) return;
      const reveal = button.getAttribute("aria-pressed") !== "true";
      field.type = reveal ? "text" : "password";
      button.setAttribute("aria-pressed", String(reveal));
      const label = reveal ? "隐藏密码" : "显示密码";
      button.setAttribute("aria-label", label);
      button.setAttribute("title", label);
    });
  });

  document.querySelectorAll("[data-secret-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const field = button.closest(".secret-row")?.querySelector("[data-secret-input]");
      if (!field || !field.value) { window.alert("请先生成或输入密码后再复制。"); return; }
      await copySecret(field.value);
      const label = button.getAttribute("aria-label") || "复制密码";
      button.setAttribute("title", "已复制");
      window.setTimeout(() => button.setAttribute("title", label), 1400);
    });
  });

  document.querySelectorAll("[data-secret-generate]").forEach((button) => {
    button.addEventListener("click", () => {
      const form = button.closest("form");
      if (!form) return;
      const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%*?";
      const values = new Uint32Array(20);
      window.crypto.getRandomValues(values);
      const password = Array.from(values, (value) => alphabet[value % alphabet.length]).join("");
      const field = form.querySelector('[name="password"]');
      const confirmation = form.querySelector('[name="confirm_password"]');
      if (field) { field.value = password; field.type = "text"; }
      if (confirmation) confirmation.value = password;
      const toggle = form.querySelector("[data-secret-toggle]");
      if (toggle) {
        toggle.setAttribute("aria-pressed", "true");
        toggle.setAttribute("aria-label", "隐藏密码");
        toggle.setAttribute("title", "隐藏密码");
      }
    });
  });

  document.querySelectorAll(".action-menu").forEach((menu) => {
    menu.addEventListener("click", (event) => {
      if (event.target.closest(".action-item")) menu.removeAttribute("open");
    });
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest(".action-menu")) {
      document.querySelectorAll(".action-menu[open]").forEach((menu) => menu.removeAttribute("open"));
    }
  });

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm || "确认执行该操作？")) event.preventDefault();
    });
  });
})();

// --- redesign: copy buttons (entry listen port + node install command) ---
(() => {
  const copyText = async (text) => {
    try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
    const area = document.createElement("textarea");
    area.value = text; area.style.position = "fixed"; area.style.opacity = "0";
    document.body.appendChild(area); area.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    area.remove();
    return ok;
  };
  const flash = (el, ok, original) => {
    el.classList.toggle("copied", ok);
    if (el.dataset.copiedLabel) el.textContent = el.dataset.copiedLabel;
    window.setTimeout(() => { el.classList.remove("copied"); if (original !== undefined) el.textContent = original; }, 1300);
  };
  document.querySelectorAll("[data-copy]").forEach((el) => {
    el.addEventListener("click", async (event) => {
      event.preventDefault(); event.stopPropagation();
      const ok = await copyText(el.dataset.copy || "");
      el.classList.toggle("copied", ok);
      window.setTimeout(() => el.classList.remove("copied"), 1300);
    });
  });
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const src = document.querySelector("[data-copy-source]");
      if (!src) return;
      const ok = await copyText(src.textContent.trim());
      const original = btn.textContent;
      flash(btn, ok, original);
      btn.textContent = ok ? "已复制" : "复制失败";
    });
  });
})();

// --- redesign: open the new-rule dialog when arriving from an "available node" card ---
(() => {
  if (new URLSearchParams(location.search).get("node") === null) return;
  const opener = document.querySelector('[data-dialog-open="rule-dialog"]');
  if (opener) opener.click();
})();

// --- theme switch: light <-> dark only (icon changes with the mode) ---
(() => {
  const KEY = "mochi-theme";
  const mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  let mode = localStorage.getItem(KEY);
  if (mode !== "light" && mode !== "dark") mode = (mq && mq.matches) ? "dark" : "light";
  const apply = (m) => {
    document.documentElement.dataset.theme = m;
    document.querySelectorAll("[data-theme-toggle]").forEach((b) => { b.title = m === "dark" ? "切换到浅色主题" : "切换到深色主题"; b.setAttribute("aria-label", b.title); });
  };
  apply(mode);
  document.addEventListener("click", (event) => {
    const btn = event.target && event.target.closest ? event.target.closest("[data-theme-toggle]") : null;
    if (!btn) return;
    mode = mode === "dark" ? "light" : "dark";
    localStorage.setItem(KEY, mode);
    apply(mode);
  });
})();
// --- avatar fallback when the stored image file is missing ---
(() => {
  const fallback = (img) => {
    if (!img || img.dataset.fallbackDone) return;
    img.dataset.fallbackDone = "1";
    const user = img.dataset.username || "";
    const span = document.createElement("span");
    span.className = "avatar";
    span.textContent = user ? user.slice(0, 1).toUpperCase() : "?";
    img.replaceWith(span);
  };
  document.querySelectorAll("img.avatar-image").forEach((img) => {
    img.addEventListener("error", () => fallback(img));
    if (img.complete && img.naturalWidth === 0) fallback(img);
  });
})();

// --- rule dialog: show the admin-assigned port range for the selected node ---
(() => {
  const update = (select) => {
    const opt = select.options[select.selectedIndex];
    const scope = select.closest("form") || select.closest("dialog") || document;
    const hint = scope.querySelector("[data-port-range-hint]");
    if (!hint) return;
    const r = opt ? (opt.dataset.range || "") : "";
    hint.textContent = r ? "该节点管理员分配的可用端口范围：" + r : "该节点未分配端口范围（仅管理员可按默认范围填写）";
  };
  document.querySelectorAll('select[name="node_id"]').forEach((s) => {
    s.addEventListener("change", () => update(s));
    update(s);
  });
  document.querySelectorAll("[data-dialog-open]").forEach((b) => b.addEventListener("click", () => {
    window.setTimeout(() => { const dlg = b.closest("dialog") || document; document.querySelectorAll('select[name="node_id"]').forEach(update); }, 30);
  }));
})();

// --- available nodes page: live refresh from /api/nodes_live every second ---
(() => {
  const root = document.querySelector("[data-nodes-live-url]");
  if (!root) return;
  const fmtB = (v) => { let n = Number(v) || 0, u = ["B", "KB", "MB", "GB", "TB"], i = 0; while (n >= 1024 && i < 4) { n /= 1024; i += 1; } return (i === 0 ? n.toFixed(0) : n.toFixed(2)) + " " + u[i]; };
  const set = (el, text) => { if (el) el.textContent = text; };
  let busy = false;
  async function refresh() {
    if (busy) return;
    busy = true;
    try {
      const res = await fetch(root.dataset.nodesLiveUrl, { headers: { Accept: "application/json" } });
      if (!res.ok) return;
      const data = await res.json();
      let totalTp = 0, totalConn = 0, onlineLive = 0;
      Object.keys(data.nodes || {}).forEach((id) => {
        const n = data.nodes[id];
        const card = root.querySelector('[data-node-id="' + id + '"]');
        totalTp += Number(n.throughput) || 0;
        totalConn += Number(n.conn) || 0;
        if (n.online === true) onlineLive += 1;
        if (card) {
          const q = (k) => card.querySelector('[data-nf="' + k + '"]');
          set(q("conn"), String(n.conn));
          set(q("up"), fmtB(n.up) + "/s");
          set(q("down"), fmtB(n.down) + "/s");
          set(q("up_total"), "累计 " + fmtB(n.up_total));
          set(q("down_total"), "累计 " + fmtB(n.down_total));
          set(q("lat"), n.lat !== null && n.lat !== undefined ? Number(n.lat).toFixed(0) + " ms" : "");
          const pctCls = (v) => (v <= 50 ? "pc-blue" : (v <= 80 ? "pc-yellow" : "pc-red"));
          const cpuEl = q("cpu"), memEl = q("mem");
          if (n.cpu !== null && n.cpu !== undefined) { set(cpuEl, n.cpu + "%"); if (cpuEl) cpuEl.className = "resource-value " + pctCls(Number(n.cpu)); } else { set(cpuEl, "—"); }
          if (n.mem !== null && n.mem !== undefined) { set(memEl, n.mem + "%"); if (memEl) memEl.className = "resource-value " + pctCls(Number(n.mem)); } else { set(memEl, "—"); }
          set(q("load"), n.load || "—");
          const pc = card.querySelector('[data-nprog="cpu"]'); if (pc) { pc.value = Number(n.cpu) || 0; pc.className = "bar resource-progress " + pctCls(Number(n.cpu) || 0); }
          const pm = card.querySelector('[data-nprog="mem"]'); if (pm) { pm.value = Number(n.mem) || 0; pm.className = "bar resource-progress " + pctCls(Number(n.mem) || 0); }
          const chip = card.querySelector(".status-chip");
          if (chip) { chip.classList.toggle("offline", n.online === false); [...chip.childNodes].forEach((x) => { if (x.nodeType === 3) x.remove(); }); chip.appendChild(document.createTextNode(n.online === false ? "离线" : "在线")); }
        }
      });
      const sum = (k) => root.querySelector('[data-nsum="' + k + '"]');
      set(sum("throughput"), fmtB(totalTp) + "/s");
      set(sum("conn"), String(totalConn));
      const _on = root.querySelector("[data-avail-online]"); if (_on) _on.textContent = String(onlineLive);
      const _to = root.querySelector("[data-avail-total]"); if (_to) _to.textContent = String(root.querySelectorAll("[data-node-id]").length);
    } catch (e) {} finally { busy = false; }
  }
  refresh();
  window.setInterval(refresh, 1000);
})();

// --- admin overview: canvas charts with tooltips + live poll ---
(() => {
  const root = document.querySelector("[data-admin-live-url]");
  if (!root) return;
  const fmtB = (v) => { let n = Number(v) || 0, u = ["B", "KB", "MB", "GB", "TB"], i = 0; while (n >= 1024 && i < 4) { n /= 1024; i += 1; } return (i === 0 ? n.toFixed(0) : n.toFixed(2)) + " " + u[i]; };
  const parse = (name, def) => { try { return JSON.parse(root.dataset[name] || "null") || def; } catch (e) { return def; } };
  const trend = parse("adminTrend", []);
  let share = parse("adminShare", []);
  const prep = (cv) => { const dpr = window.devicePixelRatio || 1; const w = cv.clientWidth || 480, h = cv.clientHeight || 220; cv.width = w * dpr; cv.height = h * dpr; const ctx = cv.getContext("2d"); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, h); return { ctx, w, h }; };
  const tipFor = (cv) => {
    let tip = cv.parentElement.querySelector(".chart-tip");
    if (!tip) { tip = document.createElement("div"); tip.className = "chart-tip"; cv.parentElement.appendChild(tip); }
    return tip;
  };
  const bindTip = (cv) => {
    if (cv.dataset.tipBound) return; cv.dataset.tipBound = "1";
    const tip = tipFor(cv);
    cv.addEventListener("mousemove", (ev) => {
      const r = cv.getBoundingClientRect(); const x = ev.clientX - r.left, y = ev.clientY - r.top;
      const hit = (cv._bars || []).find((b) => x >= b.x0 && x <= b.x1 && y >= b.y0 && y <= b.y1);
      if (!hit) { tip.style.display = "none"; cv.style.cursor = "default"; return; }
      tip.textContent = hit.text; tip.style.display = "block"; cv.style.cursor = "pointer";
      const tw = tip.offsetWidth, th = tip.offsetHeight;
      tip.style.left = Math.min(Math.max(4, x + 12), r.width - tw - 4) + "px";
      tip.style.top = Math.max(4, y - th - 8) + "px";
    });
    cv.addEventListener("mouseleave", () => { tip.style.display = "none"; });
    cv.addEventListener("click", (ev) => {
      const r = cv.getBoundingClientRect(); const x = ev.clientX - r.left, y = ev.clientY - r.top;
      const hit = (cv._bars || []).find((b) => x >= b.x0 && x <= b.x1 && y >= b.y0 && y <= b.y1);
      if (!hit) return;
      tip.textContent = hit.text; tip.style.display = "block";
      tip.style.left = Math.min(Math.max(4, x + 12), r.width - tip.offsetWidth - 4) + "px";
      tip.style.top = Math.max(4, y - tip.offsetHeight - 8) + "px";
    });
  };
  const drawTrend = () => {
    const cv = document.getElementById("admin-trend-chart"); if (!cv || !cv.clientWidth) return;
    const { ctx, w, h } = prep(cv);
    cv._bars = [];
    const empty = cv.parentElement.querySelector(".chart-empty");
    if (!trend.some((p) => Number(p[1]) > 0)) { if (empty) empty.style.display = "block"; return; } if (empty) empty.style.display = "none";
    const max = Math.max(...trend.map((p) => Number(p[1]) || 0), 1);
    const padL = 56, padB = 22, padT = 10, padR = 8;
    const bw = (w - padL - padR) / Math.max(1, trend.length);
    ctx.strokeStyle = "#e5e6eb"; ctx.fillStyle = "#86909c"; ctx.font = "11px sans-serif"; ctx.textAlign = "left";
    for (let i = 0; i <= 3; i++) { const y = padT + (h - padT - padB) * i / 3; ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke(); ctx.fillText(fmtB(max * (3 - i) / 3), 2, y + 4); }
    trend.forEach((p, i) => {
      const v = Number(p[1]) || 0; const bh = (h - padT - padB) * v / max;
      const x0 = padL + i * bw, y0 = h - padB - bh;
      ctx.fillStyle = "#165dff"; ctx.fillRect(x0 + 2, y0, Math.max(2, bw - 4), bh);
      cv._bars.push({ x0: x0, x1: x0 + bw, y0: y0 - 4, y1: h - padB, text: String(p[0]) + " · " + fmtB(v) });
      if (i % 3 === 0) { ctx.fillStyle = "#86909c"; ctx.fillText(String(p[0]), x0, h - 6); }
    });
    bindTip(cv);
  };
  const drawShare = () => {
    const cv = document.getElementById("admin-share-chart"); if (!cv || !cv.clientWidth) return;
    const { ctx, w, h } = prep(cv);
    cv._bars = [];
    const empty = cv.parentElement.querySelector(".chart-empty");
    const all = share.filter((p) => Number(p[1]) > 0).sort((a, b) => Number(b[1]) - Number(a[1]));
    if (!all.length) { if (empty) empty.style.display = "block"; return; } if (empty) empty.style.display = "none";
    const totalBytes = all.reduce((sum, p) => sum + Number(p[1]), 0) || 1;
    let rows = all.map((p) => [String(p[0]), Number(p[1])]);
    if (rows.length > 8) {
      const top = rows.slice(0, 7);
      const rest = rows.slice(7).reduce((sum, p) => sum + p[1], 0);
      top.push(["其他用户", rest]);
      rows = top;
    }
    const max = Math.max(...rows.map((p) => p[1]), 1);
    const rowH = Math.min(30, (h - 10) / Math.max(1, rows.length));
    const labelW = 84, valueW = 96, barX = labelW + 6, barMax = Math.max(40, w - barX - valueW - 8);
    ctx.font = "12px sans-serif";
    rows.forEach((p, i) => {
      const y = 8 + i * rowH; const barW = barMax * (p[1] / max);
      ctx.fillStyle = "#165dff"; ctx.fillRect(barX, y + 4, Math.max(2, barW), rowH - 12);
      ctx.fillStyle = "#4e5969"; ctx.textAlign = "left"; ctx.fillText(String(p[0]).slice(0, 10), 4, y + rowH / 2 + 3);
      ctx.fillStyle = "#1d2129"; ctx.textAlign = "right"; ctx.fillText(fmtB(p[1]), w - 6, y + rowH / 2 + 3);
      ctx.textAlign = "left";
      cv._bars.push({ x0: 0, x1: w, y0: y, y1: y + rowH, text: String(p[0]) + " · 累计 " + fmtB(p[1]) + " · 占比 " + (p[1] / totalBytes * 100).toFixed(1) + "%" });
    });
    bindTip(cv);
  };
  const renderTopConn = (rows) => {
    const tbody = root.querySelector("[data-admin-top-conn]");
    if (!tbody) return;
    const items = Array.isArray(rows) ? rows : [];
    tbody.replaceChildren();
    if (!items.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6; td.className = "muted"; td.textContent = "暂无连接数据";
      tr.append(td); tbody.append(tr);
      return;
    }
    items.forEach((r) => {
      const tr = document.createElement("tr");
      [String(r.username || ""), String(r.note || "未备注"), String(r.listen_port), String(r.conn_tcp), String(r.conn_udp)].forEach((text) => {
        const td = document.createElement("td"); td.textContent = text; tr.append(td);
      });
      const totalTd = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = String((Number(r.conn_tcp) || 0) + (Number(r.conn_udp) || 0));
      totalTd.append(strong); tr.append(totalTd);
      tbody.append(tr);
    });
  };
  drawTrend(); drawShare();
  document.addEventListener("admin:tab", () => { drawTrend(); drawShare(); });
  window.addEventListener("resize", () => { drawTrend(); drawShare(); });
  let busy = false;
  window.setInterval(async () => {
    if (busy) return; busy = true;
    try {
      const res = await fetch(root.dataset.adminLiveUrl, { headers: { Accept: "application/json" } });
      if (res.ok) {
        const data = await res.json();
        const s = data.summary || {};
        Object.keys(s).forEach((k) => root.querySelectorAll('[data-asum="' + k + '"]').forEach((el) => { el.textContent = String(s[k]); }));
        Object.keys(data.users || {}).forEach((uid) => {
          const tr = root.querySelector('[data-admin-user="' + uid + '"]'); if (!tr) return;
          const u = data.users[uid];
          Object.keys(u).forEach((k) => {
            if (k === "max_rules") return;
            const el = tr.querySelector('[data-uf="' + k + '"]'); if (!el) return;
            if (k === "rules") el.textContent = u.max_rules ? (u.rules + " / " + u.max_rules) : String(u.rules);
            else el.textContent = String(u[k]);
          });
        });
        Object.keys(data.nodes || {}).forEach((nid) => {
          const tr = root.querySelector('[data-anode="' + nid + '"]'); if (!tr) return;
          const nd = data.nodes[nid];
          const on = tr.querySelector('[data-anf="online"]'); if (on) on.textContent = nd.online ? "在线" : "离线";
          const rc = tr.querySelector('[data-anf="rules"]'); if (rc) rc.textContent = String(nd.rules);
        });
        if (Array.isArray(data.share)) { share = data.share; drawShare(); }
        if (Array.isArray(data.top_conn)) renderTopConn(data.top_conn);
      }
    } catch (e) {} finally { busy = false; }
  }, 1000);
})();

// --- global: render every emoji (flags included) with the local twemoji set ---
(() => {
  const run = () => { if (!window.twemoji) return; try { window.twemoji.parse(document.body, { base: "/static/vendor/twemoji/assets/", folder: "svg", ext: ".svg" }); } catch (e) {} };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run); else run();
  window.addEventListener("load", run);
})();

// --- admin nodes: install / uninstall command tabs ---
(() => {
  const tabs = [...document.querySelectorAll("[data-cmd-tab]")];
  if (!tabs.length) return;
  tabs.forEach((t) => t.addEventListener("click", () => {
    tabs.forEach((x) => x.classList.toggle("active", x === t));
    document.querySelectorAll("[data-cmd-panel]").forEach((p) => { p.hidden = p.dataset.cmdPanel !== t.dataset.cmdTab; });
  }));
})();

// --- admin nodes: 10-minute install authorization countdown ---
(() => {
  const el = document.querySelector("[data-countdown]");
  if (!el) return;
  const end = Number(el.dataset.countdown) * 1000;
  if (!end) return;
  let timer = null;
  const tick = () => {
    const s = Math.floor((end - Date.now()) / 1000);
    if (s <= 0) {
      el.textContent = "安装授权已失效";
      el.className = "access-expiry exp-red";
      document.querySelectorAll('[data-cmd-panel="install"]').forEach((p) => { p.hidden = true; });
      const hint = document.querySelector("[data-expired-hint]");
      if (hint) hint.hidden = false;
      if (timer) clearInterval(timer);
      return;
    }
    const m = Math.floor(s / 60), ss = String(s % 60).padStart(2, "0");
    el.textContent = "有效期剩余 " + m + ":" + ss;
    el.className = "access-expiry " + (s <= 120 ? "exp-red" : (s <= 300 ? "exp-orange" : "exp-green"));
  };
  tick();
  if (el.textContent !== "安装授权已失效") timer = setInterval(tick, 1000);
})();

// --- admin nodes: delete confirmation gating (checkbox + full node name) ---
(() => {
  document.querySelectorAll("[data-confirm-form]").forEach((form) => {
    const chk = form.querySelector("[data-confirm-check]");
    const txt = form.querySelector("[data-confirm-name]");
    const btn = form.querySelector("[data-confirm-submit]");
    if (!chk || !txt || !btn) return;
    const expected = txt.dataset.expected || "";
    const sync = () => { btn.disabled = !(chk.checked && txt.value.trim() === expected.trim()); };
    chk.addEventListener("change", sync);
    txt.addEventListener("input", sync);
    sync();
  });
})();

// --- admin nodes page: live refresh of card metrics every second ---
(() => {
  const grid = document.querySelector("[data-admin-nodes-url]");
  if (!grid) return;
  const fmtB = (v) => { let n = Number(v) || 0, u = ["B", "KB", "MB", "GB", "TB"], i = 0; while (n >= 1024 && i < 4) { n /= 1024; i += 1; } return (i === 0 ? n.toFixed(0) : n.toFixed(2)) + " " + u[i]; };
  const pctCls = (v) => (v <= 50 ? "pc-blue" : (v <= 80 ? "pc-yellow" : "pc-red"));
  const connCls = (v) => (v <= 5000 ? "pc-blue" : (v <= 8000 ? "pc-yellow" : "pc-red"));
  const loadCls = (v) => (v <= 0.5 ? "lc-green" : (v <= 0.8 ? "lc-yellow" : "lc-red"));
  let busy = false;
  async function refresh() {
    if (busy) return; busy = true;
    try {
      const res = await fetch(grid.dataset.adminNodesUrl, { headers: { Accept: "application/json" } });
      if (!res.ok) return;
      const data = await res.json();
      Object.keys(data.nodes || {}).forEach((id) => {
        const card = grid.querySelector('[data-node-id="' + id + '"]'); if (!card) return;
        const n = data.nodes[id];
        const set = (k, t) => { const el = card.querySelector('[data-an="' + k + '"]'); if (el) el.textContent = t; };
        set("conn", String(n.conn));
        set("up", fmtB(n.up) + "/s"); set("down", fmtB(n.down) + "/s");
        set("up_total", "累计 " + fmtB(n.up_total));
        set("down_total", "累计 " + fmtB(n.down_total));
        const applyPct = (k, v) => { const el = card.querySelector('[data-an="' + k + '"]'); const pr = card.querySelector('[data-anprog="' + k + '"]'); if (v === null || v === undefined) { if (el) { el.textContent = "—"; el.className = "resource-value"; } if (pr) { pr.value = 0; pr.className = "bar resource-progress"; } return; } const cls = pctCls(Number(v)); if (el) { el.textContent = v + "%"; el.className = "resource-value " + cls; } if (pr) { pr.value = Number(v) || 0; pr.className = "bar resource-progress " + cls; } };
        applyPct("cpu", n.cpu); applyPct("mem", n.mem); applyPct("disk", n.disk);
        const applyConn = (k, v) => { const el = card.querySelector('[data-an="' + k + '"]'); const pr = card.querySelector('[data-anprog="' + k + '"]'); if (v === null || v === undefined) { if (el) { el.textContent = "—"; el.className = "resource-value"; } if (pr) { pr.value = 0; pr.className = "bar resource-progress"; } return; } const cls = connCls(Number(v)); if (el) { el.textContent = String(v); el.className = "resource-value " + cls; } if (pr) { pr.value = Math.min(Number(v) || 0, 10000); pr.className = "bar resource-progress " + cls; } };
        applyConn("tcp", n.tcp_conns); applyConn("udp", n.udp_conns);
        const le = card.querySelector('[data-an="load"]');
        if (le && n.load !== null && n.load !== undefined) { const lv = Number(n.load); le.textContent = String(n.load); le.className = "resource-value nc-load " + loadCls(isNaN(lv) ? 0 : lv); } else if (le) { le.textContent = "—"; le.className = "resource-value nc-load"; }
        const chip = card.querySelector(".status-chip");
        if (chip) {
          chip.classList.toggle("offline", n.online === false);
          [...chip.childNodes].forEach((node) => { if (node.nodeType === 3) node.remove(); });
          chip.appendChild(document.createTextNode(n.online === false ? "离线" : "在线"));
        }
        const dlg = document.getElementById("node-detail-" + id);
        if (dlg) {
          const sd = (k, t) => { const el = dlg.querySelector('[data-nd="' + k + '"]'); if (el) el.textContent = t; };
          sd("disk", (n.disk !== null && n.disk !== undefined) ? n.disk + "%" : "—");
          sd("uptime", (n.uptime !== null && n.uptime !== undefined) ? (Math.floor((Number(n.uptime) || 0) / 3600) + " 小时") : "—");
          sd("kernel", n.kernel || "—");
          sd("agent_version", n.agent_version || "—");
          sd("net_rx", (n.net_rx_bps !== null && n.net_rx_bps !== undefined) ? fmtB(n.net_rx_bps) + "/s" : "—");
          sd("net_tx", (n.net_tx_bps !== null && n.net_tx_bps !== undefined) ? fmtB(n.net_tx_bps) + "/s" : "—");
          sd("hostname", n.hostname || "—");
          sd("address", n.address || "—");
          sd("state_label", n.online === false ? "离线" : "在线");
          sd("last_seen", n.last_seen_short || "从未");
        }
      });
      const _ap = document.querySelector("[data-access-panel]");
      if (_ap && _ap.dataset.accessNode) {
        const _nd = (data.nodes || {})[_ap.dataset.accessNode];
        if (_nd && _nd.online) {
          _ap.querySelectorAll(".cmd-tabs, [data-cmd-panel], [data-countdown]").forEach((el) => { el.hidden = true; });
          const _cn = _ap.querySelector("[data-access-connected]");
          if (_cn) { const _nm = _cn.querySelector("[data-access-connected-name]"); if (_nm) _nm.textContent = _ap.dataset.accessNodeName || ""; _cn.hidden = false; }
          const _pill = _ap.querySelector(".access-status__pill");
          if (_pill) { _pill.className = "access-status__pill access-status__pill--ok"; _pill.innerHTML = "<i></i>节点已上线"; }
          const _st = _ap.querySelector(".access-status p"); if (_st) _st.textContent = "一键接入命令已自动关闭。";
        }
      }
    } catch (e) {} finally { busy = false; }
  }
  refresh();
  window.setInterval(refresh, 1000);
})();

// --- admin users page: live 本期流量 every second ---
(() => {
  const table = document.querySelector("[data-users-live-url]");
  if (!table) return;
  const fmtB = (v) => { let n = Number(v) || 0, u = ["B", "KB", "MB", "GB", "TB"], i = 0; while (n >= 1024 && i < 4) { n /= 1024; i += 1; } return (i === 0 ? n.toFixed(0) : n.toFixed(2)) + " " + u[i]; };
  let busy = false;
  async function refresh() {
    if (busy) return; busy = true;
    try {
      const res = await fetch(table.dataset.usersLiveUrl, { headers: { Accept: "application/json" } });
      if (!res.ok) return;
      const data = await res.json();
      Object.keys(data.users || {}).forEach((uid) => {
        const el = table.querySelector('[data-user-usage="' + uid + '"]'); if (!el) return;
        const bytes = data.users[uid].usage_bytes;
        el.textContent = bytes !== undefined && bytes !== null ? fmtB(bytes) : String(data.users[uid].usage || "");
      });
    } catch (e) {} finally { busy = false; }
  }
  refresh();
  window.setInterval(refresh, 1000);
})();

// --- topbar account dropdown ---
(() => {
  const menu = document.querySelector("[data-account-menu]");
  if (!menu) return;
  const btn = menu.querySelector("[data-account-toggle]");
  const dd = menu.querySelector(".account-dropdown");
  if (!btn || !dd) return;
  const close = () => { dd.hidden = true; btn.setAttribute("aria-expanded", "false"); };
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    const open = dd.hidden;
    dd.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
  });
  document.addEventListener("click", (e) => { if (!menu.contains(e.target)) close(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
})();

// --- node management: toggle between one-click install and uninstall views ---
(() => {
  const panel = document.querySelector("[data-access-panel]");
  const toggle = document.querySelector("[data-access-view-toggle]");
  if (!panel || !toggle) return;
  let view = "install";
  const applyView = (next) => {
    view = next === "uninstall" ? "uninstall" : "install";
    const uninstall = view === "uninstall";
    panel.querySelectorAll("[data-access-view]").forEach((el) => { el.hidden = el.dataset.accessView !== view; });
    panel.querySelectorAll("[data-access-ico]").forEach((el) => { el.hidden = el.dataset.accessIco !== view; });
    const title = panel.querySelector("[data-access-title]");
    if (title) title.textContent = uninstall ? "一键卸载命令" : "一键安装Agent";
    const settings = panel.querySelector("[data-access-settings]");
    if (settings) settings.hidden = uninstall;
    toggle.textContent = uninstall ? "切换至安装" : "切换至卸载";
    toggle.classList.toggle("is-uninstall", !uninstall);
    toggle.classList.toggle("is-install", uninstall);
  };
  applyView(view);
  toggle.addEventListener("click", () => applyView(view === "uninstall" ? "install" : "uninstall"));
})();

// --- node management: Agent update check & one-click update ---
(() => {
  const csrf = () => (document.querySelector('input[name="csrf_token"]') || {}).value || "";
  const timers = new Map();
  const setText = (dlg, name, text) => { const el = dlg.querySelector('[data-au-' + name + ']'); if (el) el.textContent = text; };
  const setHint = (dlg, text, cls) => { const el = dlg.querySelector("[data-au-hint]"); if (!el) return; el.textContent = text; el.className = "agent-update-hint" + (cls ? " " + cls : ""); };
  const render = (dlg, info) => {
    setText(dlg, "current", info.current || "未知");
    setText(dlg, "latest", info.latest || "");
    setText(dlg, "state", info.online ? "在线" : "离线");
    const confirm = dlg.querySelector("[data-au-confirm]");
    let status = "已是最新版本";
    if (info.updating) status = "更新中…";
    else if (info.update_available && info.online && info.remote_supported === false) status = "需重新安装升级";
    else if (info.update_available && info.online) status = "发现新版本";
    else if (info.update_available && !info.online) status = "节点离线";
    setText(dlg, "status", status);
    if (confirm) {
      confirm.hidden = !(info.update_available && info.online && !info.updating && info.remote_supported !== false);
      confirm.textContent = "确认更新到 " + (info.latest || "最新版本");
    }
    let hint = "", cls = "";
    if (info.updating) {
      if (info.elapsed > 35) { hint = "更新指令已下发 " + info.elapsed + " 秒，节点仍未上报新版本。请在节点上重新执行一键安装命令升级到最新版本。"; cls = "is-warn"; }
      else { hint = "已下发更新指令，节点正在自动下载安装脚本并重启 Agent，通常 5~30 秒完成。"; }
    } else if (!info.update_available) {
      hint = info.current && info.current !== "未知" ? "当前 Agent 已是最新版本，无需更新。" : "尚未获取到 Agent 版本，请确认节点已安装并上线。";
      cls = "is-ok";
    } else if (!info.online) {
      hint = "节点当前离线，无法下发远程更新。请使节点上线后重试，或在节点上重新执行一键安装命令。";
      cls = "is-error";
    } else if (info.remote_supported === false) {
      hint = "当前 Agent 版本过旧（" + info.current + "），不支持远程自动更新。请在节点上重新执行一键安装命令升级到 " + info.latest + "，之后即可使用面板一键更新。";
      cls = "is-warn";
    } else {
      hint = "发现新版本 " + info.latest + "（当前 " + info.current + "）。点击「确认更新」后节点将自动下载安装脚本并重启 Agent，期间规则转发可能短暂重连。";
    }
    setHint(dlg, hint, cls);
  };
  async function check(id, dlg, silent) {
    try {
      const res = await fetch(`/admin/nodes/${id}/agent-check`, { headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const info = await res.json();
      render(dlg, info);
      return info;
    } catch (e) {
      if (!silent) setHint(dlg, "检测失败，请检查网络后重试。", "is-error");
      return null;
    }
  }
  const stopPolling = (id) => { const t = timers.get(id); if (t) { clearInterval(t); timers.delete(id); } };
  function startPolling(id, dlg) {
    stopPolling(id);
    const started = Date.now();
    const timer = setInterval(async () => {
      const info = await check(id, dlg, true);
      if (!info) return;
      if (!info.update_available && info.online) {
        stopPolling(id);
        setHint(dlg, "Agent 已成功更新到 " + (info.latest || "最新版本") + "，节点已重新上线。", "is-ok");
        return;
      }
      if (Date.now() - started > 120000) {
        stopPolling(id);
        setHint(dlg, "更新超时：节点尚未上报最新版本。旧版 Agent（v1.0.1/v1.0.2）不支持远程自动更新，请在节点上重新执行一键安装命令升级到最新版本。", "is-error");
      }
    }, 1500);
    timers.set(id, timer);
  }
  document.querySelectorAll("[data-agent-update]").forEach((btn) => {
    const id = btn.dataset.agentUpdate;
    const dlg = document.getElementById("node-agent-update-" + id);
    if (!dlg) return;
    dlg.addEventListener("close", () => stopPolling(id));
    btn.addEventListener("click", () => {
      stopPolling(id);
      const confirm = dlg.querySelector("[data-au-confirm]");
      if (confirm) confirm.hidden = true;
      setText(dlg, "current", "—");
      setText(dlg, "state", "—");
      setText(dlg, "status", "正在检测…");
      setHint(dlg, "正在检测节点 Agent 版本...", "");
      check(id, dlg);
    });
    const recheck = dlg.querySelector("[data-au-recheck]");
    if (recheck) recheck.addEventListener("click", () => { stopPolling(id); setHint(dlg, "正在重新检测...", ""); check(id, dlg); });
    const confirmBtn = dlg.querySelector("[data-au-confirm]");
    if (confirmBtn) confirmBtn.addEventListener("click", async () => {
      confirmBtn.disabled = true;
      setHint(dlg, "正在下发 Agent 更新指令...", "");
      try {
        const res = await fetch(`/admin/nodes/${id}/agent-update`, { method: "POST", headers: { Accept: "application/json", "X-CSRF-Token": csrf() } });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || data.ok === false) {
          setHint(dlg, data.error || "更新指令下发失败，请稍后重试。", "is-error");
          if (res.status === 409) check(id, dlg, true);
        } else {
          setHint(dlg, data.message || "已下发 Agent 更新指令。", data.status === "completed" ? "is-ok" : "");
          const info = await check(id, dlg, true);
          if (info && info.update_available) startPolling(id, dlg);
        }
      } catch (e) {
        setHint(dlg, "更新指令下发失败，请检查网络后重试。", "is-error");
      } finally {
        confirmBtn.disabled = false;
      }
    });
  });
})();

// --- node management: custom node display order (drag + up/down, save/cancel) ---
(() => {
  const grid = document.querySelector(".admin-node-grid");
  const toggleBtn = document.querySelector("[data-node-sort-toggle]");
  const toolbar = document.querySelector("[data-node-sort-toolbar]");
  if (!grid || !toggleBtn || !toolbar) return;
  const saveBtn = toolbar.querySelector("[data-node-sort-save]");
  const cancelBtn = toolbar.querySelector("[data-node-sort-cancel]");
  const statusEl = toolbar.querySelector("[data-node-sort-status]");
  const cards = () => [...grid.querySelectorAll(":scope > .node-card")];
  const csrf = () => (document.querySelector('input[name="csrf_token"]') || {}).value || "";
  let sorting = false;
  let dragged = null;
  let initialOrder = [];
  const setStatus = (text, cls) => {
    if (!statusEl) return;
    statusEl.textContent = text || "";
    statusEl.className = "node-sort-status" + (cls ? " " + cls : "");
  };
  const updateIndices = () => {
    const list = cards();
    list.forEach((card, idx) => {
      const indexEl = card.querySelector("[data-node-sort-index]");
      if (indexEl) indexEl.textContent = String(idx + 1);
      const up = card.querySelector('[data-node-sort-move="-1"]');
      const down = card.querySelector('[data-node-sort-move="1"]');
      if (up) up.disabled = idx === 0;
      if (down) down.disabled = idx === list.length - 1;
    });
  };
  const setSorting = (on) => {
    sorting = on;
    grid.classList.toggle("is-sorting", on);
    toolbar.hidden = !on;
    toggleBtn.hidden = on;
    cards().forEach((card) => {
      const bar = card.querySelector("[data-node-sort-bar]");
      if (bar) bar.hidden = !on;
    });
    setStatus("");
    if (on) {
      initialOrder = cards().map((c) => c.dataset.nodeId || "");
      updateIndices();
    }
  };
  toggleBtn.addEventListener("click", () => setSorting(true));
  cancelBtn.addEventListener("click", () => {
    const map = new Map(cards().map((c) => [c.dataset.nodeId || "", c]));
    initialOrder.forEach((id) => { const card = map.get(id); if (card) grid.appendChild(card); });
    setSorting(false);
  });
  grid.addEventListener("click", (ev) => {
    if (!sorting) return;
    const btn = ev.target.closest("[data-node-sort-move]");
    if (!btn) return;
    const card = btn.closest(".node-card");
    const list = cards();
    const index = list.indexOf(card);
    if (index < 0) return;
    const delta = Number(btn.dataset.nodeSortMove) || 0;
    const targetIndex = index + delta;
    if (targetIndex < 0 || targetIndex >= list.length) return;
    if (delta < 0) grid.insertBefore(card, list[targetIndex]);
    else grid.insertBefore(card, list[targetIndex].nextSibling);
    updateIndices();
  });
  grid.addEventListener("dragstart", (ev) => {
    if (!sorting) return;
    const handle = ev.target.closest ? ev.target.closest(".node-sort-handle") : null;
    const card = ev.target.closest ? ev.target.closest(".node-card") : null;
    if (!handle || !card) {
      ev.preventDefault();
      return;
    }
    dragged = card;
    card.classList.add("is-dragging");
    try {
      ev.dataTransfer.effectAllowed = "move";
      ev.dataTransfer.setData("text/plain", card.dataset.nodeId || "");
    } catch (e) {}
  });
  grid.addEventListener("dragover", (ev) => {
    if (!sorting || !dragged) return;
    ev.preventDefault();
    const target = ev.target.closest ? ev.target.closest(".node-card") : null;
    if (!target || target === dragged) return;
    const rect = target.getBoundingClientRect();
    const before = ev.clientY < rect.top + rect.height / 2;
    if (before) grid.insertBefore(dragged, target);
    else grid.insertBefore(dragged, target.nextSibling);
    updateIndices();
  });
  grid.addEventListener("drop", (ev) => { if (sorting) ev.preventDefault(); });
  grid.addEventListener("dragend", () => {
    if (dragged) dragged.classList.remove("is-dragging");
    dragged = null;
  });
  saveBtn.addEventListener("click", async () => {
    const order = cards().map((c) => Number(c.dataset.nodeId)).filter((n) => Number.isFinite(n));
    saveBtn.disabled = true;
    cancelBtn.disabled = true;
    setStatus("正在保存排序...");
    try {
      const res = await fetch("/admin/nodes/reorder", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": csrf() },
        body: JSON.stringify({ order }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        setStatus((data && data.error) || "保存失败，请重试。", "is-error");
        return;
      }
      setStatus("顺序已保存，正在刷新...", "is-ok");
      window.location.reload();
    } catch (e) {
      setStatus("保存失败，请检查网络后重试。", "is-error");
    } finally {
      saveBtn.disabled = false;
      cancelBtn.disabled = false;
    }
  });
})();
