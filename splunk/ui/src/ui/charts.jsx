// ECharts (tree-shaken, no toolbox) and the chart option builders. Colours come from the CSS
// custom properties on .ep-root, so light and dark swap in one place. Subjects and addresses are
// written by strangers: every text from data passes esc() before it reaches a tooltip.
import { useEffect, useRef } from "preact/hooks";
import * as echarts from "echarts/core";
import { BarChart, ScatterChart, HeatmapChart, GraphChart } from "echarts/charts";
import { GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, DataZoomComponent, VisualMapComponent } from "echarts/components";
import { LabelLayout } from "echarts/features";
import { CanvasRenderer } from "echarts/renderers";
import { bucketLabel, epochOf, fmtNum, fmtScore, fmtTime } from "./format.js";
import { directionLabel, kindLabel, sigLabel, stageLabel, statusLabel, STAGES, VERDICT_LABEL } from "./labels.js";

echarts.use([BarChart, ScatterChart, HeatmapChart, GraphChart, GridComponent, TooltipComponent, LegendComponent, MarkLineComponent, DataZoomComponent,
  VisualMapComponent, LabelLayout, CanvasRenderer]);

export function themeVars() {
  const el = document.querySelector(".ep-root") || document.body;
  const cs = getComputedStyle(el);
  const v = (n) => cs.getPropertyValue(n).trim();
  return { dark: el.getAttribute("data-theme") === "dark", surface: v("--surface-1"), text: v("--text-primary"), text2: v("--text-secondary"), grid: v("--grid"), axis: v("--axis"),
    s1: v("--series-1"), s2: v("--series-2"), s3: v("--series-3"), s4: v("--series-4"), base: v("--baseline-pt"),
    critical: v("--critical"), serious: v("--serious"), good: v("--good") };
}
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/** One ECharts instance. `option` replaces the whole option when it changes, so callers memoise it. */
export function Chart({ option, height = 280, onClick, label, onReady = null }) {
  const ref = useRef(null), inst = useRef(null), handlers = useRef({});
  handlers.current = { onClick, onReady };
  useEffect(() => {
    const c = echarts.init(ref.current, null, { renderer: "canvas" });
    inst.current = c;
    c.on("click", (p) => handlers.current.onClick?.(p));
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(ref.current);
    handlers.current.onReady?.(c);
    return () => { ro.disconnect(); inst.current = null; c.dispose(); };
  }, []);
  useEffect(() => { if (option) inst.current?.setOption(option, true); }, [option]);
  return <div ref={ref} style={{ height: `${height}px`, width: "100%" }} role="img" aria-label={label} />;
}

const axis = (t) => ({
  axisLine: { lineStyle: { color: t.axis } }, axisTick: { show: false }, axisLabel: { color: t.text2, fontSize: 11 }, splitLine: { lineStyle: { color: t.grid } },
  nameTextStyle: { color: t.text2, fontSize: 11 },
});
const tip = (t, extra) => ({ backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1, textStyle: { color: t.text, fontSize: 12 }, confine: true, ...extra });
const legend = (t, extra = {}) => ({ top: 0, right: 0, type: "scroll", textStyle: { color: t.text2 }, itemWidth: 10, itemHeight: 10, pageIconColor: t.text2, pageTextStyle: { color: t.text2 }, ...extra });
const zoom = (t, extra = {}) => [{ type: "inside", ...extra }, { type: "slider", height: 18, bottom: 8, borderColor: t.grid, backgroundColor: "transparent",
  fillerColor: t.dark ? "rgba(51,140,237,0.18)" : "rgba(37,125,224,0.12)", dataBackground: { lineStyle: { color: t.axis }, areaStyle: { color: t.grid } },
  selectedDataBackground: { lineStyle: { color: t.s1 }, areaStyle: { color: t.s1, opacity: 0.25 } }, handleStyle: { color: t.surface, borderColor: t.axis },
  moveHandleStyle: { color: t.axis }, textStyle: { color: t.text2 }, labelFormatter: (v) => fmtTime(v / 1000), ...extra }];
const timeLabels = { year: "{yyyy}", month: "{MMM}", day: "{MMM} {d}", hour: "{HH}:{mm}", minute: "{HH}:{mm}", second: "{HH}:{mm}:{ss}" };
const timeAxis = (t) => ({ type: "time", boundaryGap: ["2%", "2%"], ...axis(t), axisLabel: { ...axis(t).axisLabel, formatter: timeLabels, hideOverlap: true } });
const muted = (t, s) => `<span style="color:${t.text2}">${s}</span>`;
export const verdictColor = (t, v) => ({ likely_malicious: t.critical, suspicious: t.serious, benign: t.good }[v] || t.base);

/** The delivery outcomes and directions keep one colour each everywhere; grey is the rest. */
export const STATUS_ORDER = ["delivered", "quarantined", "spam", "failed"];
export const DIRECTION_ORDER = ["inbound", "internal", "outbound", "relay"];
const SERIES_VARS = ["--series-1", "--series-3", "--series-4", "--series-2"];
export const partColor = (order, key) => { const i = order.indexOf(key); return i < 0 ? "var(--baseline-pt)" : `var(${SERIES_VARS[i]})`; };
/** {key: n} as ordered parts, the keys outside `order` added up as "other". */
export function partsOf(counts, order, label) {
  const rest = Object.entries(counts || {}).filter(([k]) => !order.includes(k));
  const parts = order.map((k) => ({ key: k, label: label(k), value: counts?.[k] || 0, color: partColor(order, k) }));
  const other = rest.reduce((s, x) => s + x[1], 0);
  return other ? [...parts, { key: "_other", label: "Other", value: other, color: "var(--baseline-pt)", title: rest.map(([k, n]) => `${label(k)} ${fmtNum(n)}`).join(", ") }] : parts;
}

/** Nearest-neighbour similarity histogram, log count, with the two threshold lines. */
export function histogramOption({ hist, thresholds }) {
  const t = themeVars(), w = 1 / hist.length;
  const lines = [];
  if (Number.isFinite(thresholds.outlier)) lines.push({ name: `OUTLIER < ${thresholds.outlier}`, xAxis: thresholds.outlier, label: { distance: 4 } });
  if (Number.isFinite(thresholds.cluster)) lines.push({ name: `CLUSTER \u2265 ${thresholds.cluster}`, xAxis: thresholds.cluster, label: { distance: 20 } });
  return {
    animation: false, grid: { left: 48, right: 16, top: 56, bottom: 40 },
    tooltip: tip(t, { trigger: "item", formatter: (p) => `<b>${fmtNum(p.value[1])}</b> sessions<br/>${muted(t, `similarity ${(p.value[0] - w / 2).toFixed(3)}\u2013${(p.value[0] + w / 2).toFixed(3)}`)}` }),
    xAxis: { type: "value", min: 0, max: 1, name: "Nearest-neighbour similarity to the baseline", nameLocation: "middle", nameGap: 26, ...axis(t), splitLine: { show: false } },
    yAxis: { type: "log", logBase: 10, min: 0.5, startValue: 0.5, name: "sessions (log)", nameTextStyle: { color: t.text2, align: "left" }, minorTick: { show: false }, ...axis(t), axisLabel: { ...axis(t).axisLabel, formatter: (v) => (v < 1 ? "" : fmtNum(v)) } },
    series: [{ type: "bar", barWidth: "88%", data: hist.map((c, i) => [(i + 0.5) * w, c || null]), itemStyle: { color: t.s1, borderRadius: [3, 3, 0, 0] },
      markLine: { symbol: "none", silent: true, lineStyle: { color: t.text2, type: "solid", width: 1 }, data: lines,
        label: { color: t.text2, formatter: "{b}", fontSize: 11, position: "end", align: "right", padding: [0, 4, 0, 0] } } }],
  };
}

/** Session start against similarity, coloured by verdict. */
export function timelineOption({ points, thresholds }) {
  const t = themeVars();
  const name = { normal: "Normal", ...VERDICT_LABEL };
  const symbol = { normal: "circle", benign: "circle", suspicious: "rect", likely_malicious: "triangle" };
  return {
    animation: false, legend: legend(t), grid: { left: 48, right: 16, top: 34, bottom: 56 },
    tooltip: tip(t, { trigger: "item", formatter: (p) => `<b>${fmtScore(p.value[1])}</b> similarity<br/>${esc(points[p.value[2]].sid)}<br/>${muted(t, fmtTime(p.value[0] / 1000))}` }),
    xAxis: { ...timeAxis(t), splitLine: { show: false } }, yAxis: { type: "value", max: 1, scale: true, ...axis(t) }, dataZoom: zoom(t),
    series: Object.keys(name).map((k, s) => ({ name: name[k], type: "scatter", symbol: symbol[k], symbolSize: k === "normal" ? 4 : 9, large: points.length > 5000,
      itemStyle: { color: verdictColor(t, k), opacity: k === "normal" ? 0.6 : 1 }, data: points.flatMap((p, i) => (p.cls === k ? [[p.start * 1000, p.nn, i]] : [])),
      markLine: s || !Number.isFinite(thresholds.outlier) ? undefined : { symbol: "none", silent: true, lineStyle: { color: t.text2, width: 1, type: "solid" },
        label: { color: t.text2, fontSize: 11, formatter: "{b}", position: "insideEndTop" }, data: [{ name: `OUTLIER < ${thresholds.outlier}`, yAxis: thresholds.outlier }] } })),
  };
}

/** A phone or a narrow pane: axis labels must leave room for the marks. */
const narrow = () => { try { return matchMedia("(max-width: 760px)").matches; } catch { return false; } };

/** Horizontal bars, first item at the top: items [{label, value}] */
export function rankedBarsOption({ items, valueName }) {
  const t = themeVars();
  return {
    animation: false, grid: { left: 8, right: 40, top: 8, bottom: 8, containLabel: true },
    tooltip: tip(t, { trigger: "item", formatter: (p) => `<b>${fmtNum(p.value)}</b> ${esc(valueName)}<br/>${esc(p.name)}` }),
    xAxis: { type: "value", minInterval: 1, ...axis(t) },
    yAxis: { type: "category", inverse: true, data: items.map((r) => r.label), ...axis(t), axisLabel: { color: t.text2, fontSize: 11, width: narrow() ? 150 : 240, overflow: "truncate" } },
    series: [{ type: "bar", data: items.map((r) => ({ value: r.value, name: r.label })), barMaxWidth: 16, itemStyle: { color: t.s1, borderRadius: [0, 4, 4, 0] },
      label: { show: true, position: "right", color: t.text2, fontSize: 11 } }],
  };
}

const RAMP = ["#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"];
/** Entity by signal, one sequential hue. */
export function heatmapOption({ entities, kinds, cells }) {
  const t = themeVars(), labels = kinds.map(sigLabel), max = Math.max(1, ...cells.map((c) => c[2]));
  return {
    animation: false, grid: { left: 8, right: 16, top: 8, bottom: max > 1 ? 44 : 8, containLabel: true },
    tooltip: tip(t, { formatter: (p) => `<b>${fmtNum(p.value[2])}</b> session${p.value[2] === 1 ? "" : "s"}<br/>${esc(entities[p.value[1]])}<br/>${esc(labels[p.value[0]])}` }),
    xAxis: { type: "category", position: "top", data: labels, ...axis(t), axisLabel: { color: t.text2, fontSize: 11, rotate: narrow() ? 90 : 35, width: 150, overflow: "truncate", interval: 0 }, splitLine: { show: false } },
    yAxis: { type: "category", inverse: true, data: entities, ...axis(t), axisLabel: { color: t.text2, fontSize: 11, width: narrow() ? 110 : 190, overflow: "truncate", interval: 0 }, splitLine: { show: false } },
    visualMap: { show: max > 1, min: 0, max, calculable: false, orient: "horizontal", right: 16, bottom: 0, itemHeight: 100, itemWidth: 10, text: [`${max} sessions`, "0"],
      inRange: { color: max === 1 ? [t.s1, t.s1] : t.dark ? [...RAMP].reverse() : RAMP }, textStyle: { color: t.text2, fontSize: 11 } },
    series: [{ type: "heatmap", data: cells.map(([e, k, n]) => [k, e, n]), itemStyle: { borderColor: t.surface, borderWidth: 2, borderRadius: 3 } }],
  };
}

/** The run's series as bars per hour or day: by "status" or "direction" (stacked), or "flagged" sessions. */
export function seriesOption({ series, by }) {
  const t = themeVars(), n = series.buckets;
  const colors = [t.s1, t.s3, t.s4, t.s2];
  let sets;
  if (by === "flagged") sets = [{ name: "Flagged sessions", data: series.flagged || [], color: t.s2 }];
  else {
    const src = (by === "status" ? series.by_status : series.by_direction) || {}, order = by === "status" ? STATUS_ORDER : DIRECTION_ORDER;
    sets = order.filter((k) => src[k]).map((k) => ({ name: (by === "status" ? statusLabel : directionLabel)(k), data: src[k], color: colors[order.indexOf(k)] }));
    const rest = Object.keys(src).filter((k) => !order.includes(k));
    if (rest.length) sets.push({ name: "Other", data: Array.from({ length: n }, (_, i) => rest.reduce((s, k) => s + (src[k][i] || 0), 0)), color: t.base });
  }
  return bucketBars(series, sets, t);
}
/** Bars per bucket of the run for the sets [{name, data, color: a key of themeVars()}], stacked. */
export function bucketOption(series, sets) { const t = themeVars(); return bucketBars(series, sets.map((s) => ({ ...s, color: t[s.color] })), t); }
function bucketBars(series, sets, t) {
  const n = series.buckets;
  return {
    animation: false, legend: sets.length > 1 ? legend(t) : undefined, grid: { left: 8, right: 12, top: 30, bottom: 4, containLabel: true },
    tooltip: tip(t, { trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: t.grid, opacity: 0.4 } },
      formatter: (ps) => `${esc(bucketLabel(series.unit, series.t0, ps[0].dataIndex, true))} UTC<br/>${ps.map((p) => `${p.marker}${esc(p.seriesName)} <b>${fmtNum(p.value)}</b>`).join("<br/>")}` }),
    xAxis: { type: "category", data: Array.from({ length: n }, (_, i) => bucketLabel(series.unit, series.t0, i)), ...axis(t), axisLabel: { ...axis(t).axisLabel, hideOverlap: true } },
    yAxis: { type: "value", minInterval: 1, ...axis(t) },
    series: sets.map((s, i) => ({ type: "bar", stack: "all", name: s.name, data: s.data, barMaxWidth: 24, itemStyle: { color: s.color, borderColor: t.surface, borderWidth: sets.length > 1 ? 1 : 0,
      borderRadius: i === sets.length - 1 ? [3, 3, 0, 0] : 0 } })),
  };
}

/** One lane per campaign: sessions as dots sized by messages, kill-chain stages as numbered diamonds. */
export function campaignTimelineOption({ list, dots, stages, days }) {
  const t = themeVars(), max = Math.max(1, ...dots.map((d) => d.messages));
  const shown = list.map((c) => `${c.id}${c.new ? " (new)" : ""}`);
  return {
    animation: false, legend: legend(t), grid: { left: 8, right: 20, top: 34, bottom: 56, containLabel: true },
    tooltip: tip(t, { trigger: "item", formatter: (p) => {
      if (p.seriesName === "Earlier active days") return `${esc(list[p.value[1]].id)}: active on ${esc(days[p.value[2]].day)}`;
      if (p.seriesName === "Kill-chain stage") { const s = stages[p.value[2]]; return `<b>${esc(stageLabel(s.stage))}</b> (${esc(s.basis)})<br/>${esc(s.what)}<br/>${muted(t, fmtTime(s.ts))}`; }
      const d = dots[p.value[2]];
      return `${esc(d.sid)}<br/>${muted(t, `${fmtNum(d.messages)} messages \u00b7 ${fmtTime(d.ts)}`)}`;
    } }),
    xAxis: timeAxis(t), yAxis: { type: "category", data: shown, inverse: true, ...axis(t) }, dataZoom: zoom(t, { filterMode: "none", showDataShadow: false }),
    series: [
      { name: "Earlier active days", type: "scatter", symbol: "rect", symbolSize: [3, 14], itemStyle: { color: t.base }, data: days.flatMap((d, i) => (d.earlier ? [[epochOf(`${d.day}T12:00:00Z`) * 1000, d.lane, i]] : [])) },
      { name: "Sessions", type: "scatter", itemStyle: { color: t.s1, opacity: 0.75, borderColor: t.surface, borderWidth: 1 },
        data: dots.map((d, i) => ({ value: [d.ts * 1000, d.lane, i], symbolSize: 8 + 12 * Math.sqrt(d.messages / max) })) },
      { name: "Kill-chain stage", type: "scatter", symbol: "diamond", symbolSize: 20, z: 4, labelLayout: { hideOverlap: true }, itemStyle: { color: t.s2, borderColor: t.surface, borderWidth: 2 },
        label: { show: true, formatter: (p) => String(STAGES.indexOf(stages[p.value[2]].stage) + 1), color: "#fff", fontSize: 10, fontWeight: 700 },
        data: stages.map((s, i) => [epochOf(s.ts) * 1000, s.lane, i]) },
    ],
  };
}

export const NODE_SHAPE = { snd: "rect", dom: "roundRect", net: "triangle", ip: "triangle", rcp: "circle", campaign: "diamond", cluster: "pin" };
/** The sent-to graph at fixed positions pos [x0, y0, ...]; hovering a node dims the rest. */
export function graphOption({ graph, pos }) {
  const t = themeVars(), max = Math.max(1, ...graph.nodes.map((n) => n.weight));
  const most = Math.max(1, ...graph.edges.map((e) => e.n));
  return {
    animation: false,
    tooltip: tip(t, { formatter: (p) => {
      if (p.dataType === "edge") { const e = graph.edges[p.dataIndex]; return `${esc(e.src)} ${esc(e.kind)} ${esc(e.dst)}${e.kind === "sent to" ? `<br/>${muted(t, `${fmtNum(e.n)} messages in the listed edges`)}` : ""}`; }
      const n = graph.nodes[p.dataIndex];
      return `<b>${esc(n.label)}</b><br/>${muted(t, esc(kindLabel(n.kind)))}${n.verdict ? `<br/>${esc(VERDICT_LABEL[n.verdict] || n.verdict)}, risk ${esc(n.risk)}` : ""}`;
    } }),
    series: [{ type: "graph", layout: "none", roam: true, scaleLimit: { min: 0.4, max: 12 }, left: 40, right: 40, top: 30, bottom: 30, preserveAspect: "contain",
      emphasis: { focus: "adjacency", label: { show: true } }, blur: { itemStyle: { opacity: 0.15 }, lineStyle: { opacity: 0.05 } },
      labelLayout: { hideOverlap: true }, edgeSymbol: ["none", "arrow"], edgeSymbolSize: 5,
      data: graph.nodes.map((n, i) => ({ id: n.id, name: n.id, x: pos[2 * i], y: pos[2 * i + 1], symbol: NODE_SHAPE[n.kind] || "circle", symbolSize: 8 + 18 * Math.sqrt(n.weight / max),
        itemStyle: { color: n.verdict ? verdictColor(t, n.verdict) : n.kind === "campaign" || n.kind === "cluster" ? t.s4 : n.kind === "rcp" ? t.base : t.s1, borderColor: t.surface, borderWidth: 1.5 },
        label: { show: n.risk >= 7 || n.kind === "campaign" || i < 12, position: "right", formatter: () => n.label.slice(0, 40), color: t.text, fontSize: 11, textBorderColor: t.surface, textBorderWidth: 3 } })),
      links: graph.edges.map((e) => ({ source: e.src, target: e.dst, lineStyle: { color: t.axis, width: e.kind === "sent to" ? 1 + 2 * Math.sqrt(e.n / most) : 1, type: e.kind === "sent to" ? "solid" : "dotted", opacity: 0.8 } })),
    }],
  };
}
