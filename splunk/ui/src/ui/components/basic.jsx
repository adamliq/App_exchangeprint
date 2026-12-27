// Small shared components: panels, tiles, badges, verdicts, risk bars, segmented controls,
// proportion bars, sparklines and the copy button.
import { copyText } from "../download.js";
import { DASH } from "../format.js";
import { conflictLabel, TYPE_LABEL, VERDICT_LABEL } from "../labels.js";

export const Card = ({ title, sub, actions, children, style, className = "" }) => (
  <section class={`ep-card ${className}`} style={style}>
    {(title || actions) && <div class="ep-card-head"><h2>{title}</h2>{actions && <div class="ep-row">{actions}</div>}</div>}
    {sub && <p class="sub">{sub}</p>}
    {children}
  </section>
);

export const Tile = ({ label, value, note, onClick }) => (
  <div class="ep-tile" onClick={onClick} role={onClick ? "button" : undefined} tabIndex={onClick ? 0 : undefined}
    onKeyDown={onClick ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onClick(); } } : undefined}>
    <div class="label">{label}</div><div class="value">{value}</div>{note && <div class="note">{note}</div>}
  </div>
);

const TYPE_COLOR = { OUTLIER: "var(--series-2)", CLUSTER: "var(--series-3)", PATTERN: "var(--series-4)", CAMPAIGN: "var(--series-1)" };
export const TypeBadge = ({ type }) => (
  <span class="ep-badge" title={TYPE_LABEL[type] || type}><span class="dot" style={{ background: TYPE_COLOR[type] || "var(--baseline-pt)" }} />{type}</span>
);
const TYPE_LETTER = { OUTLIER: "O", CLUSTER: "C", PATTERN: "P", CAMPAIGN: "K" };
/** Compact form for tables: one lettered chip per type (O, C, P, K), the full names in the title. */
export const TypeChips = ({ types }) => (types?.length
  ? <span class="ep-tchips" title={types.map((t) => TYPE_LABEL[t] || t).join(", ")} aria-label={types.map((t) => TYPE_LABEL[t] || t).join(", ")}>
    {types.map((t) => <span class="ep-tchip" key={t} style={{ "--c": TYPE_COLOR[t] || "var(--baseline-pt)" }} aria-hidden="true">{TYPE_LETTER[t] || t[0]}</span>)}</span>
  : <span class="ep-muted">normal</span>);
const VERDICT = {
  likely_malicious: { color: "var(--critical)", icon: "M8 1l7 13H1z M8 6v4 M8 11.5v.5" },
  suspicious: { color: "var(--serious)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M8 4.5v4.5 M8 11v.5" },
  benign: { color: "var(--good)", icon: "M8 1a7 7 0 100 14A7 7 0 008 1z M4.8 8.2l2.2 2.2 4.2-4.6" },
};
/** Status = icon + label + colour, never colour alone. */
export function Verdict({ verdict }) {
  if (!verdict) return <span class="ep-muted">{DASH}</span>;
  const v = VERDICT[verdict] || { color: "var(--text-secondary)", icon: "" };
  return (
    <span class="ep-verdict">
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke={v.color} stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={v.icon} /></svg>
      {VERDICT_LABEL[verdict] || verdict}
    </span>
  );
}

export function Risk({ score }) {
  if (score === null || score === undefined || score < 0) return <span class="ep-muted">{DASH}</span>;
  const c = score >= 7 ? "var(--critical)" : score >= 3 ? "var(--serious)" : "var(--good)";
  return <span class="ep-risk"><b style={{ minWidth: "18px", textAlign: "right" }}>{score}</b><span class="bar"><i style={{ width: `${Math.min(100, score * 10)}%`, background: c }} /></span></span>;
}

export const FamilyTag = ({ family }) => <span class={`ep-tag ${family || ""}`}>{family || "custom"}</span>;

export const Empty = ({ title, children }) => <div class="ep-empty"><h2>{title}</h2><div>{children}</div></div>;

export function Seg({ value, options, onChange, label }) {
  return <span class="ep-seg" role="group" aria-label={label}>{options.map(([v, text]) => (
    <button type="button" key={String(v)} aria-pressed={value === v ? "true" : "false"} onClick={() => onChange(v)}>{text}</button>))}</span>;
}

export function CopyButton({ text, label = "Copy", toast, disabled = false, title, ariaLabel }) {
  return <button class="ep-btn sm" type="button" disabled={disabled} title={title} aria-label={ariaLabel} onClick={async () => {
    const ok = await copyText(typeof text === "function" ? await text() : text);
    toast?.(ok ? "Copied to clipboard" : "Copy failed: select and copy by hand", ok ? "info" : "warn");
  }}>{label}</button>;
}

/** Inline SVG sparkline of a daily series ([[day, n], ...] or numbers). */
export function Sparkline({ values, width = 90, height = 18, color = "var(--series-1)", title }) {
  const v = (values || []).map((x) => (Array.isArray(x) ? Number(x[1]) || 0 : Number(x) || 0));
  if (!v.length) return <span class="ep-muted">{DASH}</span>;
  const max = Math.max(1, ...v);
  const step = v.length > 1 ? width / (v.length - 1) : 0;
  const pts = v.map((y, i) => `${(i * step).toFixed(1)},${(height - 1 - (y / max) * (height - 2)).toFixed(1)}`).join(" ");
  return (
    <svg class="ep-spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={title || "daily trend"}>
      {title && <title>{title}</title>}
      <polyline points={pts} fill="none" stroke={color} stroke-width="1.5" stroke-linejoin="round" />
      <circle cx={(v.length - 1) * step} cy={height - 1 - (v[v.length - 1] / max) * (height - 2)} r="2" fill={color} />
    </svg>
  );
}


/**
 * The small "investigate" action next to an entity id: opens the
 * Investigate view on it. In table rows it is a mouse shortcut (tabIndex -1: the row keeps the
 * single tab stop; the session panel's Investigate button is the keyboard path).
 */
export function InvestigateButton({ entity, onInvestigate, inRow = false }) {
  if (!onInvestigate || !entity) return null;
  return (
    <button class="ep-inv" type="button" title={`Investigate ${entity}`} aria-label={`Investigate ${entity}`} tabIndex={inRow ? -1 : undefined}
      data-testid="investigate" onClick={(e) => { e.stopPropagation(); onInvestigate(entity); }} onKeyDown={(e) => e.stopPropagation()}>
      <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="7" cy="7" r="4.6" /><path d="M10.5 10.5L14 14" /></svg>
    </button>
  );
}

/** An entity id in a table cell: the id (ellipsised, full text in the cell's tooltip) and the action. */
export const EntityCell = ({ entity, onInvestigate }) => (
  <span class="ep-ent"><span class="ep-mono id">{entity}</span><InvestigateButton entity={entity} onInvestigate={onInvestigate} inRow /></span>
);

/**
 * A one-row proportion bar with its legend in text: parts [{key, label, value, color, title}].
 * Identity is in the legend's words and counts, not colour alone; 2px surface gaps between parts.
 */
export function MixBar({ parts, label, unit = "" }) {
  const tot = parts.reduce((s, p) => s + (Number(p.value) || 0), 0);
  const pct = (v) => (tot ? `${((100 * v) / tot).toFixed(v && (100 * v) / tot < 1 ? 1 : 0)}%` : "0%");
  const summary = `${label}: ${parts.map((p) => `${p.label} ${Number(p.value || 0).toLocaleString("en-US")}${unit} (${pct(p.value || 0)})`).join(", ")}`;
  return (
    <div class="ep-mixwrap">
      <div class="ep-mix" role="img" aria-label={summary} title={summary}>
        {tot ? parts.filter((p) => p.value > 0).map((p) => <i key={p.key} style={{ flexGrow: p.value, background: p.color }} />) : <i class="none" style={{ flexGrow: 1 }} />}
      </div>
      <div class="ep-legend ep-mixlegend">{parts.map((p) => (
        <span class="k" key={p.key} title={p.title}><span class="sw sq" style={{ background: p.color }} />{p.label} <b>{Number(p.value || 0).toLocaleString("en-US")}{unit}</b> <span class="ep-muted">({pct(p.value || 0)})</span></span>))}
      </div>
    </div>
  );
}

/** Is the page in forced-colours mode (Windows high contrast)? Charts default to their table then. */
export const forcedColors = () => { try { return matchMedia("(forced-colors: active)").matches; } catch { return false; } };

/** The allow-list mark of a row: "listed" (muted) or "conflict" (never hidden). */
export function AllowBadge({ mark, conflicts }) {
  if (!mark) return null;
  return mark === "conflict"
    ? <span class="ep-tag ep-al conflict" data-testid="al-conflict" title={`On the allow-list, but shown because of: ${(conflicts || []).map(conflictLabel).join(", ")}`}><span aria-hidden="true">{"\u26a0"} </span>Allow-listed, conflict</span>
    : <span class="ep-tag ep-al" data-testid="al-badge" title="On the allow-list: left out of totals and ranked last. Scores are unchanged.">Allow-listed</span>;
}

/** Tags, or a dash when there are none. */
export const Tags = ({ items, label = String }) => (items?.length
  ? <span class="ep-ev">{items.map((x) => <span class="ep-tag" key={x}>{label(x)}</span>)}</span> : <span class="ep-muted">{DASH}</span>);

/** A select of counted values: options [[value, n], ...] */
export const FacetSelect = ({ label, any, value, options, onChange, name = String }) => (
  <select class="ep-input" aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}>
    <option value="">{any}</option>
    {options.map(([v, n]) => <option key={v} value={v}>{name(v)} ({n})</option>)}
    {value && !options.some(([v]) => v === value) && <option value={value}>{name(value)} (0)</option>}
  </select>);
