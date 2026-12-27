// A windowed table: fixed row height, only the visible rows (plus overscan) are in the DOM. Works
// the same for 10 rows or a million. One tab stop: arrows, Home, End and Page keys move the row.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";

/**
 * columns: [{key, label, width (px), num, render(row) → node, title(row) → string, sortable, grow, headTitle}]
 *   grow: the column takes the width the fixed columns leave free.
 * freeze: the first N columns stay in view while the table scrolls sideways.
 * height is the most the box takes; a short result shrinks it.
 */
export function VirtualTable({ columns, rows, rowKey = (r) => r.session_id, rowHeight = 30, height = 520, overscan = 10, onRowClick, selectedKey = null,
  sort = null, onSort = null, label = "table", freeze: wanted = 0, rowClass = null }) {
  const outer = useRef(null);
  const scroller = useRef(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [scrollLeft, setScrollLeft] = useState(0);
  const [avail, setAvail] = useState(0);
  const [active, setActive] = useState(0);            // the row that holds the tab stop
  const total = rows.length;

  useEffect(() => {
    if (scroller.current) scroller.current.scrollTop = 0;
    setScrollTop(0);
    setActive(0);
  }, [rows]);
  useEffect(() => {
    const el = outer.current;
    if (!el || typeof ResizeObserver === "undefined") return undefined;
    const measure = () => {
      const sc = scroller.current;
      setAvail(Math.max(0, el.clientWidth - 2 - (sc ? Math.max(0, sc.offsetWidth - sc.clientWidth - 2) : 0)));
    };
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    measure();
    return () => ro.disconnect();
  }, [total > 0]);

  const fixed = useMemo(() => columns.reduce((s, c) => s + (c.width || 120), 0), [columns]);
  const growers = columns.filter((c) => c.grow).length;
  const extra = growers && avail > fixed ? Math.floor((avail - fixed) / growers) : 0;
  const colW = (c) => (c.width || 120) + (c.grow ? extra : 0);
  const width = fixed + extra * growers;
  const lefts = [];
  for (let i = 0, x = 0; i < columns.length; i++) { lefts.push(x); x += colW(columns[i]); }
  // frozen columns would leave nothing to scroll in a narrow box
  const freeze = avail && (lefts[wanted] ?? 0) > avail * 0.6 ? 0 : wanted;
  const hbar = avail && width > avail + 1 ? 16 : 0;
  const boxH = Math.min(height, (Math.max(total, 2) + 1) * rowHeight + 2 + hbar);
  const vbar = scroller.current ? Math.max(0, scroller.current.offsetWidth - scroller.current.clientWidth - 2) : 0;
  const moreRight = scroller.current ? scrollLeft + scroller.current.clientWidth < scroller.current.scrollWidth - 2 : width > avail + 1 && avail > 0;
  const first = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const last = Math.min(total, first + Math.ceil(boxH / rowHeight) + 2 * overscan);

  const pending = useRef(null); // the row the focus is on its way to (it moves a frame after the key)
  const focusRow = (i) => {
    const el = scroller.current;
    if (!el || !total) return;
    i = Math.max(0, Math.min(total - 1, i));
    pending.current = i;
    setActive(i);
    const top = (i + 1) * rowHeight, view = el.clientHeight;
    if (top - rowHeight < el.scrollTop) el.scrollTop = Math.max(0, top - rowHeight);
    else if (top + rowHeight > el.scrollTop + view) el.scrollTop = top + rowHeight - view;
    setScrollTop(el.scrollTop);
    requestAnimationFrame(() => {
      if (pending.current !== i) return; // another key came first
      pending.current = null;
      el.querySelector(`.ep-vt-row[aria-rowindex="${i + 2}"]`)?.focus({ preventScroll: true });
    });
  };
  const onKeyDown = (e) => {
    if (!onRowClick || !e.target.classList?.contains("ep-vt-row")) return;
    const i = pending.current ?? Number(e.target.getAttribute("aria-rowindex")) - 2;
    const page = Math.max(1, Math.floor(scroller.current.clientHeight / rowHeight) - 1);
    const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: total - 1, PageDown: i + page, PageUp: i - page }[e.key];
    if (to !== undefined) { e.preventDefault(); focusRow(to); }
    else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onRowClick(rows[i]); }
  };

  const cellClass = (c, j) => `c${c.num ? " num" : ""}${j < freeze ? ` frz${j === freeze - 1 ? " last" : ""}` : ""}`;
  const cellStyle = (c, j) => (j < freeze ? { width: `${colW(c)}px`, left: `${lefts[j]}px` } : { width: `${colW(c)}px` });
  const titleOf = (c, r, v) => (c.title ? c.title(r) || undefined : typeof v === "string" || typeof v === "number" ? String(v) : typeof r[c.key] === "string" ? r[c.key] || undefined : undefined);
  const activeRow = Math.min(active, Math.max(0, total - 1));
  const items = [];
  for (let i = first; i < last; i++) {
    const r = rows[i], key = rowKey(r);
    items.push(
      <div class={`ep-vt-row${onRowClick ? "" : " static"} ${rowClass?.(r) || ""}`} role="row" key={key} aria-rowindex={i + 2} aria-selected={selectedKey !== null && key === selectedKey ? "true" : "false"}
        style={{ top: `${(i + 1) * rowHeight}px`, height: `${rowHeight}px`, width: `${width}px` }} tabIndex={onRowClick ? (i === activeRow ? 0 : -1) : undefined}
        onFocus={() => { if (i !== active) setActive(i); }} onClick={onRowClick ? () => { setActive(i); onRowClick(r); } : undefined}>
        {columns.map((c, j) => {
          const v = c.render ? c.render(r) : r[c.key];
          return <div class={cellClass(c, j)} role="gridcell" key={c.key} title={titleOf(c, r, v)} style={cellStyle(c, j)}>{v}</div>;
        })}
      </div>);
  }
  return (
    <div class="ep-vt-outer" ref={outer}>
      <div class="ep-vt" ref={scroller} role="grid" aria-label={label} aria-rowcount={total + 1} aria-colcount={columns.length} style={{ height: `${boxH}px` }}
        tabIndex={onRowClick ? undefined : 0} onKeyDown={onKeyDown}
        onScroll={(e) => { setScrollTop(e.currentTarget.scrollTop); setScrollLeft(e.currentTarget.scrollLeft); }}>
        <div style={{ height: `${(total + 1) * rowHeight}px`, width: `${width}px`, position: "relative" }}>
          <div class="ep-vt-head" role="row" aria-rowindex={1} style={{ height: `${rowHeight}px`, width: `${width}px` }}>
            {columns.map((c, j) => {
              const can = onSort && c.sortable !== false, on = sort?.key === c.key;
              const go = () => onSort({ key: c.key, dir: on && sort.dir === "desc" ? "asc" : "desc" });
              return (
                <div class={`${cellClass(c, j)}${can ? " sortable" : ""}`} role="columnheader" key={c.key} style={cellStyle(c, j)} title={c.headTitle || c.label}
                  aria-sort={!can ? undefined : on ? (sort.dir === "asc" ? "ascending" : "descending") : "none"} tabIndex={can ? 0 : undefined}
                  onClick={can ? go : undefined} onKeyDown={can ? (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } } : undefined}>
                  {c.label}{on ? (sort.dir === "asc" ? " \u25b2" : " \u25bc") : ""}
                </div>);
            })}
          </div>
          {items}
          {!total && <div class="ep-muted" style={{ position: "absolute", top: `${rowHeight + 8}px`, left: "12px" }}>No rows</div>}
        </div>
      </div>
      {moreRight && <div class="ep-vt-fade" aria-hidden="true" style={{ height: `${Math.min(boxH - 2 - hbar, (total + 1) * rowHeight)}px`, bottom: "auto", right: `${1 + vbar}px` }} />}
    </div>
  );
}
