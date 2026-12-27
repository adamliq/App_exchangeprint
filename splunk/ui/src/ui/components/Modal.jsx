// A modal dialog: focus trap, Escape closes, focus goes back to the control that opened it.
import { useLayoutEffect, useRef } from "preact/hooks";

const FOCUSABLE = "a[href],button,input,select,textarea,summary,[tabindex]";
const focusables = (el) => [...(el?.querySelectorAll(FOCUSABLE) || [])].filter((x) => !x.disabled && x.tabIndex >= 0 && x.getClientRects().length > 0);

export function Modal({ title, onClose, children, testid = "dialog", wide = false }) {
  const box = useRef(null);
  const close = useRef(onClose);
  close.current = onClose;
  useLayoutEffect(() => { // before the next key press can reach the page behind
    const opener = document.activeElement;
    (focusables(box.current).find((x) => !x.classList.contains("x")) || box.current)?.focus();
    const onKey = (e) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close.current(); return; }
      if (e.key !== "Tab") return;
      const list = focusables(box.current);
      const i = list.indexOf(document.activeElement);
      if (e.shiftKey ? i <= 0 : i === -1 || i === list.length - 1) { e.preventDefault(); list[e.shiftKey ? list.length - 1 : 0]?.focus(); }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      const back = opener instanceof HTMLElement && opener !== document.body && opener.isConnected && !opener.disabled ? opener : document.getElementById("ep-panel");
      back?.focus({ preventScroll: true });
    };
  }, []);
  return (
    <div class="ep-modal-wrap">
      <div class="ep-backdrop" aria-hidden="true" onClick={() => onClose()} />
      <div class={`ep-modal${wide ? " wide" : ""}`} role="dialog" aria-modal="true" aria-labelledby={`${testid}-title`} ref={box} tabIndex={-1} data-testid={testid}>
        <div class="ep-card-head"><h2 id={`${testid}-title`}>{title}</h2>
          <button class="ep-iconbtn x" type="button" aria-label="Close" onClick={() => onClose()}>{"\u2715"}</button></div>
        {children}
      </div>
    </div>
  );
}
