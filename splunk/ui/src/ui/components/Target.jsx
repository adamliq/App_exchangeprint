// "Analyse one IP" (DESIGN.md 16): the banner over every tab while the open report covers only the
// mail of one address or range, the notes of the tabs about what such a run cannot say, and the button
// that opens the card on the Data tab. No absence in such a report is an all-clear, and it says so.
import { useContext } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { fmtNum, plural } from "../format.js";
import { notEvaluatedLabel, overstateLabel, partialLabel, withoutBaselineLabel } from "../labels.js";
import { analyseLabel, namesOf, spanNote, windowText } from "../model/target.js";

const list = (keys, label, sep = ", ") => keys.map(label).join(sep);

/** How much mail the address could not be looked for in: it has no source address. */
const blankText = (t) => (t.input.noIp !== null ? (t.input.noIp ? `${plural(t.input.noIp, "other row")} in the window ${t.input.noIp === 1 ? "has" : "have"} no source address and could not be matched. ` : "Every other row in the window has a source address. ")
  : "Mail recorded without a source address cannot be matched. How much of it the window holds is not known. ");

const UNUSABLE = "no readable time, a time far from all others, or no recipient";

export function TargetBanner({ run, back, onBack, onInvestigate }) {
  const t = run?.model.target;
  if (!t) return null;
  const a = t.against, old = a && a.before + a.within > 0;
  return (
    <div class="ep-banner target" role="status" data-testid="target-banner">
      <div>
        <div class="ep-target-line"><span><b>Only the mail from <span class="ep-mono ep-break">{t.name}</span></b> {"\u00b7"} {windowText(t.window)}{spanNote(t)} {"\u00b7"} {plural(t.messages, "message")} in {plural(t.sessions, "session")}</span>
          <span class="ep-row">{onInvestigate && <button class="ep-btn sm" type="button" onClick={onInvestigate}>Investigate it</button>}
            {back && <button class="ep-btn sm" type="button" data-testid="target-back" title={`Open ${back.label} again`} onClick={onBack}>Back to the full run</button>}</span></div>
        {t.without.length > 0 && <div class="ep-small" data-testid="target-without"><b>No message trace rows with this source address in {t.asked ? "the window" : "the input"}:</b> <span class="ep-mono ep-break">{namesOf(t.without)}</span>. Mail recorded without a source address cannot be found
          {t.unusable > 0 && `, and ${plural(t.unusable, "row")} of the analysed addresses could not be used (${UNUSABLE})`}.</div>}
        <div class="ep-small">An empty list here is not an all-clear. Not evaluated: {list(t.notEvaluated.filter((k) => k !== "learn"), notEvaluatedLabel)}.</div>
        {t.cold && <div class="ep-small" data-testid="target-cold"><b>No baseline:</b> nothing is compared with the past, so nothing here is called new or an outlier. Only a strong attack pattern, the threat list or a campaign flags a session.</div>}
        {old && <div class="ep-small" data-testid="target-against"><b>Overlaps the baseline:</b>{" "}
          {a.within > 0 && `${fmtNum(a.within)} of ${plural(t.rows, "row")} ${a.within === 1 ? "is" : "are"} from the time the baseline learned from. This mail can look known because it is compared with itself. `}
          {a.before > 0 && `${plural(a.before, "row")} ${a.before === 1 ? "is" : "are"} older than the baseline, where "not in the baseline" says little.`}</div>}
        <details class="ep-details ep-small"><summary>What this run covers and leaves out</summary>
          <p>The match is on the source address (FromIP): the last host that handed the mail to Exchange, perhaps a relay. {blankText(t)}
            {t.input.outside > 0 && `${plural(t.input.outside, "row")} outside the window ${t.input.outside === 1 ? "was" : "were"} left out. `}{t.input.unreadable > 0 && `${plural(t.input.unreadable, "record")} could not be read, so whose they are is not known. `}{t.unusable > 0 && `${plural(t.unusable, "row")} of the analysed addresses could not be used: ${UNUSABLE}.`}</p>
          {t.partial.length > 0 && <><b>Shown in part</b><ul class="ep-list">{t.partial.map((k) => <li key={k}>{partialLabel(k)}</li>)}</ul></>}
          {t.overstate.length > 0 && <><b>May look worse than it is</b><ul class="ep-list">{t.overstate.map((k) => <li key={k}>{overstateLabel(k)}</li>)}</ul></>}
          {t.cold && t.withoutBaseline.length > 0 && <p><b>Not compared without a baseline:</b> {list(t.withoutBaseline, withoutBaselineLabel)}.</p>}
          {t.networks.length > 0 && <p>Evaluated as whole networks: {t.networks.map((n) => n.replace(/^net:/, "")).join(", ")}.</p>}
          <p>Such a run never changes the baseline.</p></details>
      </div>
    </div>
  );
}

/** In place of a list or a figure that a run on one address does not make. */
export const NotEvaluated = ({ title = "Not evaluated", children }) => <div class="ep-empty" data-testid="not-evaluated"><h2>{title}</h2><div>{children}</div></div>;

/** What an empty list means: the words for a full run, or that this one covers one address only. */
export function NoneText({ children }) {
  const { model } = useContext(Ctx);
  return <p class="ep-muted">{children}{model.target ? " This covers only the mail from the analysed address, so it is not an all-clear." : ""}</p>;
}

/** Opens "Analyse one IP" with this address. target: targetOfSearch() */
export function AnalyseButton({ target, primary = false }) {
  const { analyseIp, model } = useContext(Ctx);
  if (!target?.text) return null;
  return <button class={`ep-btn ${primary ? "primary" : "sm"}`} type="button" data-testid="analyse-ip" onClick={() => analyseIp(target.text)}>{analyseLabel(target.text, model)}</button>;
}

export const lookupOf = (run) => namesOf(run.model.target.cidrs);
