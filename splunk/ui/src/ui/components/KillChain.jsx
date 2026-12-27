// The mail kill chain of a campaign (DESIGN.md 8): seven stages as a stepper with the time from
// the first one and the basis. An attempt is outlined, an inferred stage is hatched; no stage is
// ever shown as confirmed, because message trace cannot confirm one.
import { STAGES, stageLabel, BASIS_NOTE, NOTE } from "../labels.js";
import { fmtOffset, fmtTime, fmtDur, epochOf } from "../format.js";

export function KillChain({ chain, onOpen }) {
  if (!chain?.stages?.length) return <p class="ep-muted ep-small">No kill chain: the sessions of this campaign show no ordered attack stages.</p>;
  const first = new Map();
  for (const s of chain.stages) if (!first.has(s.stage)) first.set(s.stage, s);
  const unseen = Array.isArray(chain.not_evaluated) ? chain.not_evaluated : [];       // only a run on one address has it
  const t0 = Math.min(...chain.stages.map((s) => epochOf(s.ts) ?? Infinity));
  return (
    <div>
      <div class="ep-row">
        <b data-testid="kc-full">{chain.full_chain ? "Full chain (inferred)" : unseen.length ? "Partial chain, as far as evaluated" : "Partial chain"}</b>
        <span class="ep-muted ep-small">{first.size} of {STAGES.length} stages in {fmtDur(chain.elapsed_s)}</span>
      </div>
      <div class="ep-stepper-box"><div class="ep-stepper" role="list" aria-label="Mail kill-chain stages">
        {STAGES.map((k, i) => {
          const s = first.get(k);
          return (
            <div key={k} role="listitem" class={`ep-stage ${s ? `seen basis-${s.basis}` : ""}`} title={s ? BASIS_NOTE[s.basis] : undefined}>
              <div class="n">{i + 1}. {stageLabel(k)}</div>
              <div class="t">{s ? fmtOffset(epochOf(s.ts) - t0) : unseen.includes(k) ? "not evaluated" : "not seen"}</div>
              {s && <div class="t ep-basis">{s.basis}</div>}
            </div>);
        })}
      </div></div>
      {chain.stages.map((s, i) => (
        <div class="ep-evidence" key={i}>
          <span class="ep-tag">{stageLabel(s.stage)}</span>
          <span class="ep-small ep-muted">{fmtTime(s.ts)}</span>
          <span>{s.what}{s.session_id && <><br /><button class="ep-link ep-mono ep-small" type="button" onClick={() => onOpen?.(s.session_id)}>{s.session_id}</button></>}</span>
        </div>))}
      {chain.missing?.length > 0 && <p class="ep-small"><b>Not seen:</b> {chain.missing.map(stageLabel).join(", ")}.</p>}
      {unseen.length > 0 && <p class="ep-small" data-testid="kc-unseen"><b>Not evaluated:</b> {unseen.map(stageLabel).join(", ")}. These stages show in what the mailboxes sent, which is not part of this run.</p>}
      <p class="ep-small ep-muted">{chain.caveat || NOTE.chain}</p>
    </div>
  );
}
