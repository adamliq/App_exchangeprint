// The marks of section 17 of DESIGN.md, apart from the other cross-session marks. A report can come
// from a file, so a mark without the lists and numbers that the page reads is left out.
const LISTS = { varied: ["linked_by", "samples"], adapted: ["linked_by", "changed", "rounds"] };
const COUNTS = { varied: ["wordings", "messages", "compared", "themed"], adapted: ["blocked_before", "delivered_after", "messages", "compared", "themed"] };
const usable = (name, m) => !!m && typeof m === "object" && LISTS[name].every((k) => Array.isArray(m[k])) && COUNTS[name].every((k) => Number.isFinite(m[k]))
  && (m.rounds ?? []).every((r) => r && typeof r === "object" && Array.isArray(r.changed));

/** {varied, adapted, others}: `others` are the marks that the panel lists as they are */
export function splitWordingMarks(marks) {
  const { varied, adapted, ...others } = marks || {};
  return { varied: usable("varied", varied) ? varied : null, adapted: usable("adapted", adapted) ? adapted : null, others };
}
