// Graph layout for the Graph view: seeded starts, ForceAtlas2, then noverlap, with fixed iteration
// counts, so the same graph always gets the same picture.
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import noverlap from "graphology-layout-noverlap";

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * ForceAtlas2 then noverlap for a graph given as columns (src/dst node indices).
 * size: optional node sizes for noverlap. Returns Float32Array [x0, y0, x1, y1, ...].
 */
export function layoutGraph({ n, src, dst, size = null, iterations = null, seed = 11 }) {
  const g = new Graph({ type: "undirected", multi: false });
  const rnd = mulberry32(seed);
  for (let i = 0; i < n; i++) {
    const a = 2 * Math.PI * rnd(), r = Math.sqrt(rnd()) * Math.sqrt(n) * 10;
    g.addNode(i, { x: r * Math.cos(a), y: r * Math.sin(a), size: size ? size[i] : 4 });
  }
  for (let e = 0; e < src.length; e++) {
    const a = src[e], b = dst[e];
    if (a !== b && !g.hasEdge(a, b)) g.addEdge(a, b);
  }
  if (n > 1 && g.size) {
    const settings = forceAtlas2.inferSettings(g);
    settings.barnesHutOptimize = n > 1500;
    forceAtlas2.assign(g, { iterations: iterations ?? (n > 5000 ? 100 : n > 1000 ? 200 : 400), settings });
    noverlap.assign(g, { maxIterations: 60, settings: { margin: 1, ratio: 1.2 } });
  }
  const pos = new Float32Array(2 * n);
  for (let i = 0; i < n; i++) { const a = g.getNodeAttributes(i); pos[2 * i] = a.x; pos[2 * i + 1] = a.y; }
  return pos;
}

