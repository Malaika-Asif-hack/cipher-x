// Generates the dotted world map used by the animated hero scene on the
// classical page (`/`).  Output: three transparent SVG layers in static/
//   hero-map-base.svg   most of the land dots (steady)
//   hero-map-glow-a.svg a sparse set that fades in and out
//   hero-map-glow-b.svg another sparse set, out of phase with A
// All three share the viewBox 0 0 600 300, so they stack exactly.
//
// The map is decoration. Land comes from the public-domain Natural Earth data
// (npm "world-atlas"); nothing in it is measured traffic or live data.
//
// This is a build-time tool, not needed to run the application. To regenerate:
//   mkdir /tmp/hero && cd /tmp/hero && npm init -y
//   npm i world-atlas@2 topojson-client@3 d3-geo@3
//   cp <project>/scripts/build_hero_map.mjs . && node build_hero_map.mjs <project>/static
// It also prints the projected position of the decorative nodes so the SVG
// scene in templates/index.html can be kept in step.
import { feature } from "topojson-client";
import { geoContains, geoNaturalEarth1 } from "d3-geo";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const outDir = process.argv[2] || ".";
const W = 600;
const H = 300;
const STEP = 5.4; // spacing between dots, in SVG units

const topology = JSON.parse(
  readFileSync("node_modules/world-atlas/land-110m.json", "utf8"),
);
const land = feature(topology, topology.objects.land);

// Fit the projection to the part of the world we want (no Antarctica).
const projection = geoNaturalEarth1().fitExtent(
  [
    [4, 4],
    [W - 4, H - 4],
  ],
  {
    type: "MultiPoint",
    coordinates: [
      [-170, 80],
      [180, 80],
      [-170, -57],
      [180, -57],
      [0, 80],
      [0, -57],
    ],
  },
);

// Deterministic pseudo-random number so the output is reproducible.
function hash(i, j) {
  let h = (i * 374761393 + j * 668265263) >>> 0;
  h = ((h ^ (h >>> 13)) * 1274126177) >>> 0;
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
}

const layers = { base: [], a: [], b: [] };
let row = 0;
for (let y = 6; y < H - 4; y += STEP * 0.866, row++) {
  const shift = row % 2 ? STEP / 2 : 0;
  for (let x = 6 + shift; x < W - 4; x += STEP) {
    const ll = projection.invert([x, y]);
    if (!ll || ll[1] < -57 || ll[1] > 80 || ll[0] < -170) continue;
    if (!geoContains(land, ll)) continue;
    const r = hash(Math.round(x * 10), Math.round(y * 10));
    const key = r < 0.07 ? "a" : r < 0.14 ? "b" : "base";
    layers[key].push(`M${x.toFixed(1)} ${y.toFixed(1)}h0`);
  }
}

function svg(d, opacity, width) {
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" ` +
    `width="${W}" height="${H}"><path d="${d.join("")}" fill="none" ` +
    `stroke="#2fe79a" stroke-opacity="${opacity}" stroke-width="${width}" ` +
    `stroke-linecap="round"/></svg>\n`
  );
}

writeFileSync(join(outDir, "hero-map-base.svg"), svg(layers.base, 0.34, 2.2));
writeFileSync(join(outDir, "hero-map-glow-a.svg"), svg(layers.a, 0.95, 2.6));
writeFileSync(join(outDir, "hero-map-glow-b.svg"), svg(layers.b, 0.95, 2.6));
console.log(
  `dots: base ${layers.base.length}, a ${layers.a.length}, b ${layers.b.length}`,
);

// Decorative nodes (lon, lat). "isb" is the home node.
const nodes = {
  isb: [73.0, 33.7],
  dxb: [55.3, 25.2],
  lon: [-0.1, 51.5],
  nyc: [-74.0, 40.7],
  sfo: [-122.4, 37.8],
  gru: [-46.6, -23.5],
  los: [3.4, 6.5],
  jnb: [28.0, -26.2],
  sin: [103.8, 1.35],
  tyo: [139.7, 35.7],
  syd: [151.2, -33.9],
};
const pos = Object.fromEntries(
  Object.entries(nodes).map(([k, v]) => {
    const [px, py] = projection(v);
    return [k, [Number(px.toFixed(1)), Number(py.toFixed(1))]];
  }),
);
console.log("nodes", JSON.stringify(pos));

const links = [
  ["isb", "dxb"],
  ["isb", "lon"],
  ["isb", "sin"],
  ["isb", "tyo"],
  ["lon", "nyc"],
  ["nyc", "sfo"],
  ["nyc", "gru"],
  ["lon", "los"],
  ["los", "jnb"],
  ["sin", "syd"],
];
for (const [p, q] of links) {
  const [x1, y1] = pos[p];
  const [x2, y2] = pos[q];
  const dist = Math.hypot(x2 - x1, y2 - y1);
  const cx = (x1 + x2) / 2;
  const cy = (y1 + y2) / 2 - Math.min(70, dist * 0.32);
  console.log(
    `${p}-${q}: M${x1} ${y1}Q${cx.toFixed(1)} ${cy.toFixed(1)} ${x2} ${y2}`,
  );
}
