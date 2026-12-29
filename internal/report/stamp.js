// The mark of the Assay reports. An assay office strikes a grade into metal; here
// the metal is what the grade says it is, from gold for an A to lead for an F.
// The letters are drawn after Libre Caslon Text (OFL).

// For each grade: the light on the metal, its colour in the field of the mark,
// and the colour of the letter that stands in it.
export const METAL = {
  A: ["linear-gradient(104deg, #c4953a 0%, #e8c766 17%, #f8ebb6 31%, #e0b650 46%, #cc9c3c 60%, #f1d98c 79%, #bd8c33 100%)", "#74521a", "#fae6a6"],
  B: ["linear-gradient(104deg, #b3babe 0%, #dfe4e6 17%, #fafbfb 31%, #cfd5d8 46%, #b9c0c4 60%, #eef1f2 79%, #aab2b6 100%)", "#626b70", "#fbfcfc"],
  C: ["linear-gradient(104deg, #ab7447 0%, #cf9a69 17%, #ecc7a0 31%, #c58d5b 46%, #b17b4c 60%, #ddb086 79%, #a26d42 100%)", "#643b1c", "#f3cda8"],
  D: ["linear-gradient(104deg, #8b8986 0%, #a5a3a0 20%, #b9b7b4 34%, #9d9b98 50%, #8f8d8a 66%, #aba9a6 82%, #878582 100%)", "#454341", "#d6d4d1"],
  F: ["linear-gradient(104deg, #8d9497 0%, #999fa2 24%, #a5abad 38%, #969c9f 56%, #8b9295 74%, #9ca2a5 100%)", "#434a4d", "#ccd3d6"],
  "-": ["linear-gradient(104deg, #c3c8ca 0%, #d3d7d9 40%, #c6cbcd 100%)", "#9aa1a4", "#e3e7e9"],
};
const BRUSHED = `url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='900' height='320'%3E%3Cfilter id='m' x='0' y='0' width='100%25' height='100%25'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.0035 .8' numOctaves='3' seed='4' stitchTiles='stitch'/%3E%3CfeColorMatrix values='.8 0 0 0 .1 .8 0 0 0 .1 .8 0 0 0 .1 0 0 0 0 1'/%3E%3C/filter%3E%3Crect width='900' height='320' filter='url(%23m)'/%3E%3C/svg%3E")`;

// metal is the background of a plate for this grade.
export const metal = (grade) => BRUSHED + ", " + (METAL[grade] || METAL["-"])[0];

const SHAPE = "M20 2H80L98 20V80L80 98H20L2 80V20Z";
const LETTER = {
  A: "M18.7 80V77.2Q22.2 76.6 24 75.8Q25.9 75 26.9 73.5Q28 71.9 29.2 68.8L43.5 32.1L40 24.3L51.4 20L73.1 72.6Q73.8 74.3 74.7 75.2Q75.5 76.2 77 76.6Q78.6 77 81.3 77.2V80H50V77.2Q53.3 77.1 55.1 76.7Q57 76.3 57.4 75.1Q57.7 73.9 56.7 71.3L45.5 40.8H45.2L34.4 68.9Q33.5 71.7 33.8 73.3Q34 74.9 36 75.7Q38 76.6 42.1 77.2V80ZM34.1 63.1V58.8H58.6V63.1Z",
  B: "M24 80V77.1L30.6 75.4V24.5L24 22.8V20H50.3Q56.2 20 60.1 20.8Q64 21.5 66.6 23.2Q69.7 25.1 71.4 28.1Q73 31.1 73 34.5Q73 39.3 69.2 42.6Q65.5 45.8 58.5 47.1V47.4Q63.8 47.9 67.7 50.1Q71.6 52.4 73.8 55.9Q76 59.5 76 64.1Q76 67.7 74.5 70.8Q72.9 73.9 70.2 75.9Q67.2 78.1 63 79.1Q58.7 80 51.7 80ZM50 75.9Q55.8 75.9 58.6 72.8Q61.4 69.8 61.4 63.4Q61.4 56.6 57.8 53.3Q54.3 50.1 46.9 50.1H44V71.2Q44 74 45.3 74.9Q46.6 75.9 50 75.9ZM44 45.9H44.9Q46.3 45.9 47.3 45.9Q48.3 45.8 49 45.7Q53.7 45.2 56.2 42.4Q58.8 39.7 58.8 34.9Q58.8 32.1 57.9 30.1Q57.1 28.1 55.5 26.8Q53.8 25.4 51.3 24.8Q48.8 24.2 45.4 24.2H44Z",
  C: "M52.9 81Q43.8 81 36.9 77.1Q30 73.3 26.1 66.4Q22.2 59.5 22.2 50.4Q22.2 43.5 24.5 37.7Q26.8 32 30.9 27.8Q35 23.6 40.7 21.3Q46.3 19 53.1 19Q58.1 19 62.9 20.2Q67.8 21.5 71.7 23.8H72L75.4 19.8H77.8V39H74Q73.2 36.9 72.4 35.1Q71.5 33.3 70.5 31.9Q67.8 27.6 64 25.6Q60.3 23.6 55.4 23.6Q46.3 23.6 41.7 30.2Q37.1 36.7 37.1 49.6Q37.1 62.6 41.7 69.4Q46.3 76.2 55.1 76.2Q59.9 76.2 63.8 74.1Q67.7 72 70.3 68.2Q71.7 66.3 72.7 63.8Q73.7 61.3 74.2 58.4H77.8V80.2H74.8L71.7 75Q67.1 78.1 62.6 79.6Q58.1 81 52.9 81Z",
  D: "M19.2 80V77L25.9 75.5V24.3L19.2 22.8V20H40.5Q47.2 20 52.3 20.5Q57.4 21.1 61.3 22.3Q65.2 23.5 68.4 25.7Q74.1 29.4 77.5 35.7Q80.8 41.9 80.8 49.9Q80.8 58.1 77.3 64.9Q73.7 71.6 67.8 75.4Q63.9 77.9 59.3 78.9Q54.7 80 48.1 80ZM47.2 75.8Q51.8 75.8 55.1 74.5Q58.5 73.2 60.8 70.5Q63.4 67.5 64.6 62.3Q65.9 57.2 65.9 49.9Q65.9 42.8 64.6 37.9Q63.4 33.1 60.8 29.9Q58.5 27.1 54.8 25.7Q51.2 24.3 46.3 24.3H39.3V71.1Q39.3 73.5 41.1 74.7Q42.9 75.8 47.2 75.8Z",
  F: "M25.5 80V77.1L32.1 75.6V24.3L25.5 22.8V20H73.2L74.5 37.1H71.5Q70.5 34.1 69.2 30.8Q67.9 27.4 65.9 24.4H45.4V75.6L54.3 77.1V80ZM58.8 59.2Q58.1 54.8 56 50.3H44.4V46.2H56Q57.1 43.9 57.8 41.7Q58.5 39.5 58.8 37.4H61.9V59.2Z",
};

// stamp draws the mark into an <svg viewBox="0 0 100 100">: a letter that stands
// up out of a field struck into the metal. A small one is drawn flat.
export function stamp(into, grade, small) {
  const [, field, face] = METAL[grade] || METAL["-"], letter = LETTER[grade];
  const add = (to, tag, at) => {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const k in at) e.setAttribute(k, at[k]);
    to.append(e);
    return e;
  };
  into.replaceChildren();
  if (small) add(into, "path", { d: SHAPE, fill: field });
  else {
    const id = "field" + Math.random().toString(36).slice(2);
    add(add(into, "clipPath", { id }), "path", { d: SHAPE });
    add(into, "path", { d: SHAPE, fill: "none", stroke: "#fff", "stroke-opacity": .55, "stroke-width": 2, transform: "translate(1 1.3)" });
    const pit = add(into, "g", { "clip-path": `url(#${id})` });
    add(pit, "path", { d: SHAPE, fill: field });
    for (const [x, y, fill, how] of [[5, 6, "#000", .22], [2.6, 3.2, "#000", .34], [-1.2, -1.4, "#fff", .28]]) // the walls, with light from the top left
      add(pit, "path", { d: "M-30-30H130V130H-30Z" + SHAPE, "fill-rule": "evenodd", fill, "fill-opacity": how, transform: `translate(${x} ${y})` });
  }
  if (!letter) {
    add(into, "path", { d: "M32 50H68", stroke: face, "stroke-width": 7 });
    return;
  }
  if (!small) {
    add(into, "path", { d: letter, fill: "#000", "fill-opacity": .5, transform: "translate(1.5 1.9)" });
    add(into, "path", { d: letter, fill: "#fff", "fill-opacity": .9, transform: "translate(-.7 -.8)" });
  }
  add(into, "path", { d: letter, fill: face });
}
