// The engine, on a thread of its own so that the page never stands still.
importScripts("wasm_exec.js");

self.assayReady = () => postMessage({ ready: true });

onmessage = ({ data: { id, op, arg } }) => {
  const from = performance.now();
  const out = self.assay[op](JSON.stringify(arg));
  postMessage({ id, out, ms: performance.now() - from });
};

// engine fetches the program, packed where the browser can unpack it, and says
// how much of it has arrived.
async function engine() {
  const packed = typeof DecompressionStream === "function";
  let r = packed ? await fetch("assay.wasm.gz") : null;
  const zip = r !== null && r.ok;
  if (!zip) r = await fetch("assay.wasm");
  if (!r.ok) throw new Error("the engine is not there");
  const all = Number(r.headers.get("content-length")) || 0;
  let got = 0;
  const count = new TransformStream({
    transform(part, out) {
      got += part.length;
      postMessage({ got, all });
      out.enqueue(part);
    },
  });
  let bytes = r.body.pipeThrough(count);
  if (zip) bytes = bytes.pipeThrough(new DecompressionStream("gzip"));
  return new Response(bytes, { headers: { "content-type": "application/wasm" } });
}

(async () => {
  const go = new Go();
  const answer = await engine();
  const { instance } = WebAssembly.instantiateStreaming
    ? await WebAssembly.instantiateStreaming(answer, go.importObject)
    : await WebAssembly.instantiate(await answer.arrayBuffer(), go.importObject);
  await go.run(instance);
})().catch((e) => postMessage({ failed: String(e.message || e) }));
