// Runs a pattern in this browser on longer and longer text. The page stops this
// thread when one run takes too long, which is what a server cannot do.
onmessage = ({ data: { pattern, flags, prefix, pump, suffix, doubles } }) => {
  const re = new RegExp(pattern, flags.replace(/[gy]/g, ""));
  for (let n = doubles ? 3 : 32; ; n = doubles ? n + 1 : n * 2) {
    const text = prefix + pump.repeat(n) + suffix;
    if (text.length > (doubles ? 120 : 4e6)) break;
    postMessage({ length: text.length });
    const from = performance.now();
    re.test(text);
    postMessage({ length: text.length, ms: performance.now() - from });
  }
  postMessage({ over: true });
};
