// Model plumbing: System 1 (Laya, ONNX Runtime Web), System 2 (WebLLM in a worker), and recorded answers so the
// page can replay real model output before anything is downloaded.
import { loadLaya, fetchManifest, modelBase, hasWebGPU } from "./model.js";

export const S2_MODELS = {
  "Qwen2.5-1.5B-Instruct-q4f32_1-MLC": "Qwen2.5 1.5B Instruct (~1.6 GB)",
  "Qwen2.5-0.5B-Instruct-q4f32_1-MLC": "Qwen2.5 0.5B Instruct (~0.6 GB)",
  "Llama-3.2-1B-Instruct-q4f32_1-MLC": "Llama 3.2 1B Instruct (~1.1 GB)",
};
export const DEFAULT_S2 = "Qwen2.5-1.5B-Instruct-q4f32_1-MLC";

export const M = { laya: null, info: null, s2: null, recorded: { laya: {}, s2: {} }, fresh: { laya: {}, s2: {} }, listeners: [] };
export const onChange = (fn) => M.listeners.push(fn);
const changed = () => M.listeners.forEach((f) => f());

import { hashKey, layaKey, s2Key } from "./keys.js";
export { hashKey, layaKey, s2Key };

export async function loadRecorded(url = "./recorded.json") {
  try { const r = await fetch(url); if (r.ok) { const j = await r.json(); M.recorded = { laya: j.laya || {}, s2: j.s2 || {}, meta: j.meta || {} }; } } catch { /* none */ }
  changed();
  return M.recorded;
}

/** The model functions the engine calls. Live models when loaded, recorded answers otherwise. */
export function models({ s2Model = DEFAULT_S2, allowRecordedS2 = true } = {}) {
  return {
    laya: async (state, questions) => {
      const key = layaKey(state, questions);
      if (M.laya) {
        // the model is deterministic, so a state it has already answered is answered again from memory
        const seen = M.fresh.laya[key];
        if (seen) return { ...seen, live: true };
        const r = await M.laya.systemOne(state, questions);
        M.fresh.laya[key] = { answers: r.answers, latency_ms: Math.round(r.latency_ms) };
        return { answers: r.answers, latency_ms: r.latency_ms, live: true };
      }
      const rec = M.recorded.laya[key];
      return rec ? { ...rec, recorded: true } : null;
    },
    s2: (M.s2 || allowRecordedS2) ? async (system, prompt) => {
      const model = M.s2?.model || s2Model;
      const key = s2Key(model, prompt);
      if (M.s2) {
        const seen = M.fresh.s2[key];
        if (seen) return { ...seen, live: true };
        const r = await M.s2.complete(system, prompt);
        M.fresh.s2[key] = { text: r.text, latency_ms: Math.round(r.latency_ms), model };
        return { ...r, model };
      }
      const rec = M.recorded.s2[key];
      return rec ? { ...rec, recorded: true } : null;
    } : null,
  };
}

export async function manifest() { return fetchManifest(modelBase()); }

export async function startLaya({ variant, backend, onStatus, onProgress }) {
  const r = await loadLaya({ variant, backend, onStatus, onProgress });
  M.laya = r.laya; M.info = { ...r.info, backend: r.backend };
  changed();
  return M.info;
}

export async function startS2({ model = DEFAULT_S2, onProgress = () => {} } = {}) {
  if (!(await hasWebGPU())) throw new Error("WebGPU is not available in this browser, so System 2 cannot run here. Held decisions go to the analyst.");
  const webllm = await import("./vendor/web-llm.mjs");
  const t0 = performance.now();
  const worker = new Worker(new URL("./s2-worker.js", import.meta.url), { type: "module" });
  const engine = await webllm.CreateWebWorkerMLCEngine(worker, model, { initProgressCallback: (r) => onProgress(r.progress ?? null, r.text || "") });
  let busy = Promise.resolve();
  const serial = (fn) => { const p = busy.then(fn); busy = p.catch(() => {}); return p; };
  M.s2 = {
    model, loadMs: performance.now() - t0,
    complete: (system, prompt) => serial(async () => {
      const t = performance.now();
      const reply = await engine.chat.completions.create({ temperature: 0, max_tokens: 160, messages: [{ role: "system", content: system }, { role: "user", content: prompt }] });
      return { text: reply.choices[0].message.content || "", latency_ms: performance.now() - t };
    }),
    unload: () => engine.unload(),
  };
  changed();
  return M.s2;
}

/** Recorded answers collected this session merged with the shipped ones (for re-recording recorded.json). */
export function exportRecorded() {
  return { meta: { model: M.info?.model, variant: M.info?.variant, s2: M.s2?.model, recordedAt: new Date().toISOString().slice(0, 10) }, laya: { ...M.recorded.laya, ...M.fresh.laya }, s2: { ...M.recorded.s2, ...M.fresh.s2 } };
}

export { hasWebGPU, modelBase };
