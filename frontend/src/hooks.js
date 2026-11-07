import { useCallback, useEffect, useRef, useState } from "react";
import { cancelScan, getScanInfo, getScanStatus, startScan } from "./api.js";

// ---------- browser storage: small per-viewer conveniences only ----------
// (language, text size, which fix steps were ticked). The page works the same without it.

export function loadStored(key, fallback) {
  try {
    const value = localStorage.getItem(key);
    return value === null ? fallback : value;
  } catch {
    return fallback;
  }
}

export function saveStored(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Not important if the browser blocks storage.
  }
}

export function loadJson(key, fallback) {
  try {
    const value = JSON.parse(loadStored(key, "null"));
    return value && typeof value === "object" ? value : fallback;
  } catch {
    return fallback;
  }
}

// ---------- "Scan now": one live scan at a time, shared by the whole page ----------
// The scan runs on the server; closing a window never stops it. While it runs,
// the page asks for its progress every second.
export function useScanJob() {
  const [info, setInfo] = useState(null); // /api/scan/info: network, readiness, refusal
  const [job, setJob] = useState(null); // /api/scan/status: state, stage, percent, result
  const [error, setError] = useState(false);

  const refresh = useCallback(() => {
    setError(false);
    return getScanInfo()
      .then((data) => {
        setInfo(data);
        setJob(data.job);
      })
      .catch(() => setError(true));
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const running = job !== null && job.state === "running";
  useEffect(() => {
    if (!running) {
      return undefined;
    }
    const timer = setInterval(() => {
      getScanStatus()
        .then(setJob)
        .catch(() => {});
    }, 1000);
    return () => clearInterval(timer);
  }, [running]);

  // confirm=true is sent by api.startScan: it is the page's version of --confirm,
  // and it is only called after the user ticked "This is my own network".
  const start = useCallback(async () => {
    setError(false);
    try {
      setJob(await startScan());
    } catch {
      setError(true);
    }
  }, []);

  const stop = useCallback(async () => {
    try {
      setJob(await cancelScan());
    } catch {
      setError(true);
    }
  }, []);

  return { info, job, error, running, refresh, start, stop };
}

// ---------- the width of an element in pixels (charts draw 1 unit = 1 pixel, so text stays 16px) ----------
export function useElementWidth(fallback = 600) {
  const ref = useRef(null);
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const element = ref.current;
    if (!element || typeof ResizeObserver === "undefined") {
      return undefined;
    }
    const observer = new ResizeObserver(([entry]) => setWidth(Math.round(entry.contentRect.width)));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}

// ---------- a number that counts up to its value (the big score) ----------
function prefersReducedMotion() {
  return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

export function useCountUp(target, duration = 700) {
  const [value, setValue] = useState(() => (prefersReducedMotion() ? target : 0));
  const shown = useRef(prefersReducedMotion() ? target : 0);

  useEffect(() => {
    if (prefersReducedMotion()) {
      shown.current = target;
      setValue(target);
      return undefined;
    }
    const from = shown.current;
    const startTime = performance.now();
    let frame;
    function tick(now) {
      const progress = Math.min(1, (now - startTime) / duration);
      const eased = 1 - (1 - progress) ** 3;
      const next = Math.round(from + (target - from) * eased);
      shown.current = next;
      setValue(next);
      if (progress < 1) {
        frame = requestAnimationFrame(tick);
      }
    }
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, duration]);

  return value;
}
