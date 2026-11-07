// Small building blocks shared by every step.
import { useEffect, useRef, useState } from "react";
import {
  Cctv, Check, ChevronDown, CircleAlert, CircleHelp, Copy, HardDrive, Info, Laptop, Lightbulb, LoaderCircle,
  Monitor, Printer, Router, Server, Siren, Smartphone, TriangleAlert, Tv,
} from "lucide-react";
import { deviceTypeKey } from "./format.js";

// ---------- severity: colour + icon + words, never colour alone (NFR-08) ----------
export const SEVERITY_STYLE = {
  high: { bg: "bg-coral", Icon: Siren },
  medium: { bg: "bg-sun", Icon: TriangleAlert },
  low: { bg: "bg-lowrisk", Icon: CircleAlert },
  info: { bg: "bg-zinc-200", Icon: Info },
};

export function SeverityChip({ severity, t, children, className = "" }) {
  const style = SEVERITY_STYLE[severity] || SEVERITY_STYLE.info;
  const Icon = style.Icon;
  return (
    <span className={`chip ${style.bg} ${className}`}>
      <Icon className="h-5 w-5 shrink-0" aria-hidden="true" />
      <span>
        {t.severity[severity] || severity}
        {children}
      </span>
    </span>
  );
}

// A small square with the severity icon, for lists (the label is next to it or read out).
export function SeverityMark({ severity, t, className = "" }) {
  const style = SEVERITY_STYLE[severity] || SEVERITY_STYLE.info;
  const Icon = style.Icon;
  return (
    <span
      className={`grid h-7 w-7 shrink-0 place-items-center rounded-lg border-2 border-black ${style.bg} ${className}`}
      title={t.severity[severity]}
    >
      <Icon className="h-4 w-4" aria-hidden="true" />
      <span className="sr-only">{t.severity[severity]}</span>
    </span>
  );
}

// ---------- one icon per device type (FR-03 guess) ----------
const DEVICE_ICONS = {
  router: Router,
  camera: Cctv,
  printer: Printer,
  tv: Tv,
  smart_home: Lightbulb,
  nas: HardDrive,
  windows_pc: Monitor,
  computer: Laptop,
  server: Server,
  phone: Smartphone,
  unknown: CircleHelp,
};

export function DeviceIcon({ device, className = "h-7 w-7" }) {
  const Icon = DEVICE_ICONS[deviceTypeKey(device)] || CircleHelp;
  return <Icon className={className} aria-hidden="true" />;
}

// ---------- open / close sections ----------
export function Disclosure({ summary, children, className = "", summaryClassName = "", defaultOpen = false }) {
  return (
    <details className={className} open={defaultOpen || undefined}>
      <summary className={`flex items-center gap-1 font-bold underline decoration-2 underline-offset-4 ${summaryClassName}`}>
        {summary}
        <ChevronDown className="chev h-5 w-5 shrink-0 transition-transform" aria-hidden="true" />
      </summary>
      {children}
    </details>
  );
}

// ---------- modal window or side drawer, on the browser's own <dialog> ----------
// The browser keeps keyboard focus inside and closes it with Esc. A click on the dark
// background closes it too.
export function Dialog({ open, onClose, labelledBy, variant = "modal", wide = false, children }) {
  const ref = useRef(null);

  useEffect(() => {
    const dialog = ref.current;
    if (open && !dialog.open) {
      dialog.showModal();
      // The browser focuses the first button; a field marked data-autofocus wins.
      const first = dialog.querySelector("[data-autofocus]");
      if (first) {
        first.focus();
      }
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  function onClick(event) {
    if (event.target === ref.current) {
      onClose();
    }
  }

  const look =
    variant === "drawer"
      ? "m-0 ml-auto h-full max-h-none w-full max-w-md border-0 border-l-[3px] border-black bg-white open:animate-drawer-in"
      : `w-[calc(100%-2rem)] ${wide ? "max-w-2xl" : "max-w-lg"} rounded-3xl border-[3px] border-black bg-white shadow-hard-lg open:animate-pop-in`;

  return (
    <dialog ref={ref} className={look} aria-labelledby={labelledBy} onClose={onClose} onClick={onClick}>
      {open && children}
    </dialog>
  );
}

// ---------- a coloured box with an icon ----------
const TONES = {
  info: "bg-sky",
  ok: "bg-mint-soft",
  warn: "bg-lemon",
  error: "bg-[#ffe1e1]",
  plain: "bg-white",
  muted: "bg-zinc-100",
};

export function Callout({ tone = "plain", icon: Icon, title, children, role, className = "" }) {
  return (
    <div className={`flex gap-3 rounded-2xl border-[3px] border-black p-4 ${TONES[tone]} ${className}`} role={role}>
      {Icon && <Icon className="mt-0.5 h-6 w-6 shrink-0" aria-hidden="true" />}
      <div className="min-w-0 flex-1">
        {title && <p className="font-bold">{title}</p>}
        {children}
      </div>
    </div>
  );
}

export function Spinner({ className = "h-5 w-5" }) {
  return <LoaderCircle className={`${className} animate-spin`} aria-hidden="true" />;
}

// ---------- a command in a dark box with a copy button ----------
export function CopyBox({ command, t }) {
  const [state, setState] = useState(""); // "", "copied" or "failed"

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setState("copied");
      setTimeout(() => setState(""), 2500);
    } catch {
      setState("failed");
    }
  }

  const label = state === "copied" ? t.copied : t.copyCommand;
  return (
    <div className="mt-2">
      <div className="flex overflow-hidden rounded-xl border-[3px] border-black bg-black text-white">
        <code className="min-w-0 flex-1 whitespace-pre-wrap break-all px-3 py-2.5 font-mono text-base">{command}</code>
        <button
          type="button"
          onClick={copy}
          className="flex shrink-0 items-center gap-1.5 border-l-[3px] border-black bg-sun px-3 text-base font-bold text-black hover:bg-[#ffe45c]"
          aria-label={label}
          title={label}
        >
          {state === "copied" ? <Check className="h-5 w-5" aria-hidden="true" /> : <Copy className="h-5 w-5" aria-hidden="true" />}
          <span className="hidden sm:inline">{label}</span>
        </button>
      </div>
      <span className="sr-only" aria-live="polite">
        {state === "copied" ? t.copied : ""}
      </span>
      {state === "failed" && (
        <p className="mt-1 text-base font-semibold" role="alert">
          {t.copyFailed}
        </p>
      )}
    </div>
  );
}

// ---------- "Step 2: Results" style heading with an optional note ----------
export function SectionTitle({ children, note, as: Tag = "h2", className = "" }) {
  return (
    <Tag className={`text-xl font-bold ${className}`}>
      {children}
      {note && <span className="text-base font-normal"> · {note}</span>}
    </Tag>
  );
}
