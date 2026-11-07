// NFR-02: what stays on this computer, and the one-click "delete my history".
import { useState } from "react";
import { CircleCheck, CircleX, EyeOff, HardDrive, ShieldCheck, Sparkles, Trash2, X } from "lucide-react";
import { deleteHistory } from "../api.js";
import { useApp } from "../context.js";
import { Callout, Dialog } from "../ui.jsx";

const POINT_ICONS = [HardDrive, EyeOff, Sparkles];

export default function PrivacyDialog({ open, onClose }) {
  return (
    <Dialog open={open} onClose={onClose} labelledBy="privacy-title">
      <PrivacyContent onClose={onClose} />
    </Dialog>
  );
}

function PrivacyContent({ onClose }) {
  const { t, refreshHistory } = useApp();
  const [confirming, setConfirming] = useState(false);
  const [message, setMessage] = useState(null); // { ok, text }

  async function onDelete() {
    try {
      const result = await deleteHistory();
      setMessage({ ok: true, text: result.deleted ? t.deleteDone : t.deleteNotReady });
      refreshHistory();
    } catch {
      setMessage({ ok: false, text: t.serverError });
    }
    setConfirming(false);
  }

  return (
    <div className="p-6 text-lg">
      <div className="flex items-start justify-between gap-3">
        <span className="icon-tile">
          <ShieldCheck className="h-6 w-6" aria-hidden="true" />
        </span>
        <button
          type="button"
          onClick={onClose}
          className="rounded-xl border-[3px] border-black bg-white p-1 hover:bg-lemon"
          aria-label={t.close}
        >
          <X className="h-6 w-6" aria-hidden="true" />
        </button>
      </div>
      <h2 id="privacy-title" className="mt-4 text-2xl font-bold">
        {t.privacyTitle}
      </h2>
      <ul className="mt-4 space-y-3 text-base">
        {t.privacyPoints.map((point, i) => {
          const Icon = POINT_ICONS[i] || ShieldCheck;
          return (
            <li key={point} className="flex gap-3">
              <Icon className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
              {point}
            </li>
          );
        })}
      </ul>

      <div className="mt-6 border-t-[3px] border-black pt-5">
        {!confirming ? (
          <button type="button" className="btn btn-danger" onClick={() => setConfirming(true)}>
            <Trash2 className="h-5 w-5" aria-hidden="true" />
            {t.deleteHistory}
          </button>
        ) : (
          <Callout tone="error" icon={Trash2} role="alert">
            <p className="font-semibold">{t.deleteConfirm}</p>
            <div className="mt-3 flex flex-wrap gap-2">
              <button type="button" className="btn btn-danger btn-sm" onClick={onDelete} autoFocus>
                {t.deleteYes}
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setConfirming(false)}>
                {t.cancel}
              </button>
            </div>
          </Callout>
        )}
        {message && (
          <p className="mt-4 flex items-center gap-2 font-semibold" role="status">
            {message.ok ? <CircleCheck className="h-5 w-5" aria-hidden="true" /> : <CircleX className="h-5 w-5" aria-hidden="true" />}
            {message.text}
          </p>
        )}
      </div>
    </div>
  );
}
