import { useState } from "react";
import Panel from "../components/Panel.jsx";
import { deleteHistory } from "../api.js";

// Privacy information and the one-click "delete my history" button (NFR-02).
export default function SettingsPage({ t }) {
  const [message, setMessage] = useState("");
  const [isError, setIsError] = useState(false);

  async function onDelete() {
    if (!window.confirm(t.deleteConfirm)) {
      return;
    }
    try {
      const result = await deleteHistory();
      setIsError(false);
      setMessage(result.deleted ? t.deleteDone : t.deleteNotReady);
    } catch {
      setIsError(true);
      setMessage(t.serverError);
    }
  }

  return (
    <>
      <h1 className="page-title">{t.settingsTitle}</h1>

      <Panel title={t.privacyTitle}>
        <p>{t.privacyText}</p>
        <button type="button" className="button danger" onClick={onDelete}>
          {t.deleteHistory}
        </button>
        {message && (
          <p className={isError ? "message message-error" : "message message-ok"} role="status">
            {message}
          </p>
        )}
      </Panel>
    </>
  );
}
