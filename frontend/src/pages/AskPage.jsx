import { useEffect, useState } from "react";
import Panel from "../components/Panel.jsx";
import NoScan from "../components/NoScan.jsx";
import { askAboutScan, getAssistantInfo } from "../api.js";

// FR-12: ask questions about the scan on screen (netchecks/assistant.py).
// Quick questions use built-in rules. Typed questions use the AI when it is switched on;
// its answers are checked against the scan, otherwise a built-in answer is shown.
export default function AskPage({ t, lang, scan, goTo }) {
  const [info, setInfo] = useState(null); // { ai_available, presets }
  const [question, setQuestion] = useState("");
  const [conversation, setConversation] = useState([]); // [{ question, answer, source, notice }]
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    getAssistantInfo()
      .then(setInfo)
      .catch(() => setInfo({ ai_available: false, presets: [] }));
  }, []);

  // Another scan on screen starts a new conversation.
  const scanFile = scan ? scan.file : null;
  useEffect(() => {
    setConversation([]);
  }, [scanFile]);

  if (!scan) {
    return (
      <>
        <h1 className="page-title">{t.askTitle}</h1>
        <NoScan t={t} goTo={goTo} />
      </>
    );
  }

  async function send(questionText, preset = "") {
    setBusy(true);
    setError("");
    try {
      const reply = await askAboutScan(scan, lang, preset ? { preset } : { question: questionText });
      setConversation((old) => [...old, { question: questionText, ...reply }]);
      if (!preset) {
        setQuestion("");
      }
    } catch {
      setError(t.serverError);
    }
    setBusy(false);
  }

  function onSubmit(event) {
    event.preventDefault();
    if (question.trim()) {
      send(question.trim());
    }
  }

  return (
    <>
      <h1 className="page-title">{t.askTitle}</h1>
      <p>{t.askIntro}</p>
      {info && !info.ai_available && <p className="message">{t.aiOff}</p>}

      <Panel title={t.quickQuestions}>
        <div className="preset-list">
          {(info ? info.presets : []).map((p) => (
            <button
              key={p.id}
              type="button"
              className="button"
              disabled={busy}
              onClick={() => send(p.text[lang], p.id)}
            >
              {p.text[lang]}
            </button>
          ))}
        </div>

        <form className="ask-form" onSubmit={onSubmit}>
          <label htmlFor="question" className="field-label">
            {t.yourQuestion}
          </label>
          <input
            id="question"
            type="text"
            className="text-input"
            maxLength={500}
            value={question}
            aria-describedby="question-hint"
            onChange={(e) => setQuestion(e.target.value)}
          />
          <button type="submit" className="button primary" disabled={busy || !question.trim()}>
            {busy ? t.thinking : t.askButton}
          </button>
          <p id="question-hint" className="help-text">
            {t.questionHint}
          </p>
        </form>

        {error && (
          <p className="message message-error" role="alert">
            {error}
          </p>
        )}
      </Panel>

      {conversation.length > 0 && (
        <Panel title={t.answersTitle}>
          {/* Newest answer first, so it is visible without scrolling. Screen readers announce new answers. */}
          <ol className="chat-log" aria-live="polite">
            {[...conversation].reverse().map((item, i) => (
              <li key={conversation.length - i} className="chat-item">
                <p className="chat-question">
                  {t.youAsked}: {item.question}
                </p>
                {/* "no_key" = AI switched off: the note at the top already says so. */}
                {item.notice && item.reason !== "no_key" && <p className="message">{item.notice}</p>}
                {/* Plain text only: React never turns it into HTML. */}
                <p className="chat-answer">{item.answer}</p>
                <SourceNote source={item.source} t={t} />
              </li>
            ))}
          </ol>
        </Panel>
      )}
    </>
  );
}

// Says where an answer came from, so nobody mistakes a built-in answer for the AI or the other way round.
function SourceNote({ source, t }) {
  const text = { preset: t.sourcePreset, llm: t.sourceAi, fallback: t.sourceFallback }[source];
  return text ? <p className="chat-source">{text}</p> : null;
}
