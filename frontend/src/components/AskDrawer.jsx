// FR-12: ask questions about the scan on screen (netchecks/assistant.py), in a side drawer.
// Quick questions use built-in rules and always work. Typed questions use the AI when it
// is switched on; its answers are checked against the scan, otherwise a built-in answer is shown.
import { useEffect, useRef, useState } from "react";
import { ArrowRight, Bot, CircleX, MessageCircle, SendHorizontal, Sparkles, X } from "lucide-react";
import { useApp } from "../context.js";
import { Dialog, Spinner } from "../ui.jsx";

export default function AskDrawer({ open, onClose }) {
  return (
    <Dialog open={open} onClose={onClose} labelledBy="ask-title" variant="drawer">
      <AskContent onClose={onClose} />
    </Dialog>
  );
}

function AskContent({ onClose }) {
  const { t, lang, scan, assistantInfo, ask, asking, conversation, goStep } = useApp();
  const [question, setQuestion] = useState("");
  const threadRef = useRef(null);

  // Keep the newest message in view.
  useEffect(() => {
    const thread = threadRef.current;
    if (thread) {
      thread.scrollTop = thread.scrollHeight;
    }
  }, [conversation, asking]);

  async function onSubmit(event) {
    event.preventDefault();
    const text = question.trim();
    if (!text || asking) {
      return;
    }
    const item = await ask({ question: text, label: text });
    if (item && !item.failed) {
      setQuestion("");
    }
  }

  const presets = assistantInfo ? assistantInfo.presets : [];

  return (
    <div className="flex h-full flex-col text-lg">
      <div className="flex items-center justify-between gap-3 border-b-[3px] border-black bg-sun px-5 py-4">
        <h2 id="ask-title" className="flex items-center gap-2 text-xl font-bold">
          <MessageCircle className="h-6 w-6" aria-hidden="true" />
          {t.askTitle}
        </h2>
        <button
          type="button"
          onClick={onClose}
          className="rounded-xl border-[3px] border-black bg-white p-1 hover:bg-lemon"
          aria-label={t.close}
        >
          <X className="h-6 w-6" aria-hidden="true" />
        </button>
      </div>

      <div ref={threadRef} className="flex-1 space-y-3 overflow-y-auto p-5 text-base" aria-live="polite">
        {assistantInfo && (
          <p className={`flex gap-2 rounded-xl border-2 border-black p-3 ${assistantInfo.ai_available ? "bg-sky" : "bg-zinc-100"}`}>
            {assistantInfo.ai_available ? (
              <Sparkles className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
            ) : (
              <Bot className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
            )}
            {assistantInfo.ai_available ? t.aiOn : t.aiOff}
          </p>
        )}

        <div className="max-w-[90%] rounded-2xl border-[3px] border-black p-3">{t.askWelcome}</div>

        {!scan && (
          <div className="rounded-2xl border-[3px] border-black bg-lemon p-3">
            <p className="font-semibold">{t.askNeedsScan}</p>
            <button
              type="button"
              className="btn btn-secondary btn-sm mt-3"
              onClick={() => {
                onClose();
                goStep("check");
              }}
            >
              {t.goToCheck}
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {conversation.map((item, i) => (
          <div key={i} className="space-y-3">
            <div className="ml-auto w-fit max-w-[85%] rounded-2xl bg-black p-3 text-white">
              <span className="sr-only">{t.youAsked}: </span>
              {item.question}
            </div>
            <Answer item={item} />
          </div>
        ))}

        {asking && (
          <div className="flex max-w-[90%] items-center gap-2 rounded-2xl border-[3px] border-black p-3">
            <Spinner /> {t.thinking}
          </div>
        )}
      </div>

      {scan && (
        <div className="space-y-3 border-t-[3px] border-black p-4">
          <p className="sr-only">{t.quickQuestions}</p>
          <div className="flex flex-wrap gap-2">
            {presets.map((p) => (
              <button
                key={p.id}
                type="button"
                disabled={asking}
                onClick={() => ask({ preset: p.id, label: p.text[lang] })}
                className="rounded-xl border-2 border-black px-2.5 py-1.5 text-base font-semibold hover:bg-lemon disabled:opacity-50"
              >
                {p.text[lang]}
              </button>
            ))}
          </div>
          <form className="flex gap-2" onSubmit={onSubmit}>
            <label htmlFor="ask-input" className="sr-only">
              {t.yourQuestion}
            </label>
            <input
              id="ask-input"
              data-autofocus
              autoComplete="off"
              maxLength={500}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              className="field"
              placeholder={t.questionHint}
            />
            <button
              type="submit"
              disabled={asking || !question.trim()}
              className="shrink-0 rounded-xl border-[3px] border-black bg-sun px-4 hover:bg-[#ffe45c] disabled:opacity-40"
              aria-label={t.send}
              title={t.send}
            >
              <SendHorizontal className="h-6 w-6" aria-hidden="true" />
            </button>
          </form>
        </div>
      )}
    </div>
  );
}

// Says where an answer came from, so nobody mistakes a built-in answer for the AI or the other way round.
function Answer({ item }) {
  const { t } = useApp();
  if (item.failed) {
    return (
      <div className="flex max-w-[90%] gap-2 rounded-2xl border-[3px] border-black bg-[#ffe1e1] p-3" role="alert">
        <CircleX className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
        {t.serverError}
      </div>
    );
  }
  const source = { preset: t.sourcePreset, llm: t.sourceAi, fallback: t.sourceFallback }[item.source];
  return (
    <div className={`max-w-[90%] rounded-2xl border-[3px] border-black p-3 ${item.source === "fallback" ? "bg-lemon" : "bg-white"}`}>
      {/* "no_key" = AI switched off: the note at the top already says so. */}
      {item.notice && item.reason !== "no_key" && <p className="mb-2 font-semibold">{item.notice}</p>}
      {/* Plain text only: React never turns it into HTML. */}
      <p className="whitespace-pre-line">{item.answer}</p>
      {source && (
        <p className="mt-2 flex items-center gap-1.5 border-t-2 border-dashed border-black pt-2 font-semibold">
          {item.source === "llm" ? <Sparkles className="h-4 w-4" aria-hidden="true" /> : <Bot className="h-4 w-4" aria-hidden="true" />}
          {source}
        </p>
      )}
    </div>
  );
}
