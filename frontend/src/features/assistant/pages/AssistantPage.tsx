import { useState, type FormEvent } from "react";
import { Bot, SquarePen, Send, User } from "lucide-react";
import { Badge, Banner, Button, ErrorBanner, PageHeader, Skeleton, useLoad } from "../../../components/ui/ui";
import { api } from "../../../lib/api-client";
import { t } from "../../../lib/i18n";

type Step = { tool: string; ok: boolean };
type Status = { configured: boolean; provider: string; model: string; agent_enabled: boolean; tools: string[] };
type Message = { role: "user" | "assistant"; content: string; steps?: Step[] };

const MAX_HISTORY = 20;
const DOT_DELAY = ["", "[animation-delay:150ms]", "[animation-delay:300ms]"];

/**
 * Chat with the configured LLM. Replies are rendered as plain text (never HTML) to neutralize injected
 * markup. The layout follows the XenoProxy assistant: a chat card with a header, avatar bubbles, tool
 * calls folded under each answer, a rounded composer and a side panel with the configuration.
 */
export function AssistantPage() {
  const status = useLoad((signal) => api<Status>("/assistant/status", { signal }), []);
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function send(e: FormEvent) {
    e.preventDefault();
    const content = draft.trim();
    if (!content || busy) return;
    const history = [...messages, { role: "user" as const, content }].slice(-MAX_HISTORY);
    setMessages(history);
    setDraft("");
    setBusy(true);
    setError(null);
    try {
      const result = await api<{ reply: string; steps: Step[] }>("/assistant/chat", {
        method: "POST",
        body: { messages: history.map(({ role, content: c }) => ({ role, content: c })) },
      });
      setMessages([...history, { role: "assistant", content: result.reply, steps: result.steps }]);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const s = status.data;
  const lastSteps = [...messages].reverse().find((m) => m.role === "assistant")?.steps ?? [];
  return (
    <div className="mx-auto max-w-6xl">
      <PageHeader
        title={t("nav.assistant")}
        crumbs={[{ label: t("nav.assistant") }]}
        description={s?.configured ? `${s.provider} · ${s.model}` : undefined}
        action={
          <div className="flex flex-wrap items-center gap-2">
            {s ? (
              <Badge tone={s.agent_enabled ? "warning" : "neutral"}>
                {s.agent_enabled
                  ? t("assistant.agentOn", { tools: s.tools.join(", ") || "-" })
                  : t("assistant.agentOff")}
              </Badge>
            ) : null}
            {messages.length > 0 ? (
              <Button variant="ghost" onClick={() => setMessages([])}>
                <SquarePen className="size-4" aria-hidden="true" />
                {t("assistant.clear")}
              </Button>
            ) : null}
          </div>
        }
      />
      {status.loading && !s ? <Skeleton lines={1} /> : null}
      <ErrorBanner error={status.error} onRetry={status.reload} />
      {s && !s.configured ? <Banner kind="warning">{t("assistant.notConfigured")}</Banner> : null}

      <div className="grid h-[calc(100vh-var(--topbar-h)-11rem)] min-h-[32rem] grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[minmax(0,1fr)_16rem]">
        <section className="flex min-h-0 flex-col overflow-hidden rounded-xl border border-border bg-surface shadow-soft">
          <div className="flex items-center gap-2.5 border-b border-border-subtle px-4 py-2.5">
            <span className="grid size-7 place-items-center rounded-full bg-linear-to-br from-accent-from to-accent-to text-primary-content">
              <Bot className="size-3.5" aria-hidden="true" />
            </span>
            <span className="text-sm font-medium text-content">{t("assistant.name")}</span>
          </div>
          <div aria-live="polite" className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4">
            {messages.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center gap-3 text-center">
                <span className="grid size-12 place-items-center rounded-xl bg-primary-soft text-primary">
                  <Bot className="size-6" aria-hidden="true" />
                </span>
                <p className="max-w-sm text-sm text-muted">{t("assistant.empty")}</p>
              </div>
            ) : (
              messages.map((m, i) => <MessageRow key={i} message={m} />)
            )}
            {busy ? <Thinking /> : null}
          </div>
          <ErrorBanner error={error} />
          <form className="flex items-end gap-2 border-t border-border-subtle p-3" onSubmit={send}>
            <label htmlFor="prompt" className="sr-only">
              {t("assistant.prompt")}
            </label>
            <textarea
              id="prompt"
              value={draft}
              maxLength={4000}
              rows={2}
              placeholder={t("assistant.prompt")}
              disabled={!s?.configured}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) void send(e);
              }}
              className="max-h-40 min-h-11 flex-1 resize-none rounded-lg border border-border-strong bg-surface-sunken px-3.5 py-2.5 text-sm text-content outline-none transition-colors placeholder:text-faint hover:border-faint focus:border-primary focus:shadow-focus disabled:opacity-50"
            />
            <button
              type="submit"
              aria-label={t("assistant.send")}
              title={t("assistant.send")}
              disabled={!s?.configured || !draft.trim() || busy}
              className="grid size-11 shrink-0 place-items-center rounded-lg bg-linear-to-br from-accent-from to-accent-to text-primary-content shadow-accent outline-none transition-opacity hover:opacity-90 focus-visible:shadow-focus disabled:opacity-40"
            >
              {busy ? <span className="spinner" aria-hidden="true" /> : <Send className="size-4" aria-hidden="true" />}
            </button>
          </form>
        </section>

        <aside className="hidden flex-col gap-5 rounded-xl border border-border bg-surface p-4 shadow-soft lg:flex">
          <div className="flex flex-col gap-3">
            <h2 className="text-[11px] font-semibold uppercase tracking-[0.1em] text-faint">
              {t("assistant.configuration")}
            </h2>
            <dl className="flex flex-col gap-3 text-sm">
              <div>
                <dt className="text-xs text-faint">{t("assistant.provider")}</dt>
                <dd className="text-content">{s?.provider || "-"}</dd>
              </div>
              <div>
                <dt className="text-xs text-faint">{t("assistant.model")}</dt>
                <dd className="break-all text-content">{s?.model || "-"}</dd>
              </div>
              <div>
                <dt className="text-xs text-faint">{t("assistant.mode")}</dt>
                <dd className="text-content">{s?.agent_enabled ? t("state.enabled") : t("state.disabled")}</dd>
              </div>
            </dl>
          </div>
          <div className="flex flex-col gap-3">
            <h2 className="text-[11px] font-semibold uppercase tracking-[0.1em] text-faint">
              {t("assistant.lastTools")}
            </h2>
            {lastSteps.length > 0 ? (
              <ul className="flex flex-col gap-2 text-sm">
                {lastSteps.map((step, i) => (
                  <li key={i} className="flex items-center justify-between gap-2">
                    <code className="truncate font-code text-xs text-content">{step.tool}</code>
                    <Badge tone={step.ok ? "ok" : "danger"}>
                      {step.ok ? t("assistant.toolOk") : t("assistant.toolRefused")}
                    </Badge>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted">{t("assistant.noTools")}</p>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}

function MessageRow({ message }: { message: Message }) {
  const mine = message.role === "user";
  const Icon = mine ? User : Bot;
  return (
    <div className={`flex gap-3 ${mine ? "flex-row-reverse" : ""}`}>
      <span
        aria-hidden="true"
        className={`grid size-7 shrink-0 place-items-center rounded-full ${
          mine ? "bg-surface-raised text-muted" : "bg-linear-to-br from-accent-from to-accent-to text-primary-content"
        }`}
      >
        <Icon className="size-3.5" />
      </span>
      <div className={`flex min-w-0 max-w-[80%] flex-col gap-1 ${mine ? "items-end" : "items-start"}`}>
        <span className="text-[11px] text-faint">{mine ? t("assistant.you") : t("assistant.name")}</span>
        <p
          className={`whitespace-pre-wrap break-words rounded-lg border px-3.5 py-2.5 text-sm leading-relaxed text-content ${
            mine ? "border-primary-border bg-primary-soft" : "border-border bg-surface-raised shadow-soft"
          }`}
        >
          {message.content}
        </p>
        {message.steps && message.steps.length > 0 ? <ToolSteps steps={message.steps} /> : null}
      </div>
    </div>
  );
}

function ToolSteps({ steps }: { steps: Step[] }) {
  return (
    <details className="w-full rounded-md border border-border-subtle bg-bg text-xs text-muted">
      <summary className="cursor-pointer px-2.5 py-1.5 select-none">
        {t("assistant.tools")} ({steps.length})
      </summary>
      <ul className="flex flex-col gap-1.5 border-t border-border-subtle px-2.5 py-2">
        {steps.map((step, i) => (
          <li key={i} className="flex items-center justify-between gap-2">
            <code className="font-code text-content">{step.tool}</code>
            <Badge tone={step.ok ? "ok" : "danger"}>
              {step.ok ? t("assistant.toolOk") : t("assistant.toolRefused")}
            </Badge>
          </li>
        ))}
      </ul>
    </details>
  );
}

function Thinking() {
  return (
    <div role="status" aria-label={t("assistant.thinking")} className="flex items-center gap-3">
      <span className="grid size-7 place-items-center rounded-full bg-linear-to-br from-accent-from to-accent-to text-primary-content">
        <Bot className="size-3.5" aria-hidden="true" />
      </span>
      <span className="flex items-center gap-1.5 rounded-lg border border-border bg-surface-raised px-3.5 py-3">
        {DOT_DELAY.map((delay, i) => (
          <span
            key={i}
            className={`size-1.5 animate-bounce rounded-full bg-muted motion-reduce:animate-none ${delay}`}
          />
        ))}
      </span>
    </div>
  );
}
