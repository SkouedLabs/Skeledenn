import { useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { z } from "zod";
import {
  Banner,
  Button,
  ConfirmDialog,
  EmptyState,
  ErrorBanner,
  Field,
  PageHeader,
  Skeleton,
  useLoad,
  useToast,
} from "../../../components/ui/ui";
import { api, newIdempotencyKey } from "../../../lib/api-client";
import { can, useActiveMe, useAuth } from "../../../lib/auth";
import { formatDateTime } from "../../../lib/format";
import { t, type MessageKey } from "../../../lib/i18n";
import { MfaEnrolment, PasswordChangeForm } from "../../auth/components";

const TABS: { id: string; label: MessageKey }[] = [
  { id: "security", label: "account.tabSecurity" },
  { id: "sessions", label: "account.tabSessions" },
  { id: "api-keys", label: "account.tabApiKeys" },
];

export function AccountPage() {
  const [params, setParams] = useSearchParams();
  const tab = TABS.some((x) => x.id === params.get("tab")) ? params.get("tab")! : "security";
  return (
    <>
      <PageHeader title={t("nav.account")} crumbs={[{ label: t("nav.account") }]} />
      <div className="tabs" role="tablist">
        {TABS.map((x) => (
          <button
            key={x.id}
            type="button"
            role="tab"
            aria-selected={tab === x.id}
            className={tab === x.id ? "tab active" : "tab"}
            onClick={() => setParams({ tab: x.id })}
          >
            {t(x.label)}
          </button>
        ))}
      </div>
      <section role="tabpanel" className="card">
        {tab === "security" ? <SecurityTab /> : tab === "sessions" ? <SessionsTab /> : <ApiKeysTab />}
      </section>
    </>
  );
}

function SecurityTab() {
  const me = useActiveMe();
  const { refresh } = useAuth();
  const toast = useToast();
  const [disabling, setDisabling] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const u = me.user;

  async function disableMfa(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("code") ?? "");
    setError(null);
    try {
      await api("/account/mfa/disable", { method: "POST", body: { code } });
      toast(t("mfa.disabled"));
      setDisabling(false);
      await refresh();
    } catch (err) {
      setError(err);
    }
  }

  return (
    <div className="stack">
      <h2>{t("account.password")}</h2>
      {u.source === "local" ? (
        <PasswordChangeForm onDone={() => toast(t("account.passwordChanged"))} />
      ) : (
        <p className="muted">{t("account.externalPassword", { source: u.source })}</p>
      )}
      <h2>{t("mfa.title")}</h2>
      {u.source === "oidc" ? (
        <p className="muted">{t("account.externalMfa")}</p>
      ) : u.mfa_enabled ? (
        disabling ? (
          <form className="form" onSubmit={disableMfa}>
            <ErrorBanner error={error} />
            <Field label={t("auth.code")} name="code" inputMode="numeric" autoComplete="one-time-code" required />
            <div className="row">
              <Button type="submit" variant="danger">
                {t("mfa.disable")}
              </Button>
              <Button onClick={() => setDisabling(false)}>{t("action.cancel")}</Button>
            </div>
          </form>
        ) : (
          <div className="row">
            <Banner kind="success">{t("mfa.isEnabled")}</Banner>
            <Button onClick={() => setDisabling(true)}>{t("mfa.disable")}</Button>
          </div>
        )
      ) : (
        <MfaEnrolment
          onDone={() => {
            toast(t("mfa.enabled"));
            void refresh();
          }}
        />
      )}
    </div>
  );
}

type SessionRow = {
  id: string;
  auth_method: string;
  created_at: string;
  last_seen_at: string;
  ip: string;
  user_agent: string;
  current: boolean;
};

function SessionsTab() {
  const toast = useToast();
  const { data, error, loading, reload } = useLoad((signal) => api<SessionRow[]>("/account/sessions", { signal }), []);
  const [target, setTarget] = useState<SessionRow | null>(null);
  const [busy, setBusy] = useState(false);

  async function revoke() {
    if (!target) return;
    setBusy(true);
    try {
      await api(`/account/sessions/${encodeURIComponent(target.id)}`, { method: "DELETE" });
      toast(t("sessions.revoked"));
      setTarget(null);
      reload();
    } finally {
      setBusy(false);
    }
  }

  if (loading && !data) return <Skeleton />;
  if (error) return <ErrorBanner error={error} onRetry={reload} />;
  return (
    <>
      <table className="table">
        <thead>
          <tr>
            <th>{t("sessions.method")}</th>
            <th>{t("sessions.ip")}</th>
            <th>{t("sessions.agent")}</th>
            <th>{t("sessions.lastSeen")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {data?.map((s) => (
            <tr key={s.id}>
              <td>
                {s.auth_method} {s.current ? <span className="badge">{t("sessions.current")}</span> : null}
              </td>
              <td>{s.ip}</td>
              <td className="truncate">{s.user_agent}</td>
              <td>{formatDateTime(s.last_seen_at)}</td>
              <td>
                {s.current ? null : (
                  <Button variant="ghost" onClick={() => setTarget(s)}>
                    {t("action.revoke")}
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <ConfirmDialog
        open={target !== null}
        title={t("sessions.revokeTitle")}
        body={t("sessions.revokeBody", { ip: target?.ip ?? "" })}
        confirmLabel={t("action.revoke")}
        busy={busy}
        onConfirm={revoke}
        onClose={() => setTarget(null)}
      />
    </>
  );
}

type ApiKeyRow = {
  id: string;
  name: string;
  hint: string;
  scopes: string[];
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked: boolean;
};

const keySchema = z.object({
  name: z
    .string()
    .trim()
    .regex(/^[\w .@-]{1,64}$/, t("validation.name")),
  days: z.coerce.number().int().min(1).max(365),
  scopes: z.array(z.string()).min(1, t("validation.scope")),
});

function ApiKeysTab() {
  const me = useActiveMe();
  const toast = useToast();
  const { data, error, loading, reload } = useLoad((signal) => api<ApiKeyRow[]>("/account/api-keys", { signal }), []);
  const [created, setCreated] = useState<string | null>(null);
  const [formError, setFormError] = useState<unknown>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [target, setTarget] = useState<ApiKeyRow | null>(null);
  // Same key while the user retries the same submission; a new one once it succeeded.
  const idempotencyKey = useRef(newIdempotencyKey());

  const scopes = ["account:read", "assistant:use", "mcp:use", "mcp:admin"].filter((s) => can(me, s));

  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formElement = e.currentTarget;
    const form = new FormData(formElement);
    const parsed = keySchema.safeParse({
      name: form.get("name"),
      days: form.get("days"),
      scopes: form.getAll("scopes"),
    });
    setFormError(null);
    if (!parsed.success) {
      return setFieldErrors(Object.fromEntries(parsed.error.issues.map((i) => [String(i.path[0]), i.message])));
    }
    setFieldErrors({});
    setBusy(true);
    try {
      const result = await api<ApiKeyRow & { token?: string }>("/account/api-keys", {
        method: "POST",
        body: parsed.data,
        idempotencyKey: idempotencyKey.current,
      });
      idempotencyKey.current = newIdempotencyKey();
      setCreated(result.token ?? null);
      formElement.reset();
      reload();
    } catch (err) {
      setFormError(err);
    } finally {
      setBusy(false);
    }
  }

  async function revoke() {
    if (!target) return;
    await api(`/account/api-keys/${encodeURIComponent(target.id)}`, { method: "DELETE" });
    toast(t("apiKeys.revoked"));
    setTarget(null);
    reload();
  }

  return (
    <div className="stack">
      {created ? (
        <Banner kind="success">
          <p>{t("apiKeys.shownOnce")}</p>
          <code className="secret">{created}</code>{" "}
          <Button
            variant="ghost"
            onClick={() => void navigator.clipboard.writeText(created).then(() => toast(t("action.copied")))}
          >
            {t("action.copy")}
          </Button>
        </Banner>
      ) : null}
      {loading && !data ? <Skeleton /> : null}
      <ErrorBanner error={error} onRetry={reload} />
      {data && data.length === 0 ? <EmptyState title={t("apiKeys.empty")} /> : null}
      {data && data.length > 0 ? (
        <table className="table">
          <thead>
            <tr>
              <th>{t("apiKeys.name")}</th>
              <th>{t("apiKeys.scopes")}</th>
              <th>{t("apiKeys.expires")}</th>
              <th>{t("apiKeys.lastUsed")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((k) => (
              <tr key={k.id}>
                <td>
                  {k.name} <span className="muted">…{k.hint}</span>
                </td>
                <td>{k.scopes.join(", ")}</td>
                <td>{formatDateTime(k.expires_at)}</td>
                <td>{formatDateTime(k.last_used_at)}</td>
                <td>
                  {k.revoked ? (
                    <span className="badge">{t("apiKeys.revokedBadge")}</span>
                  ) : (
                    <Button variant="ghost" onClick={() => setTarget(k)}>
                      {t("action.revoke")}
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      <h2>{t("apiKeys.create")}</h2>
      <form
        className="form"
        onSubmit={create}
        onChange={() => (idempotencyKey.current = newIdempotencyKey())}
        noValidate
      >
        <ErrorBanner error={formError} />
        <Field label={t("apiKeys.name")} name="name" required maxLength={64} error={fieldErrors.name} />
        <Field
          label={t("apiKeys.days")}
          name="days"
          type="number"
          min={1}
          max={365}
          defaultValue={90}
          error={fieldErrors.days}
        />
        <fieldset className="field">
          <legend>{t("apiKeys.scopes")}</legend>
          {scopes.map((s) => (
            <label key={s} className="check">
              <input type="checkbox" name="scopes" value={s} defaultChecked={s === "mcp:use"} /> {s}
            </label>
          ))}
          {fieldErrors.scopes ? <p className="field-error">{fieldErrors.scopes}</p> : null}
        </fieldset>
        <div>
          <Button type="submit" variant="primary" loading={busy}>
            {t("action.create")}
          </Button>
        </div>
      </form>
      <ConfirmDialog
        open={target !== null}
        title={t("apiKeys.revokeTitle", { name: target?.name ?? "" })}
        body={t("apiKeys.revokeBody")}
        confirmLabel={t("action.revoke")}
        onConfirm={revoke}
        onClose={() => setTarget(null)}
      />
    </div>
  );
}
