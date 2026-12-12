import { useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { z } from "zod";
import {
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
import { can, useActiveMe, type User } from "../../../lib/auth";
import { formatDateTime } from "../../../lib/format";
import { t } from "../../../lib/i18n";

const createSchema = z.object({
  username: z
    .string()
    .trim()
    .regex(/^[\w.@-]{1,64}$/, t("validation.name")),
  display_name: z.string().trim().max(128),
  email: z
    .string()
    .trim()
    .transform((v) => v || null)
    .pipe(z.email(t("validation.email")).nullable()),
  role: z.enum(["user", "admin"]),
  password: z.string().min(12, t("validation.passwordLength")).max(128),
});

type Pending = { user: User; action: "disable" | "enable" | "reset-mfa" | "role" };

export function UsersPage() {
  const me = useActiveMe();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const query = params.get("q") ?? "";
  const { data, error, loading, reload } = useLoad((signal) => api<User[]>("/admin/users?limit=500", { signal }), []);
  const [creating, setCreating] = useState(false);
  const [pending, setPending] = useState<Pending | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<unknown>(null);

  const rows = (data ?? []).filter((u) =>
    `${u.username} ${u.display_name} ${u.email ?? ""}`.toLowerCase().includes(query.toLowerCase()),
  );
  const writable = can(me, "users:write");

  async function confirm() {
    if (!pending) return;
    const { user, action } = pending;
    setBusy(true);
    setActionError(null);
    try {
      if (action === "reset-mfa") {
        await api(`/admin/users/${encodeURIComponent(user.id)}/reset-mfa`, { method: "POST" });
      } else {
        const body =
          action === "role" ? { role: user.role === "admin" ? "user" : "admin" } : { disabled: action === "disable" };
        await api(`/admin/users/${encodeURIComponent(user.id)}`, { method: "PATCH", body });
      }
      toast(t("users.updated", { name: user.username }));
      reload();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
      setPending(null);
    }
  }

  return (
    <>
      <PageHeader
        title={t("nav.users")}
        crumbs={[{ label: t("nav.admin") }, { label: t("nav.users") }]}
        action={
          writable ? (
            <Button variant="primary" onClick={() => setCreating(true)}>
              {t("users.create")}
            </Button>
          ) : null
        }
      />
      {creating ? (
        <CreateUser
          onDone={() => {
            setCreating(false);
            reload();
          }}
          onCancel={() => setCreating(false)}
        />
      ) : null}
      <div className="toolbar">
        <input
          type="search"
          aria-label={t("action.search")}
          placeholder={t("action.search")}
          value={query}
          onChange={(e) => setParams(e.target.value ? { q: e.target.value } : {}, { replace: true })}
        />
        <span className="muted">{t("users.count", { n: rows.length })}</span>
      </div>
      <ErrorBanner error={actionError} />
      {loading && !data ? <Skeleton lines={5} /> : null}
      <ErrorBanner error={error} onRetry={reload} />
      {data && rows.length === 0 ? <EmptyState title={t("users.empty")} /> : null}
      {rows.length > 0 ? (
        <table className="table">
          <thead>
            <tr>
              <th>{t("auth.username")}</th>
              <th>{t("home.source")}</th>
              <th>{t("home.role")}</th>
              <th>{t("home.mfa")}</th>
              <th>{t("home.lastLogin")}</th>
              <th>{t("users.status")}</th>
              {writable ? <th /> : null}
            </tr>
          </thead>
          <tbody>
            {rows.map((u) => (
              <tr key={u.id}>
                <td>
                  {u.username}
                  {u.display_name ? <span className="muted"> · {u.display_name}</span> : null}
                </td>
                <td>{u.source}</td>
                <td>{u.role}</td>
                <td>{u.mfa_enabled ? t("state.enabled") : t("state.disabled")}</td>
                <td>{formatDateTime(u.last_login_at)}</td>
                <td>
                  <span className={u.disabled ? "badge badge-danger" : "badge badge-ok"}>
                    {u.disabled ? t("users.disabled") : t("users.active")}
                  </span>
                </td>
                {writable ? (
                  <td className="row-actions">
                    {u.id === me.user.id ? null : (
                      <>
                        {u.source === "local" ? (
                          <Button variant="ghost" onClick={() => setPending({ user: u, action: "role" })}>
                            {u.role === "admin" ? t("users.makeUser") : t("users.makeAdmin")}
                          </Button>
                        ) : null}
                        {u.mfa_enabled ? (
                          <Button variant="ghost" onClick={() => setPending({ user: u, action: "reset-mfa" })}>
                            {t("users.resetMfa")}
                          </Button>
                        ) : null}
                        <Button
                          variant="ghost"
                          onClick={() => setPending({ user: u, action: u.disabled ? "enable" : "disable" })}
                        >
                          {u.disabled ? t("users.enable") : t("users.disable")}
                        </Button>
                      </>
                    )}
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      <ConfirmDialog
        open={pending !== null}
        title={t("users.confirmTitle", { name: pending?.user.username ?? "" })}
        body={pending ? t(`users.confirm.${pending.action}`) : ""}
        confirmLabel={t("action.confirm")}
        busy={busy}
        onConfirm={confirm}
        onClose={() => setPending(null)}
      />
    </>
  );
}

function CreateUser({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const toast = useToast();
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const idempotencyKey = useRef(newIdempotencyKey());

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = Object.fromEntries(new FormData(e.currentTarget));
    const parsed = createSchema.safeParse(form);
    if (!parsed.success) {
      return setErrors(Object.fromEntries(parsed.error.issues.map((i) => [String(i.path[0]), i.message])));
    }
    setErrors({});
    setError(null);
    setBusy(true);
    try {
      await api("/admin/users", { method: "POST", body: parsed.data, idempotencyKey: idempotencyKey.current });
      toast(t("users.created", { name: parsed.data.username }));
      onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <h2>{t("users.create")}</h2>
      <p className="muted">{t("users.createHint")}</p>
      <form
        className="form"
        onSubmit={submit}
        onChange={() => (idempotencyKey.current = newIdempotencyKey())}
        noValidate
      >
        <ErrorBanner error={error} />
        <Field
          label={t("auth.username")}
          name="username"
          required
          maxLength={64}
          autoComplete="off"
          error={errors.username}
        />
        <Field label={t("users.displayName")} name="display_name" maxLength={128} error={errors.display_name} />
        <Field label={t("users.email")} name="email" type="email" maxLength={254} error={errors.email} />
        <div className="field">
          <label htmlFor="new-role">{t("home.role")}</label>
          <select id="new-role" name="role" defaultValue="user">
            <option value="user">user</option>
            <option value="admin">admin</option>
          </select>
        </div>
        <Field
          label={t("users.initialPassword")}
          name="password"
          type="password"
          required
          autoComplete="new-password"
          hint={t("account.passwordHint")}
          error={errors.password}
        />
        <div className="row">
          <Button type="submit" variant="primary" loading={busy}>
            {t("action.create")}
          </Button>
          <Button onClick={onCancel}>{t("action.cancel")}</Button>
        </div>
      </form>
    </section>
  );
}
