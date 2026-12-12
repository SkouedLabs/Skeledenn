import { useState, type FormEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router";
import { Bot, KeyRound, LockKeyhole, ScrollText } from "lucide-react";
import { z } from "zod";
import { BrandWordmark } from "../../../components/ui/Brand";
import { Banner, Button, ErrorBanner, Field, Skeleton } from "../../../components/ui/ui";
import { api } from "../../../lib/api-client";
import { useAuth, type Me } from "../../../lib/auth";
import { config } from "../../../lib/config";
import { safeNext } from "../../../lib/format";
import { t } from "../../../lib/i18n";

const FEATURES = [
  { icon: KeyRound, key: "auth.feature.signin" },
  { icon: LockKeyhole, key: "auth.feature.encryption" },
  { icon: ScrollText, key: "auth.feature.audit" },
  { icon: Bot, key: "auth.feature.agent" },
] as const;

const credentials = z.object({
  username: z.string().trim().min(1, t("validation.required")).max(64),
  password: z.string().min(1, t("validation.required")).max(128),
});
const otp = z.string().regex(/^[0-9 ]{6,8}$/, t("validation.otp"));

export function LoginPage() {
  const { me, refresh } = useAuth();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const next = safeNext(params.get("next"));
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  if (me === null) return <Skeleton lines={4} />;
  if (me.authenticated && me.stage === "active") return <Navigate to={me.pending.length ? "/setup" : next} replace />;
  const mfaStep = me.authenticated && me.stage === "mfa";

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setError(null);
    setFieldErrors({});
    try {
      setBusy(true);
      if (mfaStep) {
        const code = otp.safeParse(String(form.get("code") ?? ""));
        if (!code.success) return setFieldErrors({ code: code.error.issues[0].message });
        await api("/auth/mfa", { method: "POST", body: { code: code.data } });
      } else {
        const parsed = credentials.safeParse(Object.fromEntries(form));
        if (!parsed.success) {
          return setFieldErrors(Object.fromEntries(parsed.error.issues.map((i) => [String(i.path[0]), i.message])));
        }
        await api("/auth/login", { method: "POST", body: parsed.data });
      }
      const after: Me = await refresh();
      if (after.authenticated && after.stage === "active")
        navigate(after.pending.length ? "/setup" : next, { replace: true });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const providers = me.providers;
  return (
    <div className="auth-page">
      <aside className="auth-brand">
        <div>
          <div className="auth-logo">
            <BrandWordmark large />
          </div>
          <p className="auth-tagline">
            <span className="text-gradient">{t("auth.tagline")}</span>
          </p>
        </div>
        <ul className="feature-list">
          {FEATURES.map((f) => (
            <li key={f.key}>
              <span className="feature-icon" aria-hidden="true">
                <f.icon size={18} />
              </span>
              <span>
                <span className="feature-title">{t(`${f.key}.title`)}</span>
                <span className="feature-body">{t(`${f.key}.body`)}</span>
              </span>
            </li>
          ))}
        </ul>
        <p className="small muted">v{config.version}</p>
      </aside>
      <main className="auth-main">
        <div className="auth-form-wrap">
          <div className="auth-mobile-logo">
            <img src="/logo-mark.png" alt={config.appName} />
          </div>
          <form className="card auth-card" onSubmit={submit} noValidate>
            <h1>{t("auth.welcome")}</h1>
            {params.get("error") === "sso_failed" ? <Banner kind="warning">{t("auth.ssoFailed")}</Banner> : null}
            <ErrorBanner error={error} />
            {mfaStep ? (
              <>
                <p>{t("auth.mfaPrompt")}</p>
                <Field
                  label={t("auth.code")}
                  name="code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  autoFocus
                  required
                  error={fieldErrors.code}
                />
                <Button type="submit" variant="primary" loading={busy}>
                  {t("auth.verify")}
                </Button>
                <Button variant="ghost" onClick={() => void api("/auth/logout", { method: "POST" }).then(refresh)}>
                  {t("action.cancel")}
                </Button>
              </>
            ) : (
              <>
                <Field
                  label={t("auth.username")}
                  name="username"
                  autoComplete="username"
                  autoFocus
                  required
                  error={fieldErrors.username}
                  hint={providers.ldap ? t("auth.ldapHint") : undefined}
                />
                <Field
                  label={t("auth.password")}
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  error={fieldErrors.password}
                />
                <Button type="submit" variant="primary" loading={busy}>
                  {t("auth.signIn")}
                </Button>
                {providers.oidc ? (
                  <>
                    <p className="divider">{t("auth.or")}</p>
                    {/* Full-page navigation: the backend redirects to the identity provider. */}
                    <a className="btn btn-secondary" href={`/api/v1/auth/oidc/login?next=${encodeURIComponent(next)}`}>
                      {t("auth.sso")}
                    </a>
                  </>
                ) : null}
              </>
            )}
          </form>
        </div>
      </main>
    </div>
  );
}
