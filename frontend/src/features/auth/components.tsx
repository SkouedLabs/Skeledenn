// Password change and TOTP enrolment, used by the setup page and the account page.
import { useState, type FormEvent } from "react";
import { z } from "zod";
import { Banner, Button, ErrorBanner, Field } from "../../components/ui/ui";
import { api } from "../../lib/api-client";
import { t } from "../../lib/i18n";

const passwordChange = z
  .object({
    current_password: z.string().min(1, t("validation.required")),
    new_password: z.string().min(12, t("validation.passwordLength")).max(128),
    confirm: z.string(),
  })
  .refine((v) => v.new_password === v.confirm, { path: ["confirm"], message: t("validation.passwordMatch") });

export function PasswordChangeForm({ onDone }: { onDone: () => void }) {
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formElement = e.currentTarget;
    const parsed = passwordChange.safeParse(Object.fromEntries(new FormData(formElement)));
    setError(null);
    if (!parsed.success) {
      return setErrors(Object.fromEntries(parsed.error.issues.map((i) => [String(i.path[0]), i.message])));
    }
    setErrors({});
    setBusy(true);
    try {
      const { current_password, new_password } = parsed.data;
      await api("/account/password", { method: "POST", body: { current_password, new_password } });
      formElement.reset();
      onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={submit} noValidate>
      <ErrorBanner error={error} />
      <Field
        label={t("account.currentPassword")}
        name="current_password"
        type="password"
        autoComplete="current-password"
        required
        error={errors.current_password}
      />
      <Field
        label={t("account.newPassword")}
        name="new_password"
        type="password"
        autoComplete="new-password"
        required
        hint={t("account.passwordHint")}
        error={errors.new_password}
      />
      <Field
        label={t("account.confirmPassword")}
        name="confirm"
        type="password"
        autoComplete="new-password"
        required
        error={errors.confirm}
      />
      <div>
        <Button type="submit" variant="primary" loading={busy}>
          {t("account.changePassword")}
        </Button>
      </div>
    </form>
  );
}

export function MfaEnrolment({ onDone }: { onDone: () => void }) {
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [codeError, setCodeError] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function start() {
    setError(null);
    setBusy(true);
    try {
      setSetup(await api<{ secret: string; otpauth_uri: string }>("/account/mfa/setup", { method: "POST" }));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function confirm(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("code") ?? "");
    if (!/^[0-9 ]{6,8}$/.test(code)) return setCodeError(t("validation.otp"));
    setCodeError(undefined);
    setError(null);
    setBusy(true);
    try {
      await api("/account/mfa/enable", { method: "POST", body: { code } });
      onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  if (!setup) {
    return (
      <div className="form">
        <ErrorBanner error={error} />
        <p>{t("mfa.intro")}</p>
        <div>
          <Button variant="primary" loading={busy} onClick={start}>
            {t("mfa.start")}
          </Button>
        </div>
      </div>
    );
  }
  return (
    <form className="form" onSubmit={confirm} noValidate>
      <ErrorBanner error={error} />
      <Banner>{t("mfa.scan")}</Banner>
      <p>
        {t("mfa.secret")} <code className="secret">{setup.secret}</code>
      </p>
      <p className="muted break">{setup.otpauth_uri}</p>
      <Field
        label={t("auth.code")}
        name="code"
        inputMode="numeric"
        autoComplete="one-time-code"
        required
        error={codeError}
      />
      <div>
        <Button type="submit" variant="primary" loading={busy}>
          {t("mfa.enable")}
        </Button>
      </div>
    </form>
  );
}
