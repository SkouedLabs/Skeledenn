import { Navigate } from "react-router";
import { Button, Skeleton } from "../../../components/ui/ui";
import { useAuth } from "../../../lib/auth";
import { config } from "../../../lib/config";
import { t } from "../../../lib/i18n";
import { MfaEnrolment, PasswordChangeForm } from "../components";

/** Steps the backend requires before anything else (first login, admin MFA enforcement). */
export function SetupPage() {
  const { me, refresh, logout } = useAuth();
  if (me === null) return <Skeleton lines={4} />;
  if (!me.authenticated || me.stage !== "active") return <Navigate to="/login" replace />;
  if (!me.pending.length) return <Navigate to="/" replace />;
  const step = me.pending[0];
  const done = () => void refresh();

  return (
    <div className="auth-page">
      <div className="card auth-card">
        <h1>{config.appName}</h1>
        {step === "password_change" ? (
          <>
            <h2>{t("setup.passwordTitle")}</h2>
            <p>{t("setup.passwordIntro")}</p>
            <PasswordChangeForm onDone={done} />
          </>
        ) : (
          <>
            <h2>{t("setup.mfaTitle")}</h2>
            <MfaEnrolment onDone={done} />
          </>
        )}
        <Button variant="ghost" onClick={() => void logout()}>
          {t("auth.signOut")}
        </Button>
      </div>
    </div>
  );
}
