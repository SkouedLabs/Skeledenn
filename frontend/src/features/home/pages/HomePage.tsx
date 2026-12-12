import { Link } from "react-router";
import { Bot, ScrollText } from "lucide-react";
import { PageHeader } from "../../../components/ui/ui";
import { can, useActiveMe } from "../../../lib/auth";
import { formatDateTime } from "../../../lib/format";
import { t } from "../../../lib/i18n";

/** Dashboard: what this session proves about the security mechanisms. Every card links to its page. */
export function HomePage() {
  const me = useActiveMe();
  const u = me.user;
  return (
    <>
      <PageHeader title={t("home.title", { name: u.display_name || u.username })} />
      <div className="cards">
        <Link to="/account" className="card kpi">
          <span className="kpi-label">{t("home.signedInWith")}</span>
          <span className="kpi-value">{me.auth_method}</span>
          <span className="muted">
            {t("home.source")}: {u.source} · {t("home.role")}: {u.role}
          </span>
        </Link>
        <Link to="/account?tab=security" className="card kpi">
          <span className="kpi-label">{t("home.mfa")}</span>
          <span className={`kpi-value ${u.mfa_enabled ? "ok" : "warn"}`}>
            {u.mfa_enabled ? t("state.enabled") : t("state.disabled")}
          </span>
          <span className="muted">
            {t("home.lastLogin")}: {formatDateTime(u.last_login_at)}
          </span>
        </Link>
        <Link to="/account?tab=api-keys" className="card kpi">
          <span className="kpi-label">{t("home.mcp")}</span>
          <span className="kpi-value">/mcp</span>
          <span className="muted">{t("home.mcpHint")}</span>
        </Link>
        {can(me, "assistant:use") ? (
          <Link to="/assistant" className="card kpi">
            <span className="kpi-label">{t("nav.assistant")}</span>
            <span className="kpi-value">
              <Bot size={24} aria-hidden="true" />
            </span>
            <span className="muted">{t("home.assistantHint")}</span>
          </Link>
        ) : null}
        {can(me, "audit:read") ? (
          <Link to="/admin/audit" className="card kpi">
            <span className="kpi-label">{t("nav.audit")}</span>
            <span className="kpi-value">
              <ScrollText size={24} aria-hidden="true" />
            </span>
            <span className="muted">{t("home.auditHint")}</span>
          </Link>
        ) : null}
      </div>
    </>
  );
}
