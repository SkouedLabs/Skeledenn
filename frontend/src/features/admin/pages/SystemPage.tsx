import { ErrorBanner, PageHeader, Skeleton, useLoad } from "../../../components/ui/ui";
import { api } from "../../../lib/api-client";
import { config } from "../../../lib/config";
import { t } from "../../../lib/i18n";

type System = {
  environment: string;
  crypto_self_test: boolean;
  admin_mfa_enforced: boolean;
  oidc: { enabled: boolean; issuer: string; client_id: string };
  ldap: { enabled: boolean; server: string; base_dn: string };
  llm: { provider: string; model: string; agent_enabled: boolean };
  mcp: { enabled: boolean; admin_enabled: boolean };
};

function Flag({ on }: { on: boolean }) {
  return <span className={on ? "badge badge-ok" : "badge"}>{on ? t("state.enabled") : t("state.disabled")}</span>;
}

/** Read-only view of the effective security configuration (no secret is ever returned by the API). */
export function SystemPage() {
  const { data: s, error, loading, reload } = useLoad((signal) => api<System>("/admin/system", { signal }), []);
  return (
    <>
      <PageHeader title={t("nav.system")} crumbs={[{ label: t("nav.admin") }, { label: t("nav.system") }]} />
      {loading && !s ? <Skeleton lines={6} /> : null}
      <ErrorBanner error={error} onRetry={reload} />
      {s ? (
        <div className="cards">
          <section className="card">
            <h2>{t("system.core")}</h2>
            <dl className="dl">
              <dt>{t("system.environment")}</dt>
              <dd>{s.environment}</dd>
              <dt>{t("system.version")}</dt>
              <dd>{config.version}</dd>
              <dt>{t("system.crypto")}</dt>
              <dd>
                <span className={s.crypto_self_test ? "badge badge-ok" : "badge badge-danger"}>
                  {s.crypto_self_test ? "OK" : "FAILED"}
                </span>
              </dd>
              <dt>{t("system.adminMfa")}</dt>
              <dd>
                <Flag on={s.admin_mfa_enforced} />
              </dd>
            </dl>
          </section>
          <section className="card">
            <h2>OIDC</h2>
            <dl className="dl">
              <dt>{t("users.status")}</dt>
              <dd>
                <Flag on={s.oidc.enabled} />
              </dd>
              <dt>{t("system.issuer")}</dt>
              <dd className="break">{s.oidc.issuer || "-"}</dd>
              <dt>{t("system.clientId")}</dt>
              <dd>{s.oidc.client_id || "-"}</dd>
            </dl>
          </section>
          <section className="card">
            <h2>LDAPS</h2>
            <dl className="dl">
              <dt>{t("users.status")}</dt>
              <dd>
                <Flag on={s.ldap.enabled} />
              </dd>
              <dt>{t("system.server")}</dt>
              <dd className="break">{s.ldap.server || "-"}</dd>
              <dt>{t("system.baseDn")}</dt>
              <dd className="break">{s.ldap.base_dn || "-"}</dd>
            </dl>
          </section>
          <section className="card">
            <h2>{t("system.llm")}</h2>
            <dl className="dl">
              <dt>{t("system.provider")}</dt>
              <dd>{s.llm.provider || "-"}</dd>
              <dt>{t("system.model")}</dt>
              <dd>{s.llm.model || "-"}</dd>
              <dt>{t("system.agent")}</dt>
              <dd>
                <Flag on={s.llm.agent_enabled} />
              </dd>
            </dl>
          </section>
          <section className="card">
            <h2>MCP</h2>
            <dl className="dl">
              <dt>/mcp</dt>
              <dd>
                <Flag on={s.mcp.enabled} />
              </dd>
              <dt>/mcp/admin</dt>
              <dd>
                <Flag on={s.mcp.admin_enabled} />
              </dd>
            </dl>
          </section>
        </div>
      ) : null}
    </>
  );
}
