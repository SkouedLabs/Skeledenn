import { useState } from "react";
import { useSearchParams } from "react-router";
import { Banner, Button, EmptyState, ErrorBanner, PageHeader, Skeleton, useLoad } from "../../../components/ui/ui";
import { api } from "../../../lib/api-client";
import { formatDateTime } from "../../../lib/format";
import { t } from "../../../lib/i18n";

type AuditEvent = {
  id: number;
  ts: string;
  actor: string | null;
  action: string;
  target: string | null;
  outcome: string;
  ip: string | null;
  request_id: string | null;
  details: Record<string, unknown>;
};

type Verify = { ok: boolean; events: number; first_broken_id: number | null; last_hash: string | null };

export function AuditPage() {
  const [params, setParams] = useSearchParams();
  const action = params.get("action") ?? "";
  const { data, error, loading, reload } = useLoad(
    (signal) =>
      api<AuditEvent[]>(`/admin/audit?limit=200${action ? `&action=${encodeURIComponent(action)}` : ""}`, { signal }),
    [action],
  );
  const [verify, setVerify] = useState<Verify | null>(null);
  const [verifyError, setVerifyError] = useState<unknown>(null);
  const [verifying, setVerifying] = useState(false);

  async function runVerify() {
    setVerifying(true);
    setVerifyError(null);
    try {
      setVerify(await api<Verify>("/admin/audit/verify"));
    } catch (err) {
      setVerifyError(err);
    } finally {
      setVerifying(false);
    }
  }

  return (
    <>
      <PageHeader
        title={t("nav.audit")}
        crumbs={[{ label: t("nav.admin") }, { label: t("nav.audit") }]}
        action={
          <Button onClick={runVerify} loading={verifying}>
            {t("audit.verify")}
          </Button>
        }
      />
      <ErrorBanner error={verifyError} />
      {verify ? (
        verify.ok ? (
          <Banner kind="success">{t("audit.chainOk", { n: verify.events })}</Banner>
        ) : (
          <div className="banner banner-error" role="alert">
            {t("audit.chainBroken", { id: verify.first_broken_id ?? "?" })}
          </div>
        )
      ) : null}
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          const value = String(new FormData(e.currentTarget).get("action") ?? "").trim();
          setParams(value ? { action: value } : {});
        }}
      >
        <input
          name="action"
          type="search"
          defaultValue={action}
          placeholder={t("audit.filter")}
          aria-label={t("audit.filter")}
          maxLength={64}
        />
        <Button type="submit">{t("action.search")}</Button>
        <Button variant="ghost" onClick={reload}>
          {t("action.refresh")}
        </Button>
      </form>
      {loading && !data ? <Skeleton lines={6} /> : null}
      <ErrorBanner error={error} onRetry={reload} />
      {data && data.length === 0 ? <EmptyState title={t("audit.empty")} /> : null}
      {data && data.length > 0 ? (
        <table className="table">
          <thead>
            <tr>
              <th>{t("audit.time")}</th>
              <th>{t("audit.actor")}</th>
              <th>{t("audit.action")}</th>
              <th>{t("audit.outcome")}</th>
              <th>{t("sessions.ip")}</th>
              <th>{t("audit.details")}</th>
            </tr>
          </thead>
          <tbody>
            {data.map((e) => (
              <tr key={e.id}>
                <td>{formatDateTime(e.ts)}</td>
                <td>{e.actor ?? "-"}</td>
                <td>
                  <code>{e.action}</code>
                </td>
                <td>
                  <span className={e.outcome === "success" ? "badge badge-ok" : "badge badge-danger"}>{e.outcome}</span>
                </td>
                <td>{e.ip ?? "-"}</td>
                <td className="truncate" title={e.request_id ?? undefined}>
                  {Object.keys(e.details).length ? JSON.stringify(e.details) : ""}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </>
  );
}
