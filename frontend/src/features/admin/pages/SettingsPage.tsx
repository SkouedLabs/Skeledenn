import { useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { Bot, BrainCircuit, Globe, KeyRound, Plug, ShieldCheck, Users, type LucideIcon } from "lucide-react";
import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Field,
  PageHeader,
  Skeleton,
  Toggle,
  useLoad,
  useToast,
} from "../../../components/ui/ui";
import { api } from "../../../lib/api-client";
import { can, useActiveMe } from "../../../lib/auth";
import { formatDateTime } from "../../../lib/format";
import { t, type MessageKey } from "../../../lib/i18n";

type Kind = "bool" | "text" | "number" | "secret" | "select" | "list" | "textarea";
type Section = "security" | "oidc" | "ldap" | "llm" | "assistant" | "mcp" | "network";
type Values = Record<string, string | number | boolean | string[] | null>;
type Step = { name: string; ok: boolean; detail: string };
type FieldSpec = { name: string; kind: Kind; options?: string[] };

const FIELDS: Record<Section, FieldSpec[]> = {
  security: [
    { name: "admin_mfa_enforced", kind: "bool" },
    { name: "session_idle_minutes", kind: "number" },
    { name: "session_absolute_hours", kind: "number" },
    { name: "admin_session_idle_minutes", kind: "number" },
    { name: "admin_session_absolute_hours", kind: "number" },
  ],
  oidc: [
    { name: "enabled", kind: "bool" },
    { name: "issuer", kind: "text" },
    { name: "client_id", kind: "text" },
    { name: "client_secret", kind: "secret" },
    { name: "scopes", kind: "text" },
    { name: "username_claim", kind: "text" },
    { name: "name_claim", kind: "text" },
    { name: "email_claim", kind: "text" },
    { name: "groups_claim", kind: "text" },
    { name: "admin_group", kind: "text" },
    { name: "allowed_group", kind: "text" },
    { name: "ca_file", kind: "text" },
    { name: "browser_base_url", kind: "text" },
  ],
  ldap: [
    { name: "enabled", kind: "bool" },
    { name: "server_url", kind: "text" },
    { name: "ca_file", kind: "text" },
    { name: "bind_dn", kind: "text" },
    { name: "bind_password", kind: "secret" },
    { name: "base_dn", kind: "text" },
    { name: "user_filter", kind: "text" },
    { name: "username_attr", kind: "text" },
    { name: "display_name_attr", kind: "text" },
    { name: "email_attr", kind: "text" },
    { name: "admin_group", kind: "text" },
    { name: "allowed_group", kind: "text" },
    { name: "timeout_seconds", kind: "number" },
  ],
  llm: [
    { name: "provider", kind: "select", options: ["none", "ollama", "openai"] },
    { name: "base_url", kind: "text" },
    { name: "model", kind: "text" },
    { name: "api_key", kind: "secret" },
    { name: "ca_file", kind: "text" },
    { name: "timeout_seconds", kind: "number" },
  ],
  assistant: [{ name: "agent_enabled", kind: "bool" }],
  mcp: [
    { name: "enabled", kind: "bool" },
    { name: "admin_enabled", kind: "bool" },
  ],
  network: [
    { name: "public_url", kind: "text" },
    { name: "allowed_origins", kind: "list" },
    { name: "trusted_proxy_count", kind: "number" },
    { name: "max_body_bytes", kind: "number" },
    { name: "allow_private_egress", kind: "bool" },
    { name: "ca_bundle_pem", kind: "textarea" },
  ],
};

const SECTION_ICONS: Record<Section, LucideIcon> = {
  security: ShieldCheck,
  oidc: KeyRound,
  ldap: Users,
  llm: BrainCircuit,
  assistant: Bot,
  mcp: Plug,
  network: Globe,
};
const SECTIONS = Object.keys(SECTION_ICONS) as Section[];
const INPUT =
  "h-9 w-full rounded-lg border border-border-strong bg-bg px-3 text-sm text-content outline-none transition-colors hover:border-faint focus:border-primary focus:shadow-focus disabled:opacity-50";

const label = (name: string) => t(`settings.f.${name}` as MessageKey);

function SectionForm({
  section,
  initial,
  writable,
  onSaved,
}: {
  section: Section;
  initial: Values;
  writable: boolean;
  onSaved: (v: Values) => void;
}) {
  const toast = useToast();
  const [values, setValues] = useState<Values>(initial);
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [clear, setClear] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [steps, setSteps] = useState<Step[] | null>(null);

  useEffect(() => {
    setValues(initial);
    setSecrets({});
    setClear({});
    setError(null);
    setSteps(null);
  }, [section, initial]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const body: Values = {};
    for (const f of FIELDS[section]) {
      if (f.kind === "secret") {
        body[f.name] = secrets[f.name] ?? "";
        if (clear[f.name]) body[`${f.name}_clear`] = true;
      } else if (f.kind === "list") {
        body[f.name] = String(values[f.name] ?? "")
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean);
      } else body[f.name] = values[f.name] ?? null;
    }
    try {
      onSaved(await api<Values>(`/admin/settings/${section}`, { method: "PUT", body }));
      toast(t("settings.saved"));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function test() {
    setBusy(true);
    setError(null);
    try {
      const result = await api<{ steps: Step[] }>("/admin/settings/ldap/test", { method: "POST", body: {} });
      setSteps(result.steps);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const failed = steps?.find((s) => !s.ok);
  return (
    <form className="flex flex-col gap-6" onSubmit={(e) => void submit(e)} noValidate>
      <ErrorBanner error={error} />
      <div className="grid gap-x-6 gap-y-5 md:grid-cols-2">
        {FIELDS[section].map((f) => {
          const text = label(f.name);
          const id = `settings-${section}-${f.name}`;
          if (f.kind === "bool") {
            return (
              <div
                key={f.name}
                className="flex items-center justify-between gap-4 rounded-lg border border-border-subtle bg-surface-raised px-4 py-3 md:col-span-2"
              >
                <span className="text-sm text-content">{text}</span>
                <Toggle
                  label={text}
                  disabled={!writable}
                  checked={values[f.name] === true}
                  onChange={(next) => setValues({ ...values, [f.name]: next })}
                />
              </div>
            );
          }
          if (f.kind === "select") {
            return (
              <div key={f.name} className="flex flex-col gap-1.5">
                <label htmlFor={id} className="text-sm font-medium text-content">
                  {text}
                </label>
                <select
                  id={id}
                  className={INPUT}
                  disabled={!writable}
                  value={String(values[f.name] ?? "")}
                  onChange={(e) => setValues({ ...values, [f.name]: e.target.value })}
                >
                  {(f.options ?? []).map((option) => (
                    <option key={option} value={option}>
                      {t(`settings.provider.${option}` as MessageKey)}
                    </option>
                  ))}
                </select>
              </div>
            );
          }
          if (f.kind === "secret") {
            const isSet = values[`${f.name}_set`] === true;
            return (
              <div key={f.name} className="flex flex-col gap-2">
                <Field
                  label={text}
                  type="password"
                  autoComplete="new-password"
                  disabled={!writable || clear[f.name]}
                  value={secrets[f.name] ?? ""}
                  onChange={(e) => setSecrets({ ...secrets, [f.name]: e.target.value })}
                  hint={isSet ? t("settings.secretSet") : t("settings.secretNone")}
                />
                {isSet && writable ? (
                  <label className="flex items-center gap-2 text-sm text-muted">
                    <input
                      type="checkbox"
                      className="size-4 accent-primary"
                      checked={clear[f.name] === true}
                      onChange={(e) => setClear({ ...clear, [f.name]: e.target.checked })}
                    />
                    {t("settings.clearSecret")}
                  </label>
                ) : null}
              </div>
            );
          }
          if (f.kind === "list" || f.kind === "textarea") {
            const raw = values[f.name];
            return (
              <div key={f.name} className="flex flex-col gap-1.5 md:col-span-2">
                <label htmlFor={id} className="text-sm font-medium text-content">
                  {text}
                </label>
                <textarea
                  id={id}
                  rows={f.kind === "list" ? 3 : 8}
                  spellCheck={false}
                  className={`${INPUT} h-auto py-2 font-mono text-xs`}
                  disabled={!writable}
                  value={Array.isArray(raw) ? raw.join("\n") : String(raw ?? "")}
                  onChange={(e) => setValues({ ...values, [f.name]: e.target.value })}
                />
                <span className="text-xs text-faint">{t(`settings.hint.${f.name}` as MessageKey)}</span>
              </div>
            );
          }
          return (
            <Field
              key={f.name}
              label={text}
              type={f.kind === "number" ? "number" : "text"}
              disabled={!writable}
              value={String(values[f.name] ?? "")}
              onChange={(e) =>
                setValues({ ...values, [f.name]: f.kind === "number" ? Number(e.target.value) : e.target.value })
              }
            />
          );
        })}
      </div>

      {steps ? (
        <div
          aria-live="polite"
          className={`rounded-lg border p-3.5 text-sm ${
            failed ? "border-danger/30 bg-danger-soft" : "border-success/30 bg-success-soft"
          }`}
        >
          <ul className="flex flex-col gap-2">
            {steps.map((s) => (
              <li key={s.name} className="flex flex-wrap items-center gap-2">
                <Badge tone={s.ok ? "ok" : "danger"}>{s.ok ? "OK" : "FAIL"}</Badge>
                <span className="text-content">{s.name}</span>
                {s.detail ? <span className="text-muted">· {s.detail}</span> : null}
              </li>
            ))}
          </ul>
          <p className="mt-3 font-medium text-content">
            {failed ? t("settings.testFailed", { detail: failed.name }) : t("settings.testOk")}
          </p>
        </div>
      ) : null}

      {writable ? (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border-subtle pt-5">
          <div>
            {section === "ldap" ? (
              <Button onClick={() => void test()} disabled={busy}>
                {t("settings.test")}
              </Button>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {initial._updated_at ? (
              <p className="text-xs text-faint">
                {t("settings.updatedBy", {
                  user: String(initial._updated_by ?? ""),
                  date: formatDateTime(String(initial._updated_at)),
                })}
              </p>
            ) : null}
            <Button type="submit" variant="primary" loading={busy}>
              {t("settings.save")}
            </Button>
          </div>
        </div>
      ) : null}
    </form>
  );
}

/** Settings stored in the database: environment values are the defaults, saved values win. */
export function SettingsPage() {
  const me = useActiveMe();
  const writable = can(me, "settings:write");
  const [params, setParams] = useSearchParams();
  const current: Section = SECTIONS.find((s) => s === params.get("section")) ?? "security";
  const { data, error, loading, reload } = useLoad(
    (signal) => api<Record<Section, Values>>("/admin/settings", { signal }),
    [],
  );
  const [saved, setSaved] = useState<Partial<Record<Section, Values>>>({});
  const values = saved[current] ?? data?.[current];
  const Icon = SECTION_ICONS[current];

  return (
    <div className="max-w-6xl">
      <PageHeader
        title={t("nav.settings")}
        crumbs={[{ label: t("nav.admin") }, { label: t("nav.settings") }]}
        description={t("settings.intro")}
      />
      <div className="grid gap-5 md:grid-cols-[232px_minmax(0,1fr)]">
        <nav
          aria-label={t("settings.sections")}
          className="md:sticky md:top-[calc(var(--topbar-h)+1.25rem)] md:self-start"
        >
          <div role="tablist" aria-orientation="vertical" className="flex gap-1 overflow-x-auto pb-1 md:flex-col">
            {SECTIONS.map((s) => {
              const SectionIcon = SECTION_ICONS[s];
              const active = s === current;
              return (
                <button
                  key={s}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setParams({ section: s })}
                  className={`relative flex w-full shrink-0 items-center gap-2.5 whitespace-nowrap rounded-lg px-3 py-2 text-left text-sm transition-colors ${
                    active
                      ? "bg-primary-soft font-medium text-primary"
                      : "text-muted hover:bg-surface-hover hover:text-content"
                  }`}
                >
                  <span
                    aria-hidden="true"
                    className={`absolute left-0 top-1/2 hidden h-5 w-[3px] -translate-y-1/2 rounded-r-pill bg-primary transition-opacity md:block ${
                      active ? "opacity-100" : "opacity-0"
                    }`}
                  />
                  <SectionIcon className="size-4 shrink-0" aria-hidden="true" />
                  {t(`settings.${s}` as MessageKey)}
                </button>
              );
            })}
          </div>
        </nav>

        <div className="min-w-0">
          {loading && !data ? <Skeleton lines={6} /> : null}
          <ErrorBanner error={error} onRetry={reload} />
          {values ? (
            <Card
              title={t(`settings.${current}` as MessageKey)}
              description={t(`settings.desc.${current}` as MessageKey)}
              icon={<Icon aria-hidden="true" />}
            >
              <SectionForm
                section={current}
                initial={values}
                writable={writable}
                onSaved={(v) => setSaved((s) => ({ ...s, [current]: v }))}
              />
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
}
