import en from "../locales/en.json";

type Messages = typeof en;
export type MessageKey = keyof Messages;

const messages: Messages = en;

/** Translate a key; `{name}` placeholders are replaced by `vars.name`. */
export function t(key: MessageKey, vars: Record<string, string | number> = {}): string {
  return messages[key].replace(/\{(\w+)\}/g, (_, name: string) => String(vars[name] ?? `{${name}}`));
}
