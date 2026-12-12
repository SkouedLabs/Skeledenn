import { NavLink } from "react-router";
import { config } from "../../lib/config";

/** Splits a name such as "Skeledenn" into its first capitalised word and the rest. */
export function splitWordmark(name: string): [string, string] {
  const match = /^([A-Z][a-z]+)(.*)$/.exec(name);
  return match ? [match[1], match[2]] : [name, ""];
}

/**
 * Logo mark and wordmark. The first word takes the brand gradient and the rest the text colour,
 * the same two-tone treatment as the XenoProxy wordmark. Rendered as text so the name stays
 * editable without regenerating an image.
 */
export function BrandWordmark({ large = false }: { large?: boolean }) {
  const [first, rest] = splitWordmark(config.appName);
  const size = large ? 64 : 34;
  return (
    <span className="inline-flex items-center gap-2.5">
      <img src="/logo-mark.png" alt="" width={size} height={size} className="shrink-0" />
      <span className={`${large ? "text-4xl" : "text-[1.05rem]"} font-bold leading-none tracking-[-0.02em]`}>
        <span className="bg-linear-to-r from-accent-from to-accent-to bg-clip-text text-transparent">{first}</span>
        <span className="text-content">{rest}</span>
      </span>
    </span>
  );
}

export function BrandLink() {
  return (
    <NavLink to="/" className="rounded-lg outline-none focus-visible:shadow-focus">
      <BrandWordmark />
    </NavLink>
  );
}
