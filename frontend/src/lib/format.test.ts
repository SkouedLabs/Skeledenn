import { describe, expect, it } from "vitest";
import { formatDateTime, safeNext } from "./format";
import { t } from "./i18n";

describe("safeNext (open redirect guard)", () => {
  it.each([
    [null, "/"],
    ["", "/"],
    ["https://evil.example", "/"],
    ["//evil.example", "/"],
    ["/\\evil.example", "/"],
    ["javascript:alert(1)", "/"],
    ["/account?tab=api-keys", "/account?tab=api-keys"],
  ])("%s -> %s", (input, expected) => {
    expect(safeNext(input)).toBe(expected);
  });
});

describe("formatDateTime", () => {
  it("renders a dash for missing or invalid values", () => {
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime("not a date")).toBe("—");
  });
});

describe("t", () => {
  it("replaces placeholders", () => {
    expect(t("home.title", { name: "Ada" })).toBe("Welcome, Ada");
  });
});
