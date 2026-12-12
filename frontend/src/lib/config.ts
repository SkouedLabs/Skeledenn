// Build-time configuration, read in one place. Nothing secret may ever go here: it ships to the browser.
export const config = {
  appName: "Skeledenn",
  version: import.meta.env.VITE_APP_VERSION ?? "0.1.0",
} as const;
