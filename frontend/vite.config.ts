import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "0.0.0.0",
    port: 5173,
    // `npm run dev` outside containers: the backend runs on localhost:8000.
    proxy: { "/api": "http://localhost:8000" },
  },
  build: {
    sourcemap: false,
  },
});
