import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "tailwindcss";
import autoprefixer from "autoprefixer";

// Tailwind is configured here instead of in tailwind.config.js / postcss.config.js,
// so run.py's list of build inputs (src, index.html, package*.json, vite.config.js)
// still covers everything that changes the built page.
const here = path.dirname(fileURLToPath(import.meta.url)).replaceAll("\\", "/");

export default defineConfig({
  plugins: [react()],
  css: {
    postcss: {
      plugins: [
        tailwindcss({
          content: [`${here}/index.html`, `${here}/src/**/*.{js,jsx}`],
          theme: {
            extend: {
              colors: {
                sun: "#ffd60a", // brand yellow, medium risk
                coral: "#ff6b6b", // high risk, "at risk"
                mint: "#4ade80", // good, fixed
                "mint-soft": "#dcfce7",
                lemon: "#fef9c3",
                sky: "#dbeafe",
                lowrisk: "#93c5fd",
                ink: "#000000",
              },
              fontFamily: {
                sans: ['"Geist Variable"', "system-ui", "Segoe UI", "Roboto", "sans-serif"],
                mono: ['"Geist Mono Variable"', "ui-monospace", "Consolas", "monospace"],
              },
              boxShadow: {
                hard: "4px 4px 0 0 #000",
                "hard-lg": "6px 6px 0 0 #000",
                "hard-sm": "2px 2px 0 0 #000",
              },
              keyframes: {
                "fade-up": {
                  from: { opacity: "0", transform: "translateY(8px)" },
                  to: { opacity: "1", transform: "translateY(0)" },
                },
                stripes: { from: { backgroundPosition: "0 0" }, to: { backgroundPosition: "40px 0" } },
                "drawer-in": { from: { transform: "translateX(100%)" }, to: { transform: "translateX(0)" } },
                "pop-in": {
                  from: { opacity: "0", transform: "scale(0.96)" },
                  to: { opacity: "1", transform: "scale(1)" },
                },
              },
              animation: {
                "fade-up": "fade-up 0.35s ease-out both",
                stripes: "stripes 1s linear infinite",
                "drawer-in": "drawer-in 0.25s ease-out both",
                "pop-in": "pop-in 0.2s ease-out both",
              },
            },
          },
        }),
        autoprefixer(),
      ],
    },
  },
  server: {
    // During development (npm run dev) the page runs on port 5173 and
    // forwards /api calls to the Python server (python -m netchecks.web).
    proxy: {
      "/api": "http://127.0.0.1:8000",
    },
  },
});
