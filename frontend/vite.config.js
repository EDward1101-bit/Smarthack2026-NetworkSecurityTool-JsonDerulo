import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// During development (npm run dev) the page runs on port 5173 and
// forwards /api calls to the Python server (python -m netchecks.web).
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8000",
    },
  },
});
