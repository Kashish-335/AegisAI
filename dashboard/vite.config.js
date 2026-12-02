import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// dev mein /api aur /v1 FastAPI (port 8000) ko proxy hote hain
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://localhost:8000", "/v1": "http://localhost:8000" } },
});
