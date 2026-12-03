import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In dev the browser talks to Vite (5173) and Vite forwards /api to Spring Boot (8080),
// so there is no CORS to configure. For a production build, serve the built files from
// the same origin as the API (or add a CorsConfigurationSource on the Java side).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://localhost:8080', changeOrigin: true },
    },
  },
});
