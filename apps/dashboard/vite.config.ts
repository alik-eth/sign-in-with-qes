import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The dashboard is served by `apps/api` at `/dashboard` (a `ServeDir` over the
// built bundle, mirroring how `apps/web` is served at `/authorize`). `base`
// makes Vite emit asset URLs as `/dashboard/assets/...` so the bundle resolves
// correctly under that path prefix.
export default defineConfig({
  base: '/dashboard/',
  plugins: [react()],
});
