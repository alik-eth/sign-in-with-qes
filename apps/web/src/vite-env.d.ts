/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Base URL of `@siwq/api`. Defaults to http://localhost:8787. */
  readonly VITE_API_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
