/// <reference types="vite/client" />

interface ImportMetaEnv {
    readonly VITE_ISSUER_BASE?: string;
    readonly VITE_WALLET_PROVIDER_BASE?: string;
}

interface ImportMeta {
    readonly env: ImportMetaEnv;
}
