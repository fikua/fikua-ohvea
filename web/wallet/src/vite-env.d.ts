/// <reference types="vite/client" />

interface ImportMetaEnv {
    readonly VITE_ISSUER_BASE?: string;
    readonly VITE_WALLET_PROVIDER_BASE?: string;
    readonly VITE_TRUST_BASE?: string;
    readonly VITE_ACCESS_CA_LIST_URL?: string;
    readonly VITE_REGISTRATION_CA_LIST_URL?: string;
    readonly VITE_REGISTRY_BASE?: string;
    readonly VITE_CT_LOG_KEYS?: string;
    readonly VITE_REFUSE_UNREGISTERED_ISSUERS?: string;
    readonly VITE_ACCEPT_UNLISTED_ISSUERS?: string;
}

interface ImportMeta {
    readonly env: ImportMetaEnv;
}
