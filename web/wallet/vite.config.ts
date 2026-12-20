import { defineConfig } from 'vite';
import { VitePWA } from 'vite-plugin-pwa';

export default defineConfig({
    // The wallet PWA is served at its own domain's root
    // (https://ohvea-wallet.fikua.com): no base path.
    base: '/',
    root: '.',
    publicDir: 'public',
    build: {
        outDir: 'dist',
        emptyOutDir: true,
    },
    server: {
        port: 3004,
    },
    plugins: [
        VitePWA({
            registerType: 'autoUpdate',
            scope: '/',
            manifest: {
                name: 'Fikua Ohvea Wallet',
                short_name: 'Wallet',
                description: 'Digital Identity Wallet for Fikua Ohvea',
                theme_color: '#1A4C9C',
                background_color: '#1A1A1A',
                display: 'standalone',
                orientation: 'portrait',
                scope: '/',
                start_url: '/',
                icons: [
                    { src: 'icon-192.png', type: 'image/png', sizes: '192x192' },
                    { src: 'icon-512.png', type: 'image/png', sizes: '512x512', purpose: 'any' },
                    { src: 'favicon.svg', type: 'image/svg+xml', sizes: 'any' },
                ],
            },
            workbox: {
                globPatterns: ['**/*.{js,css,html,svg,woff2}'],
                navigateFallback: '/index.html',
                navigateFallbackDenylist: [/^\/licenses\.txt$/],
                // No API paths to deny: the wallet calls the issuer and the
                // wallet provider directly (different origins), so the
                // service worker never sees those requests.
            },
        }),
    ],
});
