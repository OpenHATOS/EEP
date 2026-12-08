// Static Nuxt 3 site configured to consume the eep-api Web API.
export default defineNuxtConfig({
  compatibilityDate: '2025-03-01',
  telemetry: false,
  devtools: { enabled: false },
  ssr: false,
  nitro: {
    preset: 'static',
  },
  runtimeConfig: {
    public: {
      apiBase: process.env.NUXT_PUBLIC_API_BASE || 'http://localhost:8080',
    },
  },
  app: {
    head: {
      title: 'OpenHATOS EEP Console',
      meta: [
        { name: 'viewport', content: 'width=device-width, initial-scale=1' },
        { name: 'description', content: 'Enterprise Endpoint Protection Fleet Console' },
      ],
    },
  },
})
