<script setup lang="ts">
import type { EndpointRecord, FleetStatus } from '~/composables/useEepApi'

const { baseUrl, fetchFleetStatus, fetchEndpoints } = useEepApi()

const fleetStatus = ref<FleetStatus | null>(null)
const endpoints = ref<EndpointRecord[]>([])
const loading = ref(false)
const errorMessage = ref<string | null>(null)

async function refresh() {
  loading.value = true
  errorMessage.value = null
  try {
    const [status, list] = await Promise.all([fetchFleetStatus(), fetchEndpoints()])
    fleetStatus.value = status
    endpoints.value = list
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to reach EEP Web API'
  } finally {
    loading.value = false
  }
}

onMounted(refresh)
</script>

<template>
  <main>
    <header class="header">
      <div>
        <h1>OpenHATOS EEP Console</h1>
        <p class="subtitle">API target: <code>{{ baseUrl }}</code></p>
      </div>
      <button class="btn" :disabled="loading" @click="refresh">
        {{ loading ? 'Refreshing…' : 'Refresh' }}
      </button>
    </header>

    <p v-if="errorMessage" class="error" role="alert">
      Could not load fleet data: {{ errorMessage }}
    </p>

    <section v-if="fleetStatus" class="cards" aria-label="Fleet summary">
      <article class="card">
        <span class="label">Total Endpoints</span>
        <strong class="value">{{ fleetStatus.total_endpoints }}</strong>
      </article>
      <article class="card">
        <span class="label">Protected</span>
        <strong class="value ok">{{ fleetStatus.protected_endpoints }}</strong>
      </article>
      <article class="card">
        <span class="label">Isolated</span>
        <strong class="value warn">{{ fleetStatus.isolated_endpoints }}</strong>
      </article>
      <article class="card">
        <span class="label">Active Alerts</span>
        <strong class="value alert">{{ fleetStatus.total_active_alerts }}</strong>
      </article>
    </section>

    <section class="panel" aria-label="Registered endpoints">
      <h2>Endpoints</h2>
      <p v-if="!loading && endpoints.length === 0" class="empty">
        No endpoints have reported yet. Configure <code>EEP_API_URL</code> on <code>eep-service</code> to start syncing.
      </p>
      <table v-else-if="endpoints.length > 0" class="table">
        <thead>
          <tr>
            <th>Hostname</th>
            <th>OS</th>
            <th>Version</th>
            <th>Status</th>
            <th>Alerts</th>
            <th>Last Seen</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="ep in endpoints" :key="ep.endpoint_id">
            <td>{{ ep.hostname }}</td>
            <td>{{ ep.os }}</td>
            <td>{{ ep.version }}</td>
            <td>
              <span :class="['badge', ep.protection_status]">{{ ep.protection_status }}</span>
            </td>
            <td>{{ ep.active_alert_count }}</td>
            <td>{{ new Date(ep.last_seen_at).toLocaleString() }}</td>
          </tr>
        </tbody>
      </table>
    </section>
  </main>
</template>

<style scoped>
.header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  margin-bottom: 1.5rem;
}

.header h1 {
  margin: 0;
  font-size: 1.75rem;
}

.subtitle {
  margin: 0.25rem 0 0;
  color: #9ba7b4;
  font-size: 0.9rem;
}

.btn {
  background: #2563eb;
  color: #fff;
  border: 0;
  border-radius: 6px;
  padding: 0.55rem 1rem;
  font-weight: 600;
  cursor: pointer;
}

.btn:disabled {
  opacity: 0.6;
  cursor: default;
}

.error {
  background: #3b171b;
  border: 1px solid #f87171;
  color: #fecaca;
  padding: 0.75rem 1rem;
  border-radius: 6px;
}

.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 1rem;
  margin-bottom: 1.5rem;
}

.card {
  background: #131a26;
  border: 1px solid #243044;
  border-radius: 8px;
  padding: 1rem;
  display: flex;
  flex-direction: column;
  gap: 0.4rem;
}

.label {
  color: #9ba7b4;
  font-size: 0.85rem;
}

.value {
  font-size: 1.75rem;
}

.value.ok { color: #34d399; }
.value.warn { color: #fbbf24; }
.value.alert { color: #f87171; }

.panel {
  background: #131a26;
  border: 1px solid #243044;
  border-radius: 8px;
  padding: 1.25rem;
}

.panel h2 {
  margin-top: 0;
  font-size: 1.15rem;
}

.empty {
  color: #9ba7b4;
}

.table {
  width: 100%;
  border-collapse: collapse;
}

.table th,
.table td {
  text-align: left;
  padding: 0.6rem 0.5rem;
  border-bottom: 1px solid #243044;
}

.badge {
  display: inline-block;
  padding: 0.15rem 0.5rem;
  border-radius: 999px;
  font-size: 0.8rem;
  text-transform: uppercase;
  font-weight: 600;
}

.badge.protected { background: #064e3b; color: #6ee7b7; }
.badge.degraded { background: #78350f; color: #fcd34d; }
.badge.isolated { background: #7f1d1d; color: #fca5a5; }
</style>
