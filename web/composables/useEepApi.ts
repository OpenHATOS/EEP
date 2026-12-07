export interface FleetStatus {
  api_version: string
  total_endpoints: number
  protected_endpoints: number
  isolated_endpoints: number
  total_active_alerts: number
  generated_at: string
}

export interface EndpointRecord {
  endpoint_id: string
  hostname: string
  os: string
  version: string
  protection_status: 'protected' | 'degraded' | 'isolated'
  active_alert_count: number
  last_seen_at: string
}

export function useEepApi() {
  const config = useRuntimeConfig()
  const baseUrl = String(config.public.apiBase).replace(/\/+$/, '')

  const fetchFleetStatus = () =>
    $fetch<FleetStatus>(`${baseUrl}/api/v1/status`)

  const fetchEndpoints = () =>
    $fetch<EndpointRecord[]>(`${baseUrl}/api/v1/endpoints`)

  return {
    baseUrl,
    fetchFleetStatus,
    fetchEndpoints,
  }
}
