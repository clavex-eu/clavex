import { useQueries, useQuery } from '@tanstack/react-query'
import { isAxiosError } from 'axios'
import api from '@/lib/api'

export interface DirectoryProvider {
  id: string
  name: string
  provider_type: string
  lifecycle_supported?: boolean
  client_id: string
  authorization_url: string
  token_url: string
  userinfo_url: string | null
  scopes: string
  email_claim: string
  first_name_claim: string
  last_name_claim: string
  is_active: boolean
  allow_jit: boolean
  roles_claim: string | null
  role_claim_mappings: Record<string, string>
  apple_team_id?: string | null
  apple_key_id?: string | null
  managed_by?: string | null
  managed_ref?: string | null
}

export const schemes = [
  { id: 'spid', name: 'SPID', territory: 'Italy', protocol: 'SAML 2.0', ownership: 'Shared platform registration', detail: 'Organization activation, authentication levels and attribute policy.' },
  { id: 'cie', name: 'CIE', territory: 'Italy', protocol: 'OIDC', ownership: 'Organization registration', detail: 'Carta d’Identità Elettronica broker registrations.' },
  { id: 'bundid', name: 'BundID', territory: 'Germany', protocol: 'OIDC / SAML 2.0', ownership: 'Organization registration', detail: 'Manage the OIDC broker and SAML service provider separately.' },
  { id: 'sweden-connect', name: 'Sweden Connect', territory: 'Sweden', protocol: 'SAML 2.0', ownership: 'Organization integration · platform custody', detail: 'Federation configuration and supervised external identity enrollment.' },
  { id: 'eidas', name: 'eIDAS', territory: 'European Union', protocol: 'SAML 2.0', ownership: 'Organization registration', detail: 'National node federation and relying party metadata.' },
] as const

export type Scheme = typeof schemes[number]['id']
export const isNationalBroker = (provider: DirectoryProvider) => provider.provider_type === 'cie' || provider.provider_type === 'bundid'

export const orgPath = (orgId: string) => '/organizations/' + orgId
export const providerPath = (orgId: string) => orgPath(orgId) + '/identity-providers'

export async function getOptionalConfig<T>(path: string): Promise<T | null> {
  try {
    return (await api.get<T>(path)).data
  } catch (error) {
    if (isAxiosError(error) && error.response?.status === 404) return null
    throw error
  }
}

export function useDirectoryProviders(orgId: string) {
  return useQuery({
    queryKey: ['idps', orgId],
    queryFn: async () => (await api.get<DirectoryProvider[] | null>(providerPath(orgId))).data ?? [],
  })
}

export const nationalConfigKey = (orgId: string, scheme: string) => ['national-config', orgId, scheme]
export const swedenKey = (orgId: string) => ['sweden-provider', orgId]

interface SchemeConfig {
  is_active?: boolean
  enabled?: boolean
  tombstoned?: boolean
  sql_authority?: boolean
  environment?: string
  configuration?: { issuer?: string }
}

export interface ProviderSummary {
  id: string
  scheme: Scheme
  name: string
  protocol: string
  ownership: string
  environment?: string
  status: 'Enabled' | 'Disabled' | 'Mounted' | 'Retired'
  tab: string
}

export function brokerEnvironment(provider: DirectoryProvider) {
  const url = provider.authorization_url
  if (provider.provider_type === 'cie') {
    if (url.startsWith('https://preproduzione.idserver.servizicie.interno.gov.it/')) return 'Preproduction'
    if (url.startsWith('https://idserver.servizicie.interno.gov.it/')) return 'Production'
  }
  if (provider.provider_type === 'bundid') {
    if (url.startsWith('https://int.id.bund.de/')) return 'Integration'
    if (url.startsWith('https://id.bund.de/')) return 'Production'
  }
}

export function useNationalInventory(orgId: string) {
  const directory = useDirectoryProviders(orgId)
  const definitions = [
    { scheme: 'spid', name: 'SPID', path: '/spid/config', tab: 'configuration' },
    { scheme: 'bundid', name: 'BundID SAML', path: '/bundid-saml/config', tab: 'saml' },
    { scheme: 'eidas', name: 'eIDAS Node', path: '/eidas', tab: 'configuration' },
    { scheme: 'sweden-connect', name: 'Sweden Connect', path: '/identity-providers/sweden-connect/config', tab: 'configuration' },
  ] as const
  const results = useQueries({
    queries: definitions.map(({ scheme, path }) => ({
      queryKey: scheme === 'sweden-connect' ? swedenKey(orgId) : nationalConfigKey(orgId, scheme),
      queryFn: () => getOptionalConfig<SchemeConfig>(orgPath(orgId) + path),
      retry: false,
    })),
  })
  const rows: ProviderSummary[] = (directory.data ?? []).filter(isNationalBroker).map(provider => ({
    id: provider.id,
    scheme: provider.provider_type === 'cie' ? 'cie' : 'bundid',
    name: provider.name,
    protocol: 'OIDC',
    ownership: 'Organization registration',
    environment: brokerEnvironment(provider),
    status: provider.is_active ? 'Enabled' : 'Disabled',
    tab: 'broker',
  }))
  results.forEach((result, index) => {
    const config = result.data
    if (!config) return
    const { scheme, name, tab } = definitions[index]
    const entry = schemes.find(item => item.id === scheme)!
    const status = config.tombstoned ? 'Retired' : config.is_active || config.enabled ? 'Enabled'
      : scheme === 'sweden-connect' && !config.sql_authority ? 'Mounted' : 'Disabled'
    rows.push({
      id: scheme,
      scheme,
      name,
      tab,
      protocol: 'SAML 2.0',
      ownership: entry.ownership,
      environment: config.environment ?? (config.configuration?.issuer === 'https://ref.sandbox.swedenconnect.se/idp' ? 'Sandbox' : undefined),
      status,
    })
  })
  return {
    rows,
    directory,
    loading: directory.isPending || results.some(result => result.isPending),
    failed: [directory.isError && 'OIDC providers', ...results.map((result, index) => result.isError && definitions[index].name)].filter(Boolean),
  }
}
