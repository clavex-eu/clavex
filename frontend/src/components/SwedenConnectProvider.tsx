import { downloadFederationCertificate, type FederationCredential } from '@/components/FederationCredentials'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { isAxiosError } from 'axios'
import toast from 'react-hot-toast'
import api, { toArr } from '@/lib/api'
import { Button, Card, Input, Select } from '@/components/ui'

interface Configuration {
  entity_id: string
  acs: string
  issuer: string
  metadata_source: string
  trust_pin: string
  authn_context: string
  sector: string
  signing_ref: string
  next_signing_ref?: string
  next_encryption_ref?: string
  previous_signing_retire_at?: string
  previous_encryption_retire_at?: string
  signing_sha256: string
  encryption_ref: string
  encryption_sha256: string
  want_assertions_signed: boolean
  ui: Record<string, string | number>
}

interface Provider {
  id?: string
  client_id: string
  sql_authority: boolean
  enabled?: boolean
  tombstoned?: boolean
  revision?: number
  security_epoch?: number
  metadata_revision?: number
  metadata_valid_until?: string
  refreshed_at?: string
  configuration: Configuration
  trust_pins?: string[]
  managed_credentials?: FederationCredential[]
  custody?: Record<string, { purpose: string; sha256: string }>
}

interface Enrollment {
  id: string
  user_id: string
  state: string
  expires_at: string
  evidence_reference?: string
  issuer?: string
  subject_format?: string
  assurance?: string
  authenticated_at?: string
}

interface Binding {
  id: string
  user_id: string
  issuer: string
  revoked_at?: string
}

interface Status {
  enrollments: Enrollment[]
  bindings: Binding[]
  audit: { action: string; resource_id: string; created_at: string }[]
}

interface Launch {
  id: string
  challenge: string
  start_url: string
}

const metadataFeed = 'https://md.sandbox.swedenconnect.se/metadata/mdx/role/idp.xml'
const loa = 'http://id.elegnamnden.se/loa/1.0/'
const sector = 'http://id.elegnamnden.se/st/1.0/'
const input = 'w-full rounded-md border border-gray-200 bg-white px-3 py-2 text-sm'

export default function SwedenConnectProvider({ orgId }: { orgId: string }) {
  const root = `/organizations/${orgId}/identity-providers/sweden-connect`
  const queries = useQueryClient()
  const providerQuery = useQuery({
    queryKey: ['sweden-provider', orgId],
    queryFn: async (): Promise<Provider | null> => {
      try {
        return (await api.get<Provider>(root + '/config')).data
      } catch (error) {
        if (isAxiosError(error) && error.response?.status === 404) return null
        throw error
      }
    },
  })
  const provider = providerQuery.data
  const status = useQuery({
    queryKey: ['sweden-enrollment', orgId],
    queryFn: () => api.get<Status>(root + '/enrollments').then((result) => result.data),
    enabled: provider?.sql_authority === true,
  })
  const [draft, setDraft] = useState<{ revision?: number; configuration: Configuration; enabled: boolean }>()
  const [user, setUser] = useState('')
  const [search, setSearch] = useState('')
  const users = useQuery({
    queryKey: ['sweden-enrollment-users', orgId, search],
    queryFn: async () => {
      const result = await api.get(`/organizations/${orgId}/users`, {
        params: { q: search.trim(), limit: 25 },
      })
      return toArr<{ id: string; email: string; is_active: boolean }>(result.data)
        .filter((account) => account.is_active)
    },
    enabled: provider?.sql_authority === true && search.trim().length >= 2,
  })
  const [launch, setLaunch] = useState<Launch>()
  const configuration = draft?.configuration ?? provider?.configuration
  const enabled = draft?.enabled ?? provider?.enabled ?? false

  const operation = useMutation({
    mutationFn: async (action: { path: string; body?: unknown; put?: boolean }) =>
      action.put ? api.put(root + action.path, action.body) : api.post(root + action.path, action.body),
    onSuccess: (result, action) => {
      if (action.path === '/enrollments') setLaunch(result.data as Launch)
      if (!action.path.includes('validate=true')) setDraft(undefined)
      void queries.invalidateQueries({ queryKey: ['sweden-provider', orgId] })
      void queries.invalidateQueries({ queryKey: ['sweden-enrollment', orgId] })
      toast.success(action.path.includes('validate=true') ? 'Configuration validated' : 'Sweden Connect operation completed')
    },
    onError: (error: unknown) => {
      if (isAxiosError(error) && error.response?.status === 409) {
        toast.error('The revision or enrollment state changed. Reload before retrying.')
      } else {
        toast.error('The Sweden Connect operation was rejected.')
      }
    },
  })

  const [replacement, setReplacement] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [overlapHours, setOverlapHours] = useState(1)

  if (providerQuery.isError) return <p role="status" className="mb-4 text-sm text-red-700">Sweden Connect configuration is unavailable.</p>
  if (providerQuery.isPending) return <p role="status">Loading Sweden Connect configuration…</p>
  if (!provider || !configuration) return <p role="status">Sweden Connect is not configured for this organization.</p>
  const managed = configuration.signing_ref.startsWith('managed:') || configuration.encryption_ref.startsWith('managed:')
  const candidates = (provider.managed_credentials ?? []).filter(item => item.state === 'ready' &&
    Date.parse(item.not_after) > Date.now() && ['saml-request-signing', 'saml-decryption'].includes(item.purpose) &&
    ![configuration.signing_ref, configuration.encryption_ref].includes('managed:' + item.id))
  const selected = candidates.find(item => item.id === replacement)
  const staged = selected && (selected.purpose === 'saml-request-signing' ? configuration.next_signing_ref : configuration.next_encryption_ref) === 'managed:' + selected.id

  async function encryptionPreview() {
    try {
      const { data } = await api.get(root + '/credentials/encryption-preview', { responseType: 'blob' })
      const url = URL.createObjectURL(data)
      const a = document.createElement('a')
      a.href = url
      a.download = 'sweden-connect-encryption-candidate.xml'
      a.click()
      URL.revokeObjectURL(url)
    } catch {
      toast.error('Staged metadata is unavailable.')
    }
  }



  const update = (value: Partial<Configuration>, nextEnabled = enabled) =>
    setDraft({ revision: draft?.revision ?? provider.revision, configuration: { ...configuration, ...value }, enabled: nextEnabled })
  const save = (validate: boolean) => operation.mutate({
    path: validate ? '/config?validate=true' : '/config',
    put: true,
    body: { expected_revision: draft?.revision ?? provider.revision, enabled, tombstoned: false, configuration },
  })

  const provisioned = (purpose: string) => Object.entries(provider.custody ?? {}).filter(([, material]) => material.purpose === purpose)
  const stateLabel = provider.tombstoned ? 'Retired' : provider.sql_authority ? (provider.enabled ? 'Enabled' : 'Disabled') : 'Mounted configuration'
  const busy = operation.isPending

  return (
    <Card className="mb-5 p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="font-semibold text-gray-900">Sweden Connect</h2>
        <p className="text-sm text-gray-600">{stateLabel}{provider.revision ? ` · Revision ${provider.revision} · Security epoch ${provider.security_epoch}` : ''}</p>
      </div>
      <dl className="my-4 grid gap-2 text-sm md:grid-cols-2">
        <div className="min-w-0"><dt className="font-medium">SP entity ID</dt><dd className="break-all">{configuration.entity_id}</dd></div>
        <div className="min-w-0"><dt className="font-medium">ACS</dt><dd className="break-all">{configuration.acs}</dd></div>
        <div className="min-w-0"><dt className="font-medium">Application</dt><dd className="break-all">{provider.client_id}</dd></div>
        <div className="min-w-0"><dt className="font-medium">Metadata valid until</dt><dd>{provider.metadata_valid_until ? new Date(provider.metadata_valid_until).toLocaleString() : 'Unknown'}</dd></div>
        <div className="min-w-0"><dt className="font-medium">Trust anchor SHA-256</dt><dd className="break-all">{configuration.trust_pin}</dd></div>
        <div className="min-w-0"><dt className="font-medium">Identity policy</dt><dd>Exact persistent NameID binding</dd></div>
      </dl>

      {!provider.sql_authority && (
        <div className="flex flex-wrap gap-2">
          <Button disabled={busy} onClick={() => operation.mutate({ path: '/import?dry_run=true' })}>Validate mounted import</Button>
          <Button disabled={busy || Boolean(provider.id)} onClick={() => operation.mutate({ path: '/import' })}>Import mounted provider</Button>
          <Button disabled={busy || !provider.id} onClick={() => {
            if (window.confirm('Activate SQL authority after the updated backend is running on every replica?')) {
              operation.mutate({ path: '/activate', body: { expected_revision: provider.revision } })
            }
          }}>Activate SQL authority</Button>
        </div>
      )}

      {provider.sql_authority && !provider.tombstoned && (
        <>
          <details>
            <summary className="cursor-pointer text-sm font-medium">Provider settings</summary>
            <div className="my-3 grid gap-4 md:grid-cols-2">
              <label className="text-sm">Enabled
                <input type="checkbox" className="ml-2" checked={enabled} onChange={(event) => update({}, event.target.checked)} />
              </label>
              <label className="text-sm">Trusted issuer
                <input className={input} value={configuration.issuer} onChange={(event) => update({ issuer: event.target.value })} />
              </label>
              <label className="text-sm">Metadata source
                <select className={input} value={configuration.metadata_source} onChange={(event) => update({ metadata_source: event.target.value })}>
                  <option value="sweden-connect:mounted-feed">Mounted signed feed</option>
                  <option value={metadataFeed}>DIGG Sandbox signed feed</option>
                </select>
              </label>
              <label className="text-sm">Trusted anchor
                <select className={input} value={configuration.trust_pin} onChange={(event) => update({ trust_pin: event.target.value })}>
                  {provider.trust_pins?.map((pin) => <option key={pin}>{pin}</option>)}
                </select>
              </label>
              <label className="text-sm">Authentication context
                <select className={input} value={configuration.authn_context} onChange={(event) => update({ authn_context: event.target.value })}>
                  <option value={loa + 'loa2'}>LoA2</option><option value={loa + 'loa3'}>LoA3</option>
                </select>
              </label>
              <label className="text-sm">Sector
                <select className={input} value={configuration.sector} onChange={(event) => update({ sector: event.target.value })}>
                  <option value={sector + 'private-sector-sp'}>Private</option><option value={sector + 'public-sector-sp'}>Public</option>
                </select>
              </label>
              <label className="text-sm">Signing key
                <select className={input} disabled={managed} value={configuration.signing_ref} onChange={(event) => {
                  const ref = event.target.value
                  update({ signing_ref: ref, signing_sha256: provider.custody?.[ref]?.sha256 })
                }}>
                  {managed && <option value={configuration.signing_ref}>{configuration.signing_ref}</option>}
                  {provisioned('signing').map(([ref]) => <option key={ref}>{ref}</option>)}
                </select>
              </label>
              <label className="text-sm">Encryption key
                <select className={input} disabled={managed} value={configuration.encryption_ref} onChange={(event) => {
                  const ref = event.target.value
                  update({ encryption_ref: ref, encryption_sha256: provider.custody?.[ref]?.sha256 })
                }}>
                  {managed && <option value={configuration.encryption_ref}>{configuration.encryption_ref}</option>}
                  {provisioned('encryption').map(([ref]) => <option key={ref}>{ref}</option>)}
                </select>
              </label>
              <p className="text-sm">Attribute profile · Pseudonymous, no requested attributes</p>
              {Object.entries(configuration.ui).map(([key, value]) => (
                <label key={key} className="text-sm">{key.replace(/([a-z])([A-Z])/g, '$1 $2')}
                  <input className={input} value={value} type={typeof value === 'number' ? 'number' : 'text'}
                    onChange={(event) => update({ ui: { ...configuration.ui, [key]: typeof value === 'number' ? Number(event.target.value) : event.target.value } })} />
                </label>
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button disabled={busy} onClick={() => save(true)}>Validate</Button>
              <Button disabled={busy || !draft} onClick={() => save(false)}>Apply revision</Button>
              <Button disabled={busy} onClick={() => operation.mutate({ path: '/refresh', body: { expected_revision: provider.revision } })}>Refresh metadata</Button>
              {!provider.enabled && <Button disabled={busy} onClick={() => {
                if (window.confirm('Permanently retire this provider and keep its binding history?')) {
                  operation.mutate({ path: '/config', put: true, body: { expected_revision: provider.revision, enabled: false, tombstoned: true, configuration: provider.configuration } })
                }
              }}>Retire provider</Button>}
            </div>
            <p className="mt-2 text-sm text-gray-600">Metadata revision {provider.metadata_revision} · Last updated {provider.refreshed_at ? new Date(provider.refreshed_at).toLocaleString() : 'unknown'}</p>
          </details>
          <section className="mt-5 space-y-3 border-t border-gray-200 pt-4">
            <h3 className="font-medium">Federation credential references</h3>
            <p className="text-xs text-gray-600">Provider ID {provider.id}</p>
            {!managed && <Button variant="secondary" disabled={busy} onClick={() => {
              if (window.confirm('Import the mounted credentials and preserve both registered certificates?')) {
                operation.mutate({ path: '/credentials/import-mounted', body: { expected_revision: provider.revision } })
              }
            }}>Import existing mounted credentials</Button>}
            <dl className="grid gap-2 break-all text-xs md:grid-cols-2">
              <div><dt className="font-medium">Staged signing</dt><dd>{configuration.next_signing_ref || 'None'}</dd></div>
              <div><dt className="font-medium">Staged decryption</dt><dd>{configuration.next_encryption_ref || 'None'}</dd></div>
              {configuration.previous_signing_retire_at && Date.parse(configuration.previous_signing_retire_at) > Date.now() &&
                <div><dt>Signing overlap ends</dt><dd>{new Date(configuration.previous_signing_retire_at).toLocaleString()}</dd></div>}
              {configuration.previous_encryption_retire_at && Date.parse(configuration.previous_encryption_retire_at) > Date.now() &&
                <div><dt>Decryption overlap ends</dt><dd>{new Date(configuration.previous_encryption_retire_at).toLocaleString()}</dd></div>}
            </dl>
            <Select label="Replacement credential" aria-label="Replacement credential" value={replacement}
              onChange={event => { setReplacement(event.target.value); setConfirmed(false) }}>
              <option value="">Select an authorized credential</option>
              {candidates.map(item => <option key={item.id} value={item.id}>{item.purpose} · {item.certificate_sha256.slice(0, 20)}</option>)}
            </Select>
            {selected && <div className="flex flex-wrap items-center gap-2">
              <Button variant="secondary" type="button" onClick={() => downloadFederationCertificate(selected)}>Inspect public certificate</Button>
              {!staged && <Button disabled={busy} onClick={() => operation.mutate({ path: '/credentials/stage', body: {
                expected_revision: provider.revision, credential_id: selected.id, purpose: selected.purpose,
              } })}>Stage replacement</Button>}
              {staged && selected.purpose === 'saml-decryption' && <Button variant="secondary" onClick={() => void encryptionPreview()}>Download candidate metadata</Button>}
            </div>}
            {staged && selected && <div className="space-y-2">
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={confirmed}
                onChange={event => setConfirmed(event.target.checked)} /> The federation has accepted the replacement certificate</label>
              <Input label="Retain previous credential for hours (0–168)" type="number" min={0} max={168} step={1} value={overlapHours}
                onChange={event => setOverlapHours(Number(event.target.value))} />
              <Button disabled={busy || !confirmed || !Number.isInteger(overlapHours) || overlapHours < 0 || overlapHours > 168}
                onClick={() => {
                  if (window.confirm('Activate the accepted replacement credential?')) {
                    operation.mutate({ path: '/credentials/activate', body: {
                      expected_revision: provider.revision, credential_id: selected.id, purpose: selected.purpose,
                      federation_accepted: true, overlap_seconds: overlapHours * 3600,
                    } })
                    setConfirmed(false)
                  }
                }}>Activate replacement</Button>
            </div>}
          </section>


          <section className="mt-5 border-t border-gray-200 pt-4">
            <h3 className="mb-2 font-medium">Identity enrollment</h3>
            <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => {
              event.preventDefault()
              operation.mutate({ path: '/enrollments', body: { user_id: user.trim() } })
            }}>
              <label className="min-w-60 text-sm">
                Find a local user
                <input className={input} type="search" value={search} onChange={(event) => {
                  setSearch(event.target.value)
                  setUser('')
                }} />
              </label>
              <label className="min-w-60 text-sm">
                Local user
                <select className={input} value={user} onChange={(event) => setUser(event.target.value)} required>
                  <option value="">Select a user</option>
                  {users.data?.map((account) => <option key={account.id} value={account.id}>{account.email}</option>)}
                </select>
              </label>
              {users.isError && <p role="status" className="text-sm text-red-700">User search is unavailable. Check your tenant user permissions.</p>}
              <Button type="submit" disabled={busy || !provider.enabled || !user}>Create enrollment</Button>
              <Button type="button" disabled={status.isFetching} onClick={() => void status.refetch()}>Reload identities</Button>
            </form>
            {launch && new URL(launch.start_url).origin === new URL(configuration.acs).origin && (
              <form className="mt-3" method="post" action={launch.start_url} target="_blank" rel="noopener noreferrer" onSubmit={() => window.setTimeout(() => setLaunch(undefined), 0)}>
                <input type="hidden" name="challenge" value={launch.challenge} />
                <Button type="submit">Authenticate upstream</Button>
              </form>
            )}
            {status.isError && <p role="status" className="mt-2 text-sm text-red-700">Enrollment status is unavailable.</p>}
            <ul className="mt-3 divide-y divide-gray-100 text-sm">
              {status.data?.enrollments.map((item) => (
                <li key={item.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <div><p>{item.user_id} · {item.state}</p>
                    {item.evidence_reference && <p className="break-all text-gray-600">{item.issuer} · Verified persistent identity {item.evidence_reference}{item.assurance ? ` · ${item.assurance}` : ''}</p>}
                  </div>
                  {item.state === 'verified' && Date.parse(item.expires_at) > Date.now() && (
                    <div className="flex gap-2">
                      <Button disabled={busy} onClick={() => {
                        if (window.confirm(`Approve the verified identity for local user ${item.user_id}?`)) {
                          operation.mutate({ path: `/enrollments/${item.id}/decision`, body: { approve: true } })
                        }
                      }}>Approve</Button>
                      <Button disabled={busy} onClick={() => operation.mutate({ path: `/enrollments/${item.id}/decision`, body: { approve: false } })}>Reject</Button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
            <h3 className="mt-4 font-medium">External bindings</h3>
            <ul className="divide-y divide-gray-100 text-sm">
              {status.data?.bindings.map((binding) => (
                <li key={binding.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <span>{binding.user_id} · {binding.revoked_at ? 'Revoked' : 'Active'} · {binding.issuer}</span>
                  {!binding.revoked_at && <Button disabled={busy} onClick={() => {
                    if (window.confirm('Revoke this external identity binding for future login?')) {
                      operation.mutate({ path: `/bindings/${binding.id}/revoke` })
                    }
                  }}>Revoke</Button>}
                </li>
              ))}
            </ul>
          </section>
          <details className="mt-4 border-t border-gray-200 pt-4">
            <summary className="cursor-pointer text-sm font-medium">Audit history</summary>
            <ul className="mt-2 text-sm text-gray-600">
              {status.data?.audit.map((event) => (
                <li key={`${event.resource_id}-${event.created_at}`}>{new Date(event.created_at).toLocaleString()} · {event.action} · {event.resource_id}</li>
              ))}
            </ul>
          </details>
        </>
      )}
    </Card>
  )
}
