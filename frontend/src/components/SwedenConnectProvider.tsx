import { confirmAction } from '@/components/ui/ConfirmationHost'
import { downloadFederationCertificate, type FederationCredential } from '@/components/FederationCredentials'
import { useState } from 'react'
import { isAxiosError } from 'axios'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FederatedIdentityAudit, FederatedIdentityLifecycle, FederationSelfServiceControl, type Enrollment, type Binding, type IdentityAuditEntry } from '@/components/FederatedIdentityLifecycle'
import { getOptionalConfig, swedenKey } from '@/lib/federationProviders'
import toast from 'react-hot-toast'
import api from '@/lib/api'
import { Button, Card, Input, Select } from '@/components/ui'

interface Configuration {
  entity_id: string
  acs: string
  issuer: string
  metadata_source: string
  trust_pin: string
  identity_policy: "binding-only" | "jit"
  self_service_linking?: boolean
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

interface Status {
  enrollments: Enrollment[]
  bindings: Binding[]
  audit: IdentityAuditEntry[]
}

interface Launch {
  id: string
  challenge: string
  start_url: string
}

const metadataFeed = 'https://md.sandbox.swedenconnect.se/metadata/mdx/role/idp.xml'
const loa = 'http://id.elegnamnden.se/loa/1.0/'
const sector = 'http://id.elegnamnden.se/st/1.0/'
const input = "w-full rounded-md border border-gray-200 bg-[var(--ui-surface)] px-3 py-2 text-sm"

export default function SwedenConnectProvider({ orgId, section }: { orgId: string; section: 'configuration' | 'identities' | 'audit' | 'metadata' }) {
  const root = `/organizations/${orgId}/identity-providers/sweden-connect`
  const queries = useQueryClient()
  const providerQuery = useQuery({
    queryKey: swedenKey(orgId),
    queryFn: () => getOptionalConfig<Provider>(root + '/config'),
    retry: false,
  })
  const provider = providerQuery.data
  const status = useQuery({
    queryKey: ['sweden-enrollment', orgId],
    queryFn: () => api.get<Status>(root + '/enrollments').then((result) => result.data),
    enabled: provider?.sql_authority === true && (section === 'identities' || section === 'audit'),
  })
  const [draft, setDraft] = useState<{ revision?: number; configuration: Configuration; enabled: boolean }>()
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
  if (!provider || !configuration) return <Card className="p-5 text-sm text-gray-700">Sweden Connect requires a platform-provisioned registration and custody references for this organization.</Card>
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

  if (section === 'metadata') {
    const metadataURL = new URL('/swedenconnect/metadata', configuration.acs)
    return <Card className="space-y-3 p-5">
      <h2 className="font-semibold">Service provider metadata</h2>
      <dl className="grid gap-3 text-sm md:grid-cols-2">
        <div><dt className="font-medium">SP EntityID</dt><dd className="break-all">{configuration.entity_id}</dd></div>
        <div><dt className="font-medium">Assertion consumer service</dt><dd className="break-all">{configuration.acs}</dd></div>
        <div><dt className="font-medium">Signing certificate SHA-256</dt><dd className="break-all">{configuration.signing_sha256}</dd></div>
        <div><dt className="font-medium">Encryption certificate SHA-256</dt><dd className="break-all">{configuration.encryption_sha256}</dd></div>
      </dl>
      {metadataURL.protocol === 'https:' && <a className="text-sm font-medium text-emerald-800 underline"
        href={metadataURL.toString()} target="_blank" rel="noreferrer">Open runtime metadata</a>}
    </Card>
  }
  if (section !== 'configuration') {
    if (!provider.sql_authority) return <Card className="p-5 text-sm text-gray-700">Identity administration becomes available after SQL authority is active.</Card>
    if (status.isPending) return <p role="status">Loading identity records…</p>
    if (status.isError) return <p role="alert">Identity records could not be loaded.</p>
    return <Card className="p-5">
      {section === 'audit' ? <FederatedIdentityAudit orgId={orgId} entries={status.data.audit} /> :
        <FederatedIdentityLifecycle orgId={orgId} provider="Sweden Connect" enrollments={status.data.enrollments}
          bindings={status.data.bindings} busy={operation.isPending} canEnroll={!!provider.enabled}
          refreshing={status.isFetching} onRefresh={() => void status.refetch()}
          onCreate={userId => operation.mutate({ path: '/enrollments', body: { user_id: userId } })}
          onDecision={(id, approve) => operation.mutate({ path: `/enrollments/${id}/decision`, body: { approve } })}
          onRevoke={id => operation.mutate({ path: `/bindings/${id}/revoke` })}
          launch={launch && new URL(launch.start_url).origin === new URL(configuration.acs).origin && (
            <form method="post" action={launch.start_url} target="_blank" rel="noopener noreferrer" onSubmit={() => window.setTimeout(() => setLaunch(undefined), 0)}>
              <Input type="hidden" name="challenge" value={launch.challenge} />
              <Button type="submit">Authenticate upstream</Button>
            </form>
          )} />}
    </Card>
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
        <div className="min-w-0"><dt className="font-medium">Identity policy</dt><dd>{provider.configuration.identity_policy === 'jit' ? 'Just-in-time provisioning' : 'Existing bindings only'}</dd></div>
      </dl>

      {!provider.sql_authority && (
        <div className="flex flex-wrap gap-2">
          <Button disabled={busy} onClick={() => operation.mutate({ path: '/import?dry_run=true' })}>Validate mounted import</Button>
          <Button disabled={busy || Boolean(provider.id)} onClick={() => operation.mutate({ path: '/import' })}>Import mounted provider</Button>
          <Button disabled={busy || !provider.id} onClick={async () => {
            if ((await confirmAction('Activate SQL authority after the updated backend is running on every replica?'))) {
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
                <Input type="checkbox" className="ml-2" checked={enabled} onChange={(event) => update({}, event.target.checked)} />
              </label>
              <label className="text-sm">Trusted issuer
                <Input className={input} value={configuration.issuer} onChange={(event) => update({ issuer: event.target.value })} />
              </label>
              <label className="text-sm">Metadata source
                <Select className={input} value={configuration.metadata_source} onChange={(event) => update({ metadata_source: event.target.value })}>
                  <option value="sweden-connect:mounted-feed">Mounted signed feed</option>
                  <option value={metadataFeed}>DIGG Sandbox signed feed</option>
                </Select>
              </label>
              <label className="text-sm">Trusted anchor
                <Select className={input} value={configuration.trust_pin} onChange={(event) => update({ trust_pin: event.target.value })}>
                  {provider.trust_pins?.map((pin) => <option key={pin}>{pin}</option>)}
                </Select>
              </label>
              <label className="text-sm">Authentication context
                <Select className={input} value={configuration.authn_context} onChange={(event) => update({ authn_context: event.target.value })}>
                  <option value={loa + 'loa2'}>LoA2</option><option value={loa + 'loa3'}>LoA3</option>
                </Select>
              </label>
              <label className="text-sm">Identity resolution
                <Select className={input} value={configuration.identity_policy ?? 'binding-only'}
                  onChange={(event) => update({ identity_policy: event.target.value === 'jit' ? 'jit' : 'binding-only' })}>
                  <option value="binding-only">Existing bindings only</option>
                  <option value="jit">Provision new users on first sign-in</option>
                </Select>
                {configuration.identity_policy === 'jit' && <span className="mt-1 block text-gray-600">
                  A verified persistent identity can create a tenant account with no assigned roles.
                </span>}
              </label>
              <FederationSelfServiceControl enabled={!!configuration.self_service_linking}
                onChange={self_service_linking => update({ self_service_linking })} />
              <label className="text-sm">Sector
                <Select className={input} value={configuration.sector} onChange={(event) => update({ sector: event.target.value })}>
                  <option value={sector + 'private-sector-sp'}>Private</option><option value={sector + 'public-sector-sp'}>Public</option>
                </Select>
              </label>
              <label className="text-sm">Signing key
                <Select className={input} disabled={managed} value={configuration.signing_ref} onChange={(event) => {
                  const ref = event.target.value
                  update({ signing_ref: ref, signing_sha256: provider.custody?.[ref]?.sha256 })
                }}>
                  {managed && <option value={configuration.signing_ref}>{configuration.signing_ref}</option>}
                  {provisioned('signing').map(([ref]) => <option key={ref}>{ref}</option>)}
                </Select>
              </label>
              <label className="text-sm">Encryption key
                <Select className={input} disabled={managed} value={configuration.encryption_ref} onChange={(event) => {
                  const ref = event.target.value
                  update({ encryption_ref: ref, encryption_sha256: provider.custody?.[ref]?.sha256 })
                }}>
                  {managed && <option value={configuration.encryption_ref}>{configuration.encryption_ref}</option>}
                  {provisioned('encryption').map(([ref]) => <option key={ref}>{ref}</option>)}
                </Select>
              </label>
              <p className="text-sm">Attribute profile · Pseudonymous, no requested attributes</p>
              {Object.entries(configuration.ui).map(([key, value]) => (
                <label key={key} className="text-sm">{key.replace(/([a-z])([A-Z])/g, '$1 $2')}
                  <Input className={input} value={value} type={typeof value === 'number' ? 'number' : 'text'}
                    onChange={(event) => update({ ui: { ...configuration.ui, [key]: typeof value === 'number' ? Number(event.target.value) : event.target.value } })} />
                </label>
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button disabled={busy} onClick={() => save(true)}>Validate</Button>
              <Button disabled={busy || !draft} onClick={() => save(false)}>Apply revision</Button>
              <Button disabled={busy} onClick={() => operation.mutate({ path: '/refresh', body: { expected_revision: provider.revision } })}>Refresh metadata</Button>
              {!provider.enabled && <Button disabled={busy} onClick={async () => {
                if ((await confirmAction('Permanently retire this provider and keep its binding history?'))) {
                  operation.mutate({ path: '/config', put: true, body: { expected_revision: provider.revision, enabled: false, tombstoned: true, configuration: provider.configuration } })
                }
              }}>Retire provider</Button>}
            </div>
            <p className="mt-2 text-sm text-gray-600">Metadata revision {provider.metadata_revision} · Last updated {provider.refreshed_at ? new Date(provider.refreshed_at).toLocaleString() : 'unknown'}</p>
          </details>
          <section className="mt-5 space-y-3 border-t border-gray-200 pt-4">
            <h3 className="font-medium">Federation credential references</h3>
            <p className="text-xs text-gray-600">Provider ID {provider.id}</p>
            {!managed && <Button variant="secondary" disabled={busy} onClick={async () => {
              if ((await confirmAction('Import the mounted credentials and preserve both registered certificates?'))) {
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
              <label htmlFor="field-swedenconnectprovider-1" className="flex items-center gap-2 text-sm"><Input type="checkbox" checked={confirmed}
                onChange={event => setConfirmed(event.target.checked)} /> The federation has accepted the replacement certificate</label>
              <Input id="field-swedenconnectprovider-1" label="Retain previous credential for hours (0–168)" type="number" min={0} max={168} step={1} value={overlapHours}
                onChange={event => setOverlapHours(Number(event.target.value))} />
              <Button disabled={busy || !confirmed || !Number.isInteger(overlapHours) || overlapHours < 0 || overlapHours > 168}
                onClick={async () => {
                  if ((await confirmAction('Activate the accepted replacement credential?'))) {
                    operation.mutate({ path: '/credentials/activate', body: {
                      expected_revision: provider.revision, credential_id: selected.id, purpose: selected.purpose,
                      federation_accepted: true, overlap_seconds: overlapHours * 3600,
                    } })
                    setConfirmed(false)
                  }
                }}>Activate replacement</Button>
            </div>}
          </section>


        </>
      )}
    </Card>
  )
}
