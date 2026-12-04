import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import axios from 'axios'
import { Badge, Button, Card, Input, PageHeader, Select, Spinner , Textarea } from '@/components/ui'
import type { FederationCredential } from '@/components/FederationCredentials'
import api from '@/lib/api'
import { useAuthStore } from '@/stores/auth'

type Anchor = { entity_id: string; mode: 'pinned' | 'https_bootstrap'; pins?: string[]; disabled?: boolean }
type WalletFederation = {
  version: 'draft-06'
  trust_anchor: string
  wallet_providers?: string[]
  credential_issuers?: string[]
  issuance_types?: string[]
  verifier_queries?: unknown[]
  required_marks?: Record<string, string[]>
}
type Settings = {
  enabled: boolean
  trust_anchor_mode: boolean
  trust_anchor_entity_id?: string
  authority_hints: string[] | null
  automatic_registration: boolean
  explicit_registration: boolean
  required_rp_trust_marks?: string[]
  required_op_trust_marks?: string[]
  resolve_subjects?: string[]
  historical_keys?: boolean
  wallet_federation?: WalletFederation
  signing_credential_id?: string
  anchors?: Anchor[]
  shared_anchors?: string[]
}
type Authority = {
  authority: {
    platform_revision: number
    tenant_revision: number
    platform?: Settings
    tenant?: Settings
  }
  bootstrap_preview: Settings
  shared_anchors: Anchor[] | null
}
type Subordinate = { entity_id: string; name: string; status: string }

function message(error: unknown) {
  if (error instanceof SyntaxError) return 'Check the DCQL and Trust Mark JSON before saving.'
  return axios.isAxiosError(error) && error.response?.status === 409
    ? 'The authority changed. Reload before applying your draft.'
    : axios.isAxiosError(error) && typeof error.response?.data?.message === 'string'
      ? error.response.data.message : 'The operation could not be completed.'
}

export function OpenIDFederation({ orgId }: { orgId?: string }) {
  const owner = orgId ? `/organizations/${orgId}` : '/superadmin'
  const base = owner + '/federation'
  const path = base + '/openid-authority'
  const query = useQuery({ queryKey: [path], queryFn: async () => (await api.get<Authority>(path)).data, retry: false })
  if (query.isLoading) return <Spinner />
  if (!query.data) return <p role="alert">OpenID Federation settings are unavailable for this account.</p>
  const revision = query.data.authority
  return <AuthorityEditor key={`${revision.platform_revision}:${revision.tenant_revision}`} data={query.data} path={path}
    owner={owner} base={base} orgId={orgId} reload={() => void query.refetch()} />
}

function AuthorityEditor({ data, path, owner, base, orgId, reload }: {
  data: Authority; path: string; owner: string; base: string; orgId?: string; reload: () => void
}) {
  const current = (orgId ? data.authority.tenant : data.authority.platform)
  const [settings, setSettings] = useState<Settings>(current ?? data.bootstrap_preview)
  const policy = settings.wallet_federation
  const [walletEnabled, setWalletEnabled] = useState(!!policy)
  const [walletAnchor, setWalletAnchor] = useState(policy?.trust_anchor ?? '')
  const [walletProviders, setWalletProviders] = useState((policy?.wallet_providers ?? []).join('\n'))
  const [walletIssuers, setWalletIssuers] = useState((policy?.credential_issuers ?? []).join('\n'))
  const [issuanceTypes, setIssuanceTypes] = useState((policy?.issuance_types ?? []).join('\n'))
  const [verifierQueries, setVerifierQueries] = useState(JSON.stringify(policy?.verifier_queries ?? [], null, 2))
  const [walletMarks, setWalletMarks] = useState(JSON.stringify(policy?.required_marks ?? {}, null, 2))
  const [resolveSubjects, setResolveSubjects] = useState((settings.resolve_subjects ?? []).join('\n'))
  const [rpMarks, setRPMarks] = useState((settings.required_rp_trust_marks ?? []).join('\n'))
  const [opMarks, setOPMarks] = useState((settings.required_op_trust_marks ?? []).join('\n'))
  const [hints, setHints] = useState((settings.authority_hints ?? []).join('\n'))
  const [anchorID, setAnchorID] = useState('')
  const [pins, setPins] = useState('')
  const [trustMode, setTrustMode] = useState<Anchor['mode']>('pinned')
  const qc = useQueryClient()
  const credentials = useQuery({
    queryKey: [owner, 'openid-federation-signers'],
    queryFn: async () => (await api.get<FederationCredential[]>(owner + '/federation-credentials')).data,
    retry: false,
  })
  const save = useMutation({
    mutationFn: async (importBootstrap: boolean) => {
      await api.put(path, {
        platform_revision: data.authority.platform_revision,
        tenant_revision: data.authority.tenant_revision,
        ...(importBootstrap ? { import_bootstrap: true } : {
          settings: { ...settings, authority_hints: hints.split(/\s+/).filter(Boolean),
            required_rp_trust_marks: rpMarks.split(/\s+/).filter(Boolean),
            required_op_trust_marks: opMarks.split(/\s+/).filter(Boolean),
            ...(orgId ? {
              resolve_subjects: resolveSubjects.split(/\s+/).filter(Boolean),
              wallet_federation: walletEnabled ? {
                version: 'draft-06', trust_anchor: walletAnchor.trim(),
                wallet_providers: walletProviders.split(/\s+/).filter(Boolean),
                credential_issuers: walletIssuers.split(/\s+/).filter(Boolean),
                issuance_types: issuanceTypes.split(/\s+/).filter(Boolean),
                verifier_queries: JSON.parse(verifierQueries),
                required_marks: JSON.parse(walletMarks),
              } : undefined,
            } : {}) },
        }),
      })
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: [path] }),
  })
  const editable = data.authority.platform_revision > 0
  const anchors = settings.anchors ?? []
  const chosen = settings.shared_anchors ?? []
  const keys = credentials.data?.filter(key => key.state === 'ready' && key.purpose === 'openid-federation-signing') ?? []
  const assign = <K extends keyof Settings>(key: K, value: Settings[K]) => setSettings(previous => ({ ...previous, [key]: value }))
  return <section className="space-y-4" aria-label="OpenID Federation">
    <Card className="p-5 sm:p-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">OpenID Federation {orgId ? 'organization settings' : 'shared infrastructure'}</h2>
        <Badge variant={editable ? 'green' : 'yellow'}>{editable ? `PostgreSQL · revision ${data.authority.platform_revision}.${data.authority.tenant_revision}` : 'Startup configuration'}</Badge>
      </div>
      {!editable && <p className="mb-3 text-sm">Import the existing platform settings to activate PostgreSQL authority. Review the current anchors and settings below.</p>}
      {orgId && !current && editable && <p className="mb-3 text-sm">This organization inherits the platform settings. Saving creates an organization-specific configuration.</p>}
      <fieldset disabled={!editable || save.isPending} className="space-y-4 disabled:opacity-75">
        <div className="grid gap-3 sm:grid-cols-2">
          <label><Input type="checkbox" checked={settings.enabled} onChange={e => assign('enabled', e.target.checked)} /> Enabled</label>
          <label><Input type="checkbox" checked={settings.trust_anchor_mode} onChange={e => assign('trust_anchor_mode', e.target.checked)} /> Publish as Trust Anchor</label>
          {!settings.trust_anchor_mode && <>
            <label><Input type="checkbox" checked={settings.automatic_registration} onChange={e => assign('automatic_registration', e.target.checked)} /> Automatic client registration</label>
            <label><Input type="checkbox" checked={settings.explicit_registration} onChange={e => assign('explicit_registration', e.target.checked)} /> Explicit client registration</label>
          </>}
        </div>
        {settings.trust_anchor_mode ? <Input label="Trust Anchor Entity ID" aria-label="Trust Anchor Entity ID" value={settings.trust_anchor_entity_id ?? ''}
          onChange={e => assign('trust_anchor_entity_id', e.target.value)} /> :
          <label className="block text-sm">Authority hints, one HTTPS Entity ID per line
            <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={3} value={hints} onChange={e => setHints(e.target.value)} />
          </label>}
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block text-sm">Required Trust Marks for incoming RPs
            <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={2} value={rpMarks} onChange={e => setRPMarks(e.target.value)} />
          </label>
          <label className="block text-sm">Required Trust Marks for upstream OPs
            <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={2} value={opMarks} onChange={e => setOPMarks(e.target.value)} />
          </label>
        </div>
        <p className="text-sm text-gray-600">Enter one HTTPS Trust Mark type per line. Platform requirements also apply to organizations. Each required mark needs a fresh signed active status.</p>
        <Select label="Signing credential" aria-label="Signing credential" value={settings.signing_credential_id ?? ''} onChange={e => setSettings(previous => ({ ...previous, signing_credential_id: e.target.value || undefined, historical_keys: e.target.value ? previous.historical_keys : false }))}>
          <option value="">Existing OIDC signing custody</option>
          {settings.signing_credential_id && !keys.some(key => key.id === settings.signing_credential_id) &&
            <option value={settings.signing_credential_id}>Currently assigned credential</option>}
          {keys.map(key => <option key={key.id} value={key.id}>{key.certificate_sha256.slice(0, 24)}… · {new Date(key.not_after).toLocaleDateString()}</option>)}
        </Select>
        {orgId && <div className="space-y-3 rounded border p-3">
          <h3 className="font-medium">Wallet Federation</h3>
          <label className="block text-sm">
            <Input type="checkbox" className="mr-2" checked={walletEnabled}
              onChange={e => setWalletEnabled(e.target.checked)} />
            Enable experimental draft 06
          </label>
          {walletEnabled && <>
            <p className="text-sm text-gray-600">Use leaf mode and a managed federation signing credential. The anchor must already be trusted by this organization.</p>
            <Input label="Wallet Federation trust anchor" aria-label="Wallet Federation trust anchor" value={walletAnchor} onChange={e => setWalletAnchor(e.target.value)} />
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-sm">Wallet Provider Entity IDs
                <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={2} value={walletProviders} onChange={e => setWalletProviders(e.target.value)} />
              </label>
              <label className="block text-sm">Credential Issuer Entity IDs
                <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={2} value={walletIssuers} onChange={e => setWalletIssuers(e.target.value)} />
              </label>
            </div>
            <label className="block text-sm">Issuance credential types (VCT)
              <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={2} value={issuanceTypes} onChange={e => setIssuanceTypes(e.target.value)} />
            </label>
            <label className="block text-sm">Approved verifier DCQL queries (JSON array)
              <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={4} value={verifierQueries} onChange={e => setVerifierQueries(e.target.value)} />
            </label>
            <label className="block text-sm">Required Trust Marks by federation role (JSON object)
              <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={3} value={walletMarks} onChange={e => setWalletMarks(e.target.value)} />
            </label>
          </>}
        </div>}
        {orgId && <div className="space-y-3 rounded border p-3">
          <h3 className="font-medium">Optional federation endpoints</h3>
          <label className="block text-sm">Resolve subjects, one exact HTTPS Entity ID per line
            <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={3} value={resolveSubjects} onChange={e => setResolveSubjects(e.target.value)} />
          </label>
          <p className="text-sm text-gray-600">Only listed subjects can be resolved through the public endpoint. Leave empty to keep Resolve disabled.</p>
          <label className="block text-sm">
            <Input type="checkbox" className="mr-2" checked={settings.historical_keys ?? false}
              disabled={!settings.signing_credential_id && !settings.historical_keys} onChange={e => assign('historical_keys', e.target.checked)} />
            Publish managed signing key history
          </label>
          <p className="text-sm text-gray-600">Select a managed signing credential to publish public key history from activation onward.</p>
        </div>}
        <div className="space-y-2">
          <h3 className="font-medium">Trust anchors</h3>
          {orgId && (data.shared_anchors ?? []).map(anchor => <label className="flex flex-wrap items-center gap-2 text-sm" key={anchor.entity_id}>
            <Input type="checkbox" checked={chosen.includes(anchor.entity_id)} disabled={anchor.disabled}
              onChange={e => assign('shared_anchors', e.target.checked ? [...chosen, anchor.entity_id] : chosen.filter(id => id !== anchor.entity_id))} />
            <span className="break-all">{anchor.entity_id}</span>
            <Badge>{anchor.disabled ? 'Platform disabled' : anchor.mode === 'pinned' ? 'Platform pinned' : 'Platform HTTPS bootstrap'}</Badge>
          </label>)}
          {anchors.map((anchor, index) => <div key={anchor.entity_id} className="flex flex-wrap items-center gap-2 border-b pb-2 text-sm">
            <span className="min-w-0 flex-1 break-all">{anchor.entity_id}</span>
            <Badge variant={anchor.disabled ? 'red' : 'blue'}>{anchor.disabled ? 'Disabled' : anchor.mode === 'pinned' ? 'Pinned' : 'HTTPS bootstrap'}</Badge>
            <Button variant="secondary" onClick={() => assign('anchors', anchors.map((item, i) => i === index ? { ...item, disabled: !item.disabled } : item))}>
              {anchor.disabled ? 'Enable' : 'Disable'}
            </Button>
            <Button variant="secondary" onClick={() => { setAnchorID(anchor.entity_id); setPins((anchor.pins ?? []).join('\n')); setTrustMode(anchor.mode) }}>Edit</Button>
          </div>)}
          <div className="grid gap-2 sm:grid-cols-2">
            <Input label="Anchor Entity ID" aria-label="Anchor Entity ID" value={anchorID} onChange={e => setAnchorID(e.target.value)} />
            {!orgId && <Select label="Trust establishment" aria-label="Trust establishment" value={trustMode} onChange={e => setTrustMode(e.target.value as Anchor['mode'])}>
              <option value="pinned">Independently pinned keys</option><option value="https_bootstrap">HTTPS bootstrap</option>
            </Select>}
            {trustMode === 'pinned' && <Input label="Verified key thumbprints (RFC 7638)" aria-label="Verified key thumbprints (RFC 7638)" value={pins} onChange={e => setPins(e.target.value)} />}
          </div>
          <Button variant="secondary" disabled={!anchorID.trim() || (trustMode === 'pinned' && !pins.trim())} onClick={() => {
            assign('anchors', [...anchors.filter(anchor => anchor.entity_id !== anchorID.trim()), {
              entity_id: anchorID.trim(), mode: trustMode, pins: trustMode === 'pinned' ? pins.split(/\s+/).filter(Boolean) : undefined,
              disabled: anchors.find(anchor => anchor.entity_id === anchorID.trim())?.disabled,
            }])
            setAnchorID(''); setPins('')
          }}>Apply anchor to draft</Button>
        </div>
      </fieldset>
      <div className="mt-4 flex flex-wrap items-center gap-3">
        {editable && <Button disabled={save.isPending} onClick={() => save.mutate(false)}>Save settings</Button>}
        {!editable && !orgId && <Button disabled={save.isPending} onClick={() => save.mutate(true)}>Import startup settings</Button>}
        <Button variant="secondary" onClick={reload}>Reload</Button>
        {save.isError && <p role="alert" className="text-sm text-red-700">{message(save.error)}</p>}
      </div>
    </Card>
    {orgId && settings.trust_anchor_mode && <Subordinates base={base} />}
  </section>
}

function Subordinates({ base }: { base: string }) {
  const path = base + '/subordinates'
  const qc = useQueryClient()
  const [entity, setEntity] = useState('')
  const [type, setType] = useState('')
  const [draft, setDraft] = useState('{}')
  const [editing, setEditing] = useState(false)
  const query = useQuery({ queryKey: [path], queryFn: async () => (await api.get<{ subordinates: Subordinate[] | null }>(path, { params: { status: 'all' } })).data })
  const action = useMutation({
    mutationFn: async (operation: 'save' | 'revoke' | 'issue' | 'type' | 'revoke-mark') => {
      switch (operation) {
        case 'save': {
          const body = { ...JSON.parse(draft), entity_id: entity }
          if (editing) await api.put(path, body, { params: { entity_id: entity } })
          else await api.post(path, body)
          break
        }
        case 'revoke': await api.delete(path, { params: { entity_id: entity } }); break
        case 'type': await api.post(base + '/trust-mark-types', { trust_mark_id: type }); break
        case 'issue': await api.post(base + '/trust-marks', { trust_mark_id: type, sub: entity }); break
        case 'revoke-mark': await api.delete(base + '/trust-marks', { data: { trust_mark_id: type, sub: entity } }); break
      }
    },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: [path] }) },
  })
  return <Card className="space-y-3 p-5 sm:p-6">
    <h2 className="font-semibold">Subordinates and Trust Marks</h2>
    {(query.data?.subordinates ?? []).map(sub => <div key={sub.entity_id} className="flex flex-wrap items-center gap-2 border-b pb-2 text-sm">
      <span className="min-w-0 flex-1 break-all">{sub.name || sub.entity_id}</span><Badge>{sub.status}</Badge>
      <Button variant="secondary" onClick={async () => {
        setEntity(sub.entity_id)
        try {
          const { data } = await api.get(path + '/detail', { params: { entity_id: sub.entity_id } })
          setDraft(JSON.stringify(data, null, 2)); setEditing(true)
        } catch { setDraft('{}'); setEditing(false) }
      }}>Open</Button>
    </div>)}
    <Input label="Subordinate Entity ID" aria-label="Subordinate Entity ID" value={entity} readOnly={editing} onChange={e => setEntity(e.target.value)} />
    <label className="block text-sm">Subordinate registration JSON, including metadata policy and constraints
      <Textarea className="mt-1 block w-full rounded border p-2 font-mono" rows={5} value={draft} onChange={e => setDraft(e.target.value)} />
    </label>
    <div className="flex flex-wrap gap-2">
      <Button disabled={!entity || action.isPending} onClick={() => action.mutate('save')}>Save subordinate</Button>
      <Button variant="secondary" disabled={!editing || action.isPending} onClick={() => action.mutate('revoke')}>Revoke subordinate</Button>
      <Button variant="secondary" onClick={() => { setEntity(''); setDraft('{}'); setEditing(false) }}>New subordinate</Button>
    </div>
    <Input label="Trust Mark type URI" aria-label="Trust Mark type URI" value={type} onChange={e => setType(e.target.value)} />
    <div className="flex flex-wrap gap-2">
      <Button variant="secondary" disabled={!type || action.isPending} onClick={() => action.mutate('type')}>Save Trust Mark type</Button>
      <Button variant="secondary" disabled={!type || !entity || action.isPending} onClick={() => action.mutate('issue')}>Issue Trust Mark</Button>
      <Button variant="secondary" disabled={!type || !entity || action.isPending} onClick={() => action.mutate('revoke-mark')}>Revoke Trust Mark</Button>
    </div>
    {action.isError && <p role="alert" className="text-sm text-red-700">{message(action.error)}</p>}
    {action.isSuccess && <p role="status" className="text-sm">Operation saved.</p>}
  </Card>
}

export default function TenantOpenIDFederation() {
  const orgId = useAuthStore(state => state.orgId)
  return <div className="space-y-4">
    <PageHeader title="OpenID Federation" subtitle="Organization trust, registration and federation signing" />
    {orgId ? <OpenIDFederation key={orgId} orgId={orgId} /> : <p>Select an organization.</p>}
  </div>
}
