import { confirmAction } from '@/components/ui/ConfirmationHost'
import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api from '@/lib/api'
import { Button, Input, Select, Textarea, Spinner } from '@/components/ui'
import { FederatedIdentityLifecycle, FederatedIdentityAudit, FederationSelfServiceControl,
  type Binding, type Enrollment, type IdentityAuditEntry } from '@/components/FederatedIdentityLifecycle'
import type { FederationCredential } from '@/components/FederationCredentials'

export const enterpriseSAMLRoot = (orgId: string) => '/organizations/' + orgId + '/identity-providers/enterprise-saml'
export interface EnterpriseSAMLItem { id: string; name: string; client_id: string; enabled: boolean }
interface Settings {
  name: string
  issuer: string
  authn_context: string
  metadata_url: string
  metadata_sha256: string
  signing_ref: string
  encryption_ref: string
  require_encryption: boolean
  identity_policy: 'binding-only' | 'jit'
  self_service_linking: boolean
  attribute_mappings?: Record<string, string>
}
interface Provider {
  id: string; client_id: string; enabled: boolean; revision: number; entity_id: string; acs: string; valid_until: string; settings: Settings
}
interface IdentityStatus { enrollments: Enrollment[]; bindings: Binding[]; audit: IdentityAuditEntry[] }
interface Launch { challenge: string; start_url: string }

export function EnterpriseSAMLProvider({ orgId, providerId, onSaved }: { orgId: string; providerId?: string; onSaved: (id: string) => void }) {
  const endpoint = enterpriseSAMLRoot(orgId)
  const target = providerId ? endpoint + '/' + providerId : endpoint
  const query = useQuery({ queryKey: [target, 'config'], enabled: !!providerId, queryFn: async () => (await api.get<Provider>(target)).data })
  if (providerId && query.isPending) return <Spinner />
  if (query.isError) return <p role="alert">The enterprise SAML provider could not be loaded.</p>
  return <EnterpriseSAMLDetails key={query.data?.revision ?? 'new'} orgId={orgId} provider={query.data} target={target} onSaved={onSaved} />
}

function EnterpriseSAMLDetails({ orgId, target, onSaved, provider }: {
  orgId: string; target: string; onSaved: (id: string) => void; provider?: Provider
}) {
  const [section, setSection] = useState<'config' | 'identities' | 'audit'>('config')
  const [selfService, setSelfService] = useState(provider?.settings.self_service_linking ?? false)
  const [launch, setLaunch] = useState<Launch>()
  const client = useQueryClient()
  const settings = provider?.settings
  const keys = useQuery({ queryKey: ['enterprise-saml-credentials', orgId], queryFn: async () =>
    (await api.get<FederationCredential[]>('/organizations/' + orgId + '/federation-credentials')).data })
  const status = useQuery({ queryKey: [target, 'identities'], enabled: !!provider && section !== 'config',
    queryFn: async () => (await api.get<IdentityStatus>(target + '/enrollments')).data })
  const save = useMutation({
    mutationFn: (body: object) => provider ? api.put<Provider>(target, body) : api.post<Provider>(target, body),
    onSuccess: async ({ data }) => {
      client.setQueryData([enterpriseSAMLRoot(orgId) + '/' + data.id, 'config'], data)
      await client.invalidateQueries({ queryKey: [enterpriseSAMLRoot(orgId)] })
      toast.success('SAML provider saved')
      onSaved(data.id)
    },
    onError: (error) => toast.error((error as { response?: { data?: { message?: string } } }).response?.data?.message ?? 'Could not save the SAML provider'),
  })
  const action = useMutation({
    mutationFn: ({ path, body }: { path: string; body?: object }) => api.post(target + path, body),
    onSuccess: async ({ data }, input) => {
      if (input.path === '/enrollments') setLaunch(data as Launch)
      await client.invalidateQueries({ queryKey: [target, 'identities'] })
      if (input.path === '/disable') {
        await client.invalidateQueries({ queryKey: [target, 'config'] })
        await client.invalidateQueries({ queryKey: [enterpriseSAMLRoot(orgId)] })
      }
    },
    onError: () => toast.error('The identity operation was rejected'),
  })
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    const value = (key: string) => String(form.get(key) ?? '').trim()
    let mappings: object
    try { mappings = JSON.parse(value('attribute_mappings') || '{}') as object }
    catch { toast.error('Enter attribute mappings as a JSON object'); return }
    save.mutate({
      client_id: provider?.client_id ?? value('client_id'), expected_revision: provider?.revision ?? 0, enabled: form.has('enabled'),
      metadata_xml: String(form.get('metadata_xml') ?? ''), require_encryption: form.has('encryption'),
      settings: { name: value('name'), issuer: value('issuer'), authn_context: value('authn_context'), metadata_url: value('metadata_url'),
        metadata_sha256: value('metadata_sha256'), signing_ref: value('signing_ref'), encryption_ref: value('encryption_ref'),
        identity_policy: value('identity_policy'), self_service_linking: selfService, attribute_mappings: mappings },
    })
  }
  async function downloadMetadata() {
    try {
      const { data } = await api.get<Blob>(target + '/metadata', { responseType: 'blob' })
      const url = URL.createObjectURL(data)
      const link = document.createElement('a')
      link.href = url
      link.download = 'clavex-enterprise-sp.xml'
      link.click()
      URL.revokeObjectURL(url)
    } catch { toast.error('SP metadata download failed') }
  }
  return <div className="space-y-4">
    {provider && <div className="flex flex-wrap gap-2" aria-label="Enterprise SAML sections">
      {([['config','Configuration'],['identities','External identities'],['audit','Audit']] as const).map(([id,label]) =>
        <Button type="button" key={id} aria-pressed={section === id} variant={section === id ? 'primary' : 'secondary'}
          onClick={() => setSection(id)}>{label}</Button>)}
    </div>}
    {section === 'config' && <form onSubmit={submit} className="space-y-4">
      {provider && <dl className="grid gap-2 break-all text-sm">
        <div><dt className="font-medium">SP Entity ID</dt><dd>{provider.entity_id}</dd></div>
        <div><dt className="font-medium">Assertion consumer service</dt><dd>{provider.acs}</dd></div>
        <div><dt className="font-medium">IdP trust valid until</dt><dd>{new Date(provider.valid_until).toLocaleString()}</dd></div>
      </dl>}
      <div className="grid gap-4 sm:grid-cols-2">
        <Input label="Provider name" aria-label="Provider name" name="name" required maxLength={128} defaultValue={settings?.name} />
        <Input label="OIDC application client ID" aria-label="OIDC application client ID" name="client_id" required readOnly={!!provider} defaultValue={provider?.client_id} />
        <Input label="Trusted IdP Entity ID" aria-label="Trusted IdP Entity ID" name="issuer" required defaultValue={settings?.issuer} />
        <Input label="Required authentication context" aria-label="Required authentication context" name="authn_context" required
          defaultValue={settings?.authn_context ?? 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'} />
        <Input label="Public HTTPS metadata URL" aria-label="Public HTTPS metadata URL" name="metadata_url" type="url" defaultValue={settings?.metadata_url} />
        <Input label="IdP metadata SHA-256" aria-label="IdP metadata SHA-256" name="metadata_sha256" required pattern="[0-9a-fA-F]{64}"
          defaultValue={settings?.metadata_sha256} />
        {([['signing_ref', 'saml-request-signing', 'Request signing credential'], ['encryption_ref', 'saml-decryption', 'Assertion decryption credential']] as const)
          .map(([key,purpose,label]) => <Select key={key} label={label} aria-label={label} name={key} required defaultValue={settings?.[key] ?? ''}>
            <option value="">Select an organization credential</option>
            {keys.data?.filter(item => item.org_id === orgId && item.purpose === purpose && item.state === 'ready').map(item =>
              <option value={'managed:' + item.id} key={item.id}>{item.certificate_sha256.slice(0, 16)} · valid until {new Date(item.not_after).toLocaleDateString()}</option>)}
          </Select>)}
      </div>
      {keys.isError && <p role="alert">Organization credentials could not be loaded.</p>}
      <Textarea label="IdP metadata XML" aria-label="IdP metadata XML" name="metadata_xml" rows={4}
        hint="Paste the descriptor when there is no public metadata URL. The SHA-256 pin must match the exact bytes." />
      <Textarea label="Attribute mappings" aria-label="Attribute mappings" name="attribute_mappings" rows={3}
        hint="Map an upstream attribute to a claim in the urn:clavex:enterprise-saml:attr: namespace."
        defaultValue={JSON.stringify(settings?.attribute_mappings ?? {}, null, 2)} />
      <Select label="Identity resolution" aria-label="Identity resolution" name="identity_policy" defaultValue={settings?.identity_policy ?? 'binding-only'}>
        <option value="binding-only">Existing bindings only</option><option value="jit">Provision new external identities</option>
      </Select>
      <FederationSelfServiceControl enabled={selfService} onChange={setSelfService} />
      <label className="block text-sm"><Input type="checkbox" name="encryption" defaultChecked={settings?.require_encryption ?? true} /> Require encrypted assertions</label>
      <label className="block text-sm"><Input type="checkbox" name="enabled" defaultChecked={provider?.enabled ?? false} /> Enable this provider</label>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={save.isPending}>{provider ? 'Save configuration and verify metadata' : 'Create SAML provider'}</Button>
        {provider && <Button type="button" variant="secondary" onClick={() => void downloadMetadata()}>Download SP metadata</Button>}
        {provider?.enabled && <Button type="button" variant="secondary" disabled={action.isPending} onClick={async () => {
          if ((await confirmAction('Disable this enterprise SAML provider?'))) action.mutate({ path:'/disable', body:{ expected_revision:provider.revision } })
        }}>Disable provider</Button>}
      </div>
    </form>}
    {section !== 'config' && status.isPending && <Spinner />}
    {section !== 'config' && status.isError && <p role="alert">Identity records could not be loaded.</p>}
    {section === 'audit' && status.data && <FederatedIdentityAudit orgId={orgId} entries={status.data.audit} />}
    {section === 'identities' && status.data && <FederatedIdentityLifecycle orgId={orgId} provider={settings?.name ?? 'Enterprise SAML'}
      busy={action.isPending} canEnroll={!!provider?.enabled} enrollments={status.data.enrollments} bindings={status.data.bindings}
      refreshing={status.isFetching} onRefresh={() => void status.refetch()}
      onCreate={user_id => action.mutate({ path:'/enrollments', body:{ user_id } })}
      onDecision={(id, approve) => action.mutate({ path:'/enrollments/' + id + '/decision', body:{ approve } })}
      onRevoke={id => action.mutate({ path:'/bindings/' + id + '/revoke' })}
      launch={launch && launch.start_url.startsWith('https://') && <form action={launch.start_url} method="post" target="_blank" rel="noopener noreferrer">
        <Input type="hidden" name="challenge" value={launch.challenge} />
        <Button type="submit">Authenticate upstream</Button>
      </form>} />}
  </div>
}
