import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api from '@/lib/api'
import { Button, Card, Input, Select } from '@/components/ui'
import { FederationSelfServiceControl, FederatedIdentityAudit, FederatedIdentityLifecycle,
  type Binding, type Enrollment, type IdentityAuditEntry } from '@/components/FederatedIdentityLifecycle'

interface Policy {
  id?: string
  policy: 'compatibility' | 'binding-only' | 'jit'
  revision: number
  self_service_linking?: boolean
  verified_attribute_matching?: boolean
  issuer?: string
  idp_signing_sha256?: string
  enabled?: boolean
  public_key_pem?: string
  algorithm?: string
  required_acr?: string
  verification_mode?: 'oidc' | 'oauth2'
  map_roles?: boolean
}
interface NestedPolicy { verification_mode?: Policy['verification_mode']; id?: string; revision: number; enabled?: boolean; settings: Omit<Policy, 'id' | 'revision' | 'enabled'> }
interface IdentityStatus { enrollments: Enrollment[]; bindings: Binding[]; audit: IdentityAuditEntry[] }
interface Launch { challenge: string; start_url: string }
interface IdP { id: string; display_name: string; is_test: boolean }

export default function NationalIdentity({ orgId, scheme, section, registrationId, registrationAssurance, providerName }: {
  orgId: string; scheme: 'spid' | 'eidas' | 'bundid-saml' | 'cie' | 'bundid' | 'enterprise'; providerName?: string; registrationId?: string; registrationAssurance?: string; section: 'configuration' | 'identities' | 'audit'
}) {
  const isSPID = scheme === 'spid'
  const isBundID = scheme === 'bundid-saml'
  const isEnterprise = scheme === 'enterprise'
  const isBroker = scheme === 'cie' || scheme === 'bundid' || isEnterprise
  const attributeSupported = isSPID || scheme === 'cie'
  const label = providerName ?? { enterprise: 'External provider', spid: 'SPID', eidas: 'eIDAS', 'bundid-saml': 'BundID SAML', cie: 'CIE', bundid: 'BundID OIDC' }[scheme]
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<Policy>()
  const [launch, setLaunch] = useState<Launch>()
  const [issuer, setIssuer] = useState('')
  const org = '/organizations/' + orgId
  const apiRoot = org + '/identity-providers/' + (isBroker ? registrationId + '/lifecycle' : scheme)
  const policyPath = isBroker ? apiRoot + '/config' : org + '/' + scheme + '/identity-policy'
  const policyKey = ['national-identity-policy', orgId, scheme, registrationId]
  const statusKey = ['national-identity-enrollment', orgId, scheme, registrationId]
  const decodePolicy = (data: Policy | NestedPolicy): Policy => 'settings' in data
    ? { ...data.settings, id: data.id, revision: data.revision, enabled: data.enabled, verification_mode: data.verification_mode }
    : data
  const policy = useQuery({ queryKey: policyKey,
    queryFn: async () => decodePolicy((await api.get<Policy | NestedPolicy>(policyPath)).data), retry: false })
  const status = useQuery({ queryKey: statusKey, queryFn: async () => (await api.get<IdentityStatus>(apiRoot + '/enrollments')).data,
    enabled: section !== 'configuration' && !!policy.data?.id, retry: false })
  const idps = useQuery({ queryKey: ['spid-enrollment-idps', orgId], queryFn: async () =>
    (await api.get<IdP[]>(org + '/spid/identity-idps', { params: { include_test: true } })).data, enabled: isSPID && !!launch })
  const save = useMutation({
    mutationFn: (value: Policy) => api.put<Policy | NestedPolicy>(policyPath, isSPID ? {
      expected_revision: value.revision, policy: value.policy,
      self_service_linking: !!value.self_service_linking, verified_attribute_matching: !!value.verified_attribute_matching,
    } : { expected_revision: value.revision, settings: {
      policy: value.policy, self_service_linking: !!value.self_service_linking, issuer: value.issuer,
      ...(isBroker ? { verified_attribute_matching: attributeSupported && !!value.verified_attribute_matching, public_key_pem: value.public_key_pem, algorithm: value.verification_mode === 'oauth2' ? undefined : value.algorithm || 'RS256', required_acr: registrationAssurance || value.required_acr, map_roles: isEnterprise && !!value.map_roles } : {}),
      ...(isBundID ? { idp_signing_sha256: value.idp_signing_sha256 } : {}),
    } }),
    onSuccess: res => { queryClient.setQueryData(policyKey, decodePolicy(res.data)); setDraft(undefined); toast.success('Identity policy saved') },
    onError: () => toast.error(`Could not save the ${label} identity policy. Check the provider configuration and current revision.`),
  })
  const action = useMutation({
    mutationFn: (input: { path: string; body?: unknown }) => api.post(apiRoot + input.path, input.body),
    onSuccess: (res, input) => {
      if (input.path === '/enrollments') { setLaunch(res.data as Launch); setIssuer('') }
      void queryClient.invalidateQueries({ queryKey: statusKey })
    },
    onError: () => toast.error(`The ${label} identity operation was rejected.`),
  })

  if (policy.isPending) return <p role="status">Loading {label} identity policy…</p>
  if (policy.isError) return <p role="alert">{label} identity policy is unavailable.</p>

  if (section === 'configuration') {
    const value = draft ?? policy.data
    const isOAuth = value.verification_mode === 'oauth2'
    const update = (patch: Partial<Policy>) => setDraft({ ...value, ...patch })
    return <Card className="space-y-4 p-5">
      <h2 className="font-semibold">Identity resolution</h2>
      <Select aria-label="Policy" label="Policy" value={value.policy} onChange={event => update({
        policy: event.target.value as Policy['policy'],
      })}>
        <option value="compatibility">Existing {label} behavior and managed bindings</option>
        <option value="binding-only">Existing bindings only</option>
        {isBroker && <option value="jit">Provision new external identities</option>}
      </Select>
      {!isSPID && !isOAuth && <Input aria-label={isBroker ? 'Trusted ID token issuer' : 'Trusted assertion issuer'} label={isBroker ? 'Trusted ID token issuer' : 'Trusted assertion issuer'} value={value.issuer ?? ''}
        onChange={event => update({ issuer: event.target.value })} />}
      {isOAuth && <p className="text-sm text-gray-600">Accounts are verified through the provider’s authenticated API.</p>}
      {isBroker && !isOAuth && <>
        <Select aria-label="ID token signing algorithm" label="ID token signing algorithm" value={value.algorithm || 'RS256'} onChange={event => update({ algorithm: event.target.value })}>
          <option value="RS256">RS256</option><option value="PS256">PS256</option><option value="ES256">ES256</option>
        </Select>
        <label className="block text-sm">Trusted public signing key (PEM)
          <textarea className="mt-1 w-full rounded-md border border-gray-300 p-2 font-mono" rows={5}
            value={value.public_key_pem ?? ''} onChange={event => update({ public_key_pem: event.target.value })} />
        </label>
        <Input aria-label="Required authentication context" label="Required authentication context" value={registrationAssurance || value.required_acr || ''} readOnly={!!registrationAssurance}
          onChange={event => update({ required_acr: event.target.value.trim() })} />
      </>}
      {isBundID && <Input aria-label="IdP signing certificate SHA-256" label="IdP signing certificate SHA-256" value={value.idp_signing_sha256 ?? ''}
        onChange={event => update({ idp_signing_sha256: event.target.value.trim().toLowerCase() })} />}
      {isEnterprise && !isOAuth && <label className="block text-sm"><input type="checkbox" className="mr-2" checked={!!value.map_roles}
        onChange={event => update({ map_roles: event.target.checked })} />
        Apply configured application role mappings to verified ID token claims
      </label>}
      <FederationSelfServiceControl enabled={!!value.self_service_linking}
        onChange={self_service_linking => update({ self_service_linking })} />
      {attributeSupported && <label className="block text-sm"><input type="checkbox" className="mr-2" checked={!!value.verified_attribute_matching}
        onChange={event => update({ verified_attribute_matching: event.target.checked })} />
        Allow verified fiscal-number matching
        <span className="ml-6 mt-1 block text-gray-600">An administrator must authorize matching for each verified enrollment.</span>
      </label>}
      <Button disabled={save.isPending || (!!policy.data.id && !draft) || (!isSPID && !value.issuer?.trim()) || (isBroker && !isOAuth && !value.public_key_pem?.trim()) || (isBundID && !/^[0-9a-f]{64}$/.test(value.idp_signing_sha256 ?? ''))} onClick={() => {
        if (value.policy === 'jit' && policy.data.policy !== 'jit' &&
          !window.confirm('Enable new user provisioning? Enroll existing users before changing policy.')) return
        if (value.policy === 'binding-only' && policy.data.policy !== 'binding-only' &&
          !window.confirm(`Require managed bindings for ${label} sign-in? Check that existing users have enrolled first.`)) return
        save.mutate(value)
      }}>{policy.data.id ? 'Apply revision' : 'Configure identity management'}</Button>
    </Card>
  }
  if (!policy.data.id) return <Card className="p-5 text-sm">Configure identity management in Federation configuration.</Card>
  if (status.isPending) return <p role="status">Loading {label} identity records…</p>
  if (status.isError) return <p role="alert">{label} identity records are unavailable.</p>

  return <Card className="p-5">{section === 'audit' ?
    <FederatedIdentityAudit orgId={orgId} entries={status.data.audit} /> :
    <FederatedIdentityLifecycle orgId={orgId} provider={label} busy={action.isPending} canEnroll={policy.data.enabled !== false}
      enrollments={status.data.enrollments} bindings={status.data.bindings} refreshing={status.isFetching}
      onRefresh={() => void status.refetch()} allowVerifiedAttribute={attributeSupported && policy.data.verified_attribute_matching}
      onCreate={user_id => action.mutate({ path: '/enrollments', body: { user_id } })}
      onDecision={(id, approve, authorize_attribute) => action.mutate({
        path: '/enrollments/' + id + '/decision', body: attributeSupported ? { approve, authorize_attribute } : { approve },
      })}
      onRevoke={id => action.mutate({ path: '/bindings/' + id + '/revoke' })}
      launch={launch && launch.start_url.startsWith('https://') && <form action={launch.start_url} method="post"
        className="flex flex-wrap items-end gap-2" target="_blank" rel="noopener noreferrer"
        onSubmit={() => window.setTimeout(() => setLaunch(undefined), 0)}>
        <input type="hidden" name="challenge" value={launch.challenge} />
        {isSPID && <Select name="idp_id" label="SPID identity provider" required value={issuer} onChange={event => setIssuer(event.target.value)}>
          <option value="">Select an identity provider</option>
          {idps.data?.map(item => <option value={item.id} key={item.id}>{item.display_name}{item.is_test ? ' (test)' : ''}</option>)}
        </Select>}
        <Button type="submit" disabled={isSPID && !issuer}>Authenticate upstream</Button>
        {idps.isError && <p role="alert">The SPID identity provider list is unavailable.</p>}
      </form>} />}
  </Card>
}
