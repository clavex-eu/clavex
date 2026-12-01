import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api from '@/lib/api'
import { Button, Card, Select } from '@/components/ui'
import { FederationSelfServiceControl, FederatedIdentityAudit, FederatedIdentityLifecycle,
  type Binding, type Enrollment, type IdentityAuditEntry } from '@/components/FederatedIdentityLifecycle'

interface Policy {
  id?: string
  policy: 'compatibility' | 'binding-only'
  revision: number
  self_service_linking?: boolean
  verified_attribute_matching?: boolean
}
interface IdentityStatus { enrollments: Enrollment[]; bindings: Binding[]; audit: IdentityAuditEntry[] }
interface Launch { challenge: string; start_url: string }
interface IdP { id: string; display_name: string; is_test: boolean }

export default function SPIDIdentity({ orgId, section }: { orgId: string; section: 'configuration' | 'identities' | 'audit' }) {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<Policy>()
  const [launch, setLaunch] = useState<Launch>()
  const [issuer, setIssuer] = useState('')
  const org = '/organizations/' + orgId
  const policyPath = org + '/spid/identity-policy'
  const apiRoot = org + '/identity-providers/spid'
  const policyKey = ['spid-identity-policy', orgId]
  const statusKey = ['spid-identity-enrollment', orgId]
  const policy = useQuery({ queryKey: policyKey, queryFn: async () => (await api.get<Policy>(policyPath)).data, retry: false })
  const status = useQuery({ queryKey: statusKey, queryFn: async () => (await api.get<IdentityStatus>(apiRoot + '/enrollments')).data,
    enabled: section !== 'configuration' && !!policy.data?.id, retry: false })
  const idps = useQuery({ queryKey: ['spid-enrollment-idps', orgId], queryFn: async () =>
    (await api.get<IdP[]>(org + '/spid/identity-idps', { params: { include_test: true } })).data, enabled: !!launch })
  const save = useMutation({
    mutationFn: (value: Policy) => api.put<Policy>(policyPath, {
      expected_revision: value.revision, policy: value.policy,
      self_service_linking: !!value.self_service_linking, verified_attribute_matching: !!value.verified_attribute_matching,
    }),
    onSuccess: res => { queryClient.setQueryData(policyKey, res.data); setDraft(undefined); toast.success('Identity policy saved') },
    onError: () => toast.error('Could not save the SPID identity policy. Check the provider configuration and current revision.'),
  })
  const action = useMutation({
    mutationFn: (input: { path: string; body?: unknown }) => api.post(apiRoot + input.path, input.body),
    onSuccess: (res, input) => {
      if (input.path === '/enrollments') { setLaunch(res.data as Launch); setIssuer('') }
      void queryClient.invalidateQueries({ queryKey: statusKey })
    },
    onError: () => toast.error('The SPID identity operation was rejected.'),
  })

  if (policy.isPending) return <p role="status">Loading SPID identity policy…</p>
  if (policy.isError) return <p role="alert">SPID identity policy is unavailable.</p>

  if (section === 'configuration') {
    const value = draft ?? policy.data
    const update = (patch: Partial<Policy>) => setDraft({ ...value, ...patch })
    return <Card className="space-y-4 p-5">
      <h2 className="font-semibold">Identity resolution</h2>
      <Select label="Policy" value={value.policy} onChange={event => update({
        policy: event.target.value === 'binding-only' ? 'binding-only' : 'compatibility',
      })}>
        <option value="compatibility">Existing SPID behaviour and managed bindings</option>
        <option value="binding-only">Existing bindings only</option>
      </Select>
      <FederationSelfServiceControl enabled={!!value.self_service_linking}
        onChange={self_service_linking => update({ self_service_linking })} />
      <label className="block text-sm"><input type="checkbox" className="mr-2" checked={!!value.verified_attribute_matching}
        onChange={event => update({ verified_attribute_matching: event.target.checked })} />
        Allow verified fiscal-number matching
        <span className="ml-6 mt-1 block text-gray-600">An administrator must authorize matching for each verified enrollment.</span>
      </label>
      <Button disabled={save.isPending || (!!policy.data.id && !draft)} onClick={() => {
        if (value.policy === 'binding-only' && policy.data.policy !== 'binding-only' &&
          !window.confirm('Require managed bindings for SPID sign-in? Check that existing users have enrolled first.')) return
        save.mutate(value)
      }}>{policy.data.id ? 'Apply revision' : 'Configure identity management'}</Button>
    </Card>
  }
  if (!policy.data.id) return <Card className="p-5 text-sm">Configure identity management in Federation configuration.</Card>
  if (status.isPending) return <p role="status">Loading SPID identity records…</p>
  if (status.isError) return <p role="alert">SPID identity records are unavailable.</p>

  return <Card className="p-5">{section === 'audit' ?
    <FederatedIdentityAudit orgId={orgId} entries={status.data.audit} /> :
    <FederatedIdentityLifecycle orgId={orgId} provider="SPID" busy={action.isPending} canEnroll
      enrollments={status.data.enrollments} bindings={status.data.bindings} refreshing={status.isFetching}
      onRefresh={() => void status.refetch()} allowVerifiedAttribute={policy.data.verified_attribute_matching}
      onCreate={user_id => action.mutate({ path: '/enrollments', body: { user_id } })}
      onDecision={(id, approve, authorize_attribute) => action.mutate({
        path: '/enrollments/' + id + '/decision', body: { approve, authorize_attribute },
      })}
      onRevoke={id => action.mutate({ path: '/bindings/' + id + '/revoke' })}
      launch={launch && launch.start_url.startsWith('https://') && <form action={launch.start_url} method="post"
        className="flex flex-wrap items-end gap-2" target="_blank" rel="noopener noreferrer"
        onSubmit={() => window.setTimeout(() => setLaunch(undefined), 0)}>
        <input type="hidden" name="challenge" value={launch.challenge} />
        <Select name="idp_id" label="SPID identity provider" required value={issuer} onChange={event => setIssuer(event.target.value)}>
          <option value="">Select an identity provider</option>
          {idps.data?.map(item => <option value={item.id} key={item.id}>{item.display_name}{item.is_test ? ' (test)' : ''}</option>)}
        </Select>
        <Button type="submit" disabled={!issuer}>Authenticate upstream</Button>
        {idps.isError && <p role="alert">The SPID identity provider list is unavailable.</p>}
      </form>} />}
  </Card>
}
