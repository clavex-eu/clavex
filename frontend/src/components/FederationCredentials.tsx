import { confirmAction } from '@/components/ui/ConfirmationHost'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import api from '@/lib/api'
import { Badge, Button, Card, Input, Select } from '@/components/ui'

export const federationPurposes = {
  'saml-request-signing': 'SAML request signing',
  'saml-assertion-signing': 'SAML response and assertion signing',
  'saml-decryption': 'SAML assertion decryption',
  'saml-metadata-signing': 'SAML metadata signing',
  'openid-federation-signing': 'OpenID Federation signing',
  'saml-spid-platform': 'SPID platform registration',
  'saml-bundid-legacy-pair': 'BundID SAML registered signing and decryption',
} as const

export interface FederationCredential {
  id: string
  org_id: string | null
  purpose: keyof typeof federationPurposes
  source: 'generated' | 'imported'
  state: 'ready' | 'revoked' | 'retired'
  certificate_der: string
  certificate_sha256: string
  not_before: string
  not_after: string
  changed_at: string
  references?: { provider_id: string; slot: string }[]
}

const instant = (value: string) => new Date(value).toLocaleString()
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

export function downloadFederationCertificate(credential: FederationCredential) {
  const lines = credential.certificate_der.match(/.{1,64}/g)?.join('\n') ?? ''
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([`-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`], { type: 'application/x-pem-file' }))
  link.download = `federation-${credential.id}.pem`
  link.click()
  URL.revokeObjectURL(link.href)
}

export default function FederationCredentials({ orgId }: { orgId?: string }) {
  const prefix = orgId ? `/organizations/${orgId}` : '/superadmin'
  const path = prefix + '/federation-credentials'
  const key = ['federation-credentials', path]
  const qc = useQueryClient()
  const [purpose, setPurpose] = useState<keyof typeof federationPurposes>('saml-request-signing')
  const [history, setHistory] = useState(false)
  const [grantID, setGrantID] = useState('')
  const [grantKey, setGrantKey] = useState('')
  const credentials = useQuery({ queryKey: key, queryFn: async () => (await api.get<FederationCredential[]>(path)).data, retry: false })
  const events = useQuery({
    queryKey: [...key, 'audit'],
    queryFn: async () => (await api.get<{ action: string; created_at: string; resource_id: string }[]>(path + '/audit')).data,
    enabled: history,
  })
  const action = useMutation({
    mutationFn: ({ suffix, body, put }: { suffix: string; body: object; put?: boolean }) =>
      put ? api.put(path + suffix, body) : api.post(path + suffix, body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: key })
      void qc.invalidateQueries({ queryKey: ['sweden-provider'] })
      toast.success('Federation credential updated')
    },
    onError: () => toast.error('Credential operation was rejected'),
  })

  async function importEnvelope(file: File) {
    try {
      if (file.size > 32768) throw new Error()
      const parsed = JSON.parse(await file.text()) as Record<string, unknown>
      const { purpose, encrypted_pkcs8, certificate_der } = parsed
      if (typeof purpose !== 'string' || !Object.prototype.hasOwnProperty.call(federationPurposes, purpose) ||
          typeof encrypted_pkcs8 !== 'string' || typeof certificate_der !== 'string' ||
          !/^[A-Za-z0-9+/=]+$/.test(encrypted_pkcs8) || !/^[A-Za-z0-9+/=]+$/.test(certificate_der) ||
          Object.keys(parsed).length !== 3) throw new Error()
      action.mutate({ suffix: '', body: { purpose, encrypted_pkcs8, certificate_der } })
    } catch {
      toast.error('Choose an encrypted import envelope from the federation credential sealing tool.')
    }
  }

  return <Card className="mt-5 space-y-4 p-5">
    <div>
      <h2 className="font-semibold">Federation credentials</h2>
      <p className="text-sm text-gray-600">{orgId ? 'Organization-owned versions' : 'Shared installation versions and per-provider grants'}</p>
    </div>
    {credentials.isError ? <p role="alert" className="text-sm">Federation credentials are unavailable for this session.</p> :
      <div className="flex flex-wrap items-end gap-3">
        <Select label="Credential purpose" aria-label="Credential purpose" value={purpose} onChange={e => setPurpose(e.target.value as typeof purpose)}>
          {Object.entries(federationPurposes).filter(([id]) => id !== 'saml-bundid-legacy-pair' && id !== 'saml-spid-platform').map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </Select>
        <Button type="button" disabled={action.isPending || credentials.isPending} onClick={() => action.mutate({ suffix: '', body: { purpose } })}>Generate credential</Button>
        <label className="text-sm font-medium">Import encrypted envelope
          <Input type="file" accept=".json,application/json" className="block max-w-64 text-xs" disabled={action.isPending} onChange={event => {
            const file = event.target.files?.[0]
            event.currentTarget.value = ''
            if (file) void importEnvelope(file)
          }} />
        </label>
      </div>}
    {credentials.isSuccess && !credentials.data.length && <p className="text-sm text-gray-600">No managed federation credentials.</p>}
    <ul className="divide-y divide-gray-100">
      {credentials.data?.map(item => {
        const expired = Date.parse(item.not_after) <= Date.now()
        return <li key={item.id} className="flex flex-wrap items-start justify-between gap-3 py-3">
          <div className="min-w-0 text-sm">
            <p className="flex flex-wrap items-center gap-2 font-medium">{federationPurposes[item.purpose]}
              <Badge variant={item.state === 'ready' && !expired ? 'green' : 'gray'}>{item.state === 'ready' && expired ? 'Expired' : item.state}</Badge>
            </p>
            <p className="text-xs text-gray-600">{item.org_id ? 'Organization' : 'Installation'} · {item.source} · {instant(item.not_before)} to {instant(item.not_after)}</p>
            <p className="break-all font-mono text-xs text-gray-600">{item.certificate_sha256}</p>
            <p className="break-all font-mono text-xs">{item.id}</p>
            {item.references?.map(ref => <p key={ref.provider_id + ref.slot} className="text-xs">{ref.slot.replace(/_/g, ' ')} · {ref.provider_id}</p>)}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" size="sm" onClick={() => downloadFederationCertificate(item)}>Certificate</Button>
            {!orgId && item.state === 'ready' && item.purpose !== 'saml-spid-platform' && <Button variant="secondary" size="sm" onClick={() => { setGrantKey(item.id); setGrantID('') }}>Manage grant</Button>}
            {item.state === 'ready' && !expired && <Button variant="secondary" size="sm" disabled={action.isPending} onClick={async () => {
              if ((await confirmAction('Revoke this credential immediately? Any provider using it may stop authenticating.'))) {
                action.mutate({ suffix: `/${item.id}/state`, body: { state: 'revoked' } })
              }
            }}>Revoke</Button>}
            {item.purpose === 'openid-federation-signing' && <Button variant="secondary" size="sm" disabled={action.isPending} onClick={async () => {
              if ((await confirmAction('Record this federation credential as compromised? Historical verification will reject statements signed with it.'))) {
                action.mutate({ suffix: `/${item.id}/state`, body: { state: 'revoked', reason: 'compromised' } })
              }
            }}>Report compromise</Button>}
            {item.state !== 'retired' && expired && <Button variant="secondary" size="sm" disabled={action.isPending}
              onClick={() => action.mutate({ suffix: `/${item.id}/state`, body: { state: 'retired' } })}>Retire</Button>}
          </div>
        </li>
      })}
    </ul>
    {grantKey && <section className="space-y-2 border-t border-gray-200 pt-3">
      <h3 className="text-sm font-semibold">Explicit provider grant</h3>
      <Input label="Provider ID" value={grantID} onChange={event => setGrantID(event.target.value)} />
      <div className="flex flex-wrap gap-2">
        {[true, false].map(allowed => <Button key={String(allowed)} size="sm" variant="secondary"
          disabled={!uuidPattern.test(grantID) || action.isPending} onClick={async () => {
            if ((await confirmAction(`${allowed ? 'Grant' : 'Remove'} use of this installation credential for provider ${grantID}?`))) {
              action.mutate({ suffix: `/${grantKey}/grant`, put: true, body: { provider_id: grantID, allowed } })
            }
          }}>{allowed ? 'Grant use' : 'Remove grant'}</Button>)}
        <Button variant="secondary" size="sm" onClick={() => setGrantKey('')}>Close</Button>
      </div>
    </section>}
    <details onToggle={event => setHistory(event.currentTarget.open)}>
      <summary className="cursor-pointer text-sm font-medium">Credential audit</summary>
      {events.isError && <p role="alert" className="text-sm">Credential audit is unavailable.</p>}
      <ul className="mt-2 space-y-1 text-xs text-gray-600">
        {events.data?.map(entry => <li key={entry.resource_id + entry.created_at}>{instant(entry.created_at)} · {entry.action} · {entry.resource_id}</li>)}
      </ul>
    </details>
  </Card>
}
