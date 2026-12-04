import { confirmAction } from '@/components/ui/ConfirmationHost'
import { useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { isAxiosError } from 'axios'
import { Badge, Button, Input, Select } from '@/components/ui'
import api from '@/lib/api'
import { orgPath } from '@/lib/federationProviders'

interface LocalUser {
  id: string
  email: string
  first_name?: string
  last_name?: string
  is_active: boolean
  mfa_required?: boolean
  required_actions?: string[]
}

export interface Enrollment {
  id: string
  user_id: string
  state: string
  expires_at: string
  decided_at?: string
  evidence_reference?: string
  issuer?: string
  assurance?: string
  authenticated_at?: string
  verified_attribute?: boolean
}

export interface Binding {
  id: string
  user_id: string
  issuer: string
  created_at: string
  revoked_at?: string
  verified_attribute_matching?: boolean
}

export interface IdentityAuditEntry {
  action: string
  resource_id: string
  user_id?: string
  created_at: string
}

const userLabel = (user: LocalUser) => [user.first_name, user.last_name].filter(Boolean).join(' ')
const isActiveUser = (user: LocalUser) => user.is_active && !user.mfa_required && !user.required_actions?.length
function Timestamp({ value }: { value?: string }) {
  return value ? <time dateTime={value}>{new Date(value).toLocaleString()}</time> : null
}

function UserLabel({ orgId, id }: { orgId: string; id: string }) {
  const user = useQuery({
    queryKey: ['federated-local-user', orgId, id],
    queryFn: async () => (await api.get<LocalUser>(`${orgPath(orgId)}/users/${id}`)).data,
    retry: false,
    staleTime: 60_000,
  })
  return <strong>{user.data ? userLabel(user.data) || user.data.email : 'Local account'}</strong>
}

export function FederatedIdentityAudit({ orgId, entries }: { orgId: string; entries: IdentityAuditEntry[] }) {
  return entries.length ? <ul className="divide-y divide-gray-100">
    {entries.map(entry => <li key={`${entry.action}-${entry.resource_id}-${entry.created_at}`} className="py-3 text-sm">
      <p className="font-medium capitalize">{entry.action.replace(/^federation\./, '').replace(/\./g, ' ')}</p>
      <p className="text-xs text-gray-600"><Timestamp value={entry.created_at} /> · {entry.user_id ? <UserLabel orgId={orgId} id={entry.user_id} /> : 'System'}</p>
      <p className="break-all font-mono text-xs text-gray-500">{entry.resource_id}</p>
    </li>)}
  </ul> : <p className="text-sm text-gray-600">No federation audit events to display.</p>
}

function UserSearch({ orgId, disabled, onSelect }: { orgId: string; disabled: boolean; onSelect: (id: string) => void }) {
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState<string>()
  const [selected, setSelected] = useState('')
  const users = useQuery({
    queryKey: ['federated-user-search', orgId, query],
    queryFn: async ({ signal }) => (await api.get<{ items: LocalUser[] | null }>(orgPath(orgId) + '/users', {
      params: { q: query, limit: 30 }, signal,
    })).data.items ?? [],
    enabled: query !== undefined,
    retry: false,
  })
  const candidates = (users.data ?? []).filter(isActiveUser)
  const accessDenied = isAxiosError(users.error) && users.error.response?.status === 403

  return (
    <div className="space-y-3">
      <form className="flex flex-wrap items-end gap-2" onSubmit={event => {
        event.preventDefault()
        setSelected('')
        const value = search.trim()
        if (value === query) void users.refetch()
        else setQuery(value)
      }}>
        <div className="min-w-56 flex-1"><Input aria-label="Find a local user" label="Find a local user" placeholder="Search by name or email" value={search}
          onChange={event => { setSearch(event.target.value); setSelected('') }} /></div>
        <Button type="submit" variant="secondary" disabled={disabled || users.isFetching}>Search</Button>
      </form>
      {users.isError && <p role="alert" className="text-sm text-red-700">
        {accessDenied ? 'User search requires permission to read this organization’s directory.' : 'User search is currently unavailable.'}
      </p>}
      {users.isSuccess && !candidates.length && <p className="text-sm text-gray-600">No matching users available for enrollment.</p>}
      {candidates.length > 0 && <form className="flex flex-wrap items-end gap-2" onSubmit={event => {
        event.preventDefault()
        if (candidates.some(user => user.id === selected) && search.trim() === query) onSelect(selected)
      }}>
        <div className="min-w-56 flex-1">
          <Select aria-label="Local account" label="Local account" value={selected} required disabled={search.trim() !== query} onChange={event => setSelected(event.target.value)}>
            <option value="">Select an account</option>
            {candidates.map(user => <option key={user.id} value={user.id}>{userLabel(user) ? `${userLabel(user)} · ${user.email}` : user.email}</option>)}
          </Select>
        </div>
        <Button type="submit" disabled={disabled || !selected || search.trim() !== query}>Create enrollment</Button>
      </form>}
    </div>
  )
}

interface LifecycleProps {
  orgId: string
  provider: string
  enrollments: Enrollment[]
  bindings: Binding[]
  busy: boolean
  canEnroll: boolean
  refreshing: boolean
  launch?: ReactNode
  onRefresh: () => void
  onCreate: (userId: string) => void
  allowVerifiedAttribute?: boolean
  onDecision: (id: string, approve: boolean, authorizeAttribute?: boolean) => void
  onRevoke: (id: string) => void
}

export function FederatedIdentityLifecycle(props: LifecycleProps) {
  const { orgId, provider, enrollments, bindings, busy } = props
  const [showHistory, setShowHistory] = useState(false)
  const [attributeEnrollment, setAttributeEnrollment] = useState<Record<string, boolean>>({})
  const pending = enrollments.filter(item => ['new', 'started', 'verified'].includes(item.state) && Date.parse(item.expires_at) > Date.now())
  const history = enrollments.filter(item => !pending.includes(item))
  const active = bindings.filter(item => !item.revoked_at)
  const revoked = bindings.filter(item => item.revoked_at)

  function enrollmentRow(item: Enrollment, isPending: boolean) {
    const state = !isPending && ['new', 'started', 'verified'].includes(item.state) ? 'expired' : item.state
    return <li key={item.id} className="flex flex-wrap items-start justify-between gap-2 py-3 text-sm">
      <div>
        <div className="flex flex-wrap items-center gap-2"><UserLabel orgId={orgId} id={item.user_id} /> <Badge variant={state === 'verified' ? 'green' : 'gray'}>{state}</Badge></div>
        <p className="text-xs text-gray-600">{provider} · {item.decided_at ? 'Decided ' : 'Expires '}<Timestamp value={item.decided_at ?? item.expires_at} /></p>
        {item.evidence_reference && <p className="break-all text-xs text-gray-600">Verified identity {item.evidence_reference}{item.authenticated_at && <> · <Timestamp value={item.authenticated_at} /></>}</p>}
      </div>
      {isPending && state === 'verified' && <div className="flex flex-wrap items-center gap-2">
        {props.allowVerifiedAttribute && item.verified_attribute && <label className="text-xs">
          <Input type="checkbox" className="mr-1" checked={!!attributeEnrollment[item.id]}
            onChange={e => setAttributeEnrollment(previous => ({ ...previous, [item.id]: e.target.checked }))} />
          Authorize verified fiscal-number matching
        </label>}
        <Button size="sm" disabled={busy} onClick={async () => {
          if ((await confirmAction(`Approve this verified ${provider} identity for the selected local account?`))) props.onDecision(item.id, true, !!props.allowVerifiedAttribute && !!item.verified_attribute && !!attributeEnrollment[item.id])
        }}>Approve</Button>
        <Button size="sm" variant="secondary" disabled={busy} onClick={() => props.onDecision(item.id, false)}>Reject</Button>
      </div>}
    </li>
  }

  function bindingRow(binding: Binding) {
    return <li key={binding.id} className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2"><UserLabel orgId={orgId} id={binding.user_id} /> <Badge variant={binding.revoked_at ? 'gray' : 'green'}>{binding.revoked_at ? 'Revoked' : 'Active'}</Badge></div>
        <p className="text-xs text-gray-600">{provider} · {binding.revoked_at ? 'Revoked ' : 'Created '}<Timestamp value={binding.revoked_at ?? binding.created_at} /></p>
        {binding.verified_attribute_matching && <p className="text-xs text-gray-600">Verified fiscal-number matching authorized</p>}
        <p className="break-all font-mono text-xs text-gray-500">{binding.id}</p>
      </div>
      {!binding.revoked_at && <Button size="sm" variant="secondary" disabled={busy} onClick={async () => {
        if ((await confirmAction(`Revoke binding ${binding.id} for future login?`))) props.onRevoke(binding.id)
      }}>Revoke</Button>}
    </li>
  }

  return <div className="space-y-5">
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">Enroll a user</h3>
        <Button type="button" variant="secondary" size="sm" disabled={props.refreshing} onClick={props.onRefresh}>Reload identities</Button>
      </div>
      <UserSearch orgId={orgId} disabled={!props.canEnroll || busy} onSelect={props.onCreate} />
      {props.launch}
      <h4 className="text-sm font-medium">Pending enrollments</h4>
      {pending.length ? <ul className="divide-y divide-gray-100">{pending.map(item => enrollmentRow(item, true))}</ul>
        : <p className="text-sm text-gray-600">No pending enrollments.</p>}
    </section>
    <section className="border-t border-gray-200 pt-4">
      <h3 className="font-semibold">Active bindings</h3>
      {active.length ? <ul className="divide-y divide-gray-100">{active.map(bindingRow)}</ul>
        : <p className="mt-2 text-sm text-gray-600">No active bindings.</p>}
    </section>
    <details className="border-t border-gray-200 pt-4" onToggle={event => setShowHistory(event.currentTarget.open)}>
      <summary className="cursor-pointer font-medium">Identity history</summary>
      {showHistory && <>
        <h4 className="mt-3 text-sm font-medium">Revoked bindings</h4>
        {revoked.length ? <ul className="divide-y divide-gray-100">{revoked.map(bindingRow)}</ul> : <p className="text-sm text-gray-600">No revoked bindings.</p>}
        <h4 className="mt-3 text-sm font-medium">Past enrollments</h4>
        {history.length ? <ul className="divide-y divide-gray-100">{history.map(item => enrollmentRow(item, false))}</ul> : <p className="text-sm text-gray-600">No enrollment history.</p>}
      </>}
    </details>
  </div>
}


export function FederationSelfServiceControl({ enabled, onChange }: { enabled: boolean; onChange: (enabled: boolean) => void }) {
  return <label className="block text-sm">
    <Input type="checkbox" className="mr-2" checked={enabled} onChange={event => onChange(event.target.checked)} />
    Allow self-service linking
    <span className="ml-6 mt-1 block text-gray-600">
      Eligible users must confirm their current password, authenticate upstream and approve the link in Account Security.
    </span>
  </label>
}
