import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Button, Input, Select, Modal , Card, PageHeader } from '@/components/ui'
import { useMemo, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useAuthStore } from '@/stores/auth'
import api, { toArr } from '@/lib/api'
import toast from 'react-hot-toast'
import { KeyRound, Plus, Trash2, Copy } from 'lucide-react'

interface APIKey {
  id: string
  name: string
  scope: string
  permissions?: string[]
  key_prefix?: string
  created_by?: string
  expires_at?: string
  created_at: string
  last_used_at?: string
  is_active: boolean
}

interface PermissionInfo {
  token: string
  resource: string
  action: string
  description: string
}

interface CreateAPIKeyResponse {
  key: string
  meta: APIKey
}

const SCOPE_OPTIONS = [
  { value: 'read-only', label: 'Read-Only' },
  { value: 'read-write', label: 'Read-Write' },
  { value: 'provision-only', label: 'Provision-Only' },
]

const card: React.CSSProperties = {
  background: 'var(--ui-surface)',
  border: '0.5px solid var(--clavex-border)',
  borderRadius: 12,
  padding: '20px 24px',
}

const inputStyle: React.CSSProperties = {
  width: '100%',
  padding: '8px 12px',
  borderRadius: 8,
  border: '0.5px solid var(--clavex-border)',
  fontSize: 13,
  background: "var(--ui-surface)",
  color: 'var(--clavex-text)',
  boxSizing: 'border-box',
}

const btnPrimary: React.CSSProperties = {
  display: 'flex', alignItems: 'center', gap: 6,
  padding: '8px 16px', borderRadius: 8, fontSize: 13, fontWeight: 500,
  background: 'var(--ui-action)', color: "var(--ui-surface)", border: 'none', cursor: 'pointer',
}

function formatDate(iso?: string) {
  return iso ? new Date(iso).toLocaleDateString() : '—'
}

export default function APIKeysPage() {
  const { orgId } = useAuthStore()
  const qc = useQueryClient()
  const [creating, setCreating] = useState(false)
  const [createdKey, setCreatedKey] = useState<string | null>(null)
  const [form, setForm] = useState<{ name: string; scope: string; expires_at: string; permissions: string[] }>({
    name: '', scope: 'read-write', expires_at: '', permissions: [],
  })

  const { data: keys = [], isLoading } = useQuery<APIKey[]>({
    queryKey: ['org-api-keys', orgId],
    queryFn: () => api.get(`/organizations/${orgId}/api-keys`).then(r => toArr<APIKey>(r.data)),
    enabled: !!orgId,
  })

  // Tokens the current admin holds — the only permissions they may grant.
  const { data: heldTokens = [], isSuccess: permissionsReady } = useQuery<string[]>({
    queryKey: ['my-admin-permissions', orgId],
    queryFn: () => api.get(`/organizations/${orgId}/my-admin-permissions`).then(r => toArr<string>(r.data)),
    enabled: !!orgId,
    staleTime: Infinity,
  })

  // Catalogue for human-readable labels/descriptions.
  const { data: catalogue = [] } = useQuery<PermissionInfo[]>({
    queryKey: ['admin-roles-permissions'],
    queryFn: () => api.get('/admin-roles/permissions').then(r => toArr<PermissionInfo>(r.data)),
    staleTime: Infinity,
  })

  // Only offer permissions the admin holds — anything else the server rejects.
  const grantable = useMemo(() => {
    const held = new Set(heldTokens)
    return catalogue.filter(p => held.has(p.token))
  }, [catalogue, heldTokens])

  // The mounted API uses RequireResourcePermission("security"): writes require
  // the existing security:write token, including legacy/superadmin effective permissions.
  const canManageKeys = permissionsReady && heldTokens.includes('security:write')

  const createM = useMutation({
    mutationFn: (body: { name: string; scope: string; permissions: string[]; expires_at?: string }) =>
      api.post<CreateAPIKeyResponse>(`/organizations/${orgId}/api-keys`, body),
    onSuccess: (res: { data: CreateAPIKeyResponse }) => {
      setCreatedKey(res.data.key)
      qc.invalidateQueries({ queryKey: ['org-api-keys', orgId] })
      setCreating(false)
      setForm({ name: '', scope: 'read-write', expires_at: '', permissions: [] })
      toast.success("API key created — copy it now, it won't be shown again")
    },
    onError: (err: unknown) => {
      const msg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg || 'Failed to create API key')
    },
  })

  const revokeM = useMutation({
    mutationFn: (id: string) => api.delete(`/organizations/${orgId}/api-keys/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['org-api-keys', orgId] })
      toast.success('API key revoked')
    },
    onError: () => toast.error('Failed to revoke API key'),
  })

  function togglePerm(token: string) {
    setForm(f => ({
      ...f,
      permissions: f.permissions.includes(token)
        ? f.permissions.filter(p => p !== token)
        : [...f.permissions, token],
    }))
  }

  function handleCreate() {
    if (!canManageKeys) return
    const body: { name: string; scope: string; permissions: string[]; expires_at?: string } = {
      name: form.name.trim(),
      scope: form.scope,
      permissions: form.permissions,
    }
    if (form.expires_at) body.expires_at = new Date(form.expires_at).toISOString()
    createM.mutate(body)
  }

  return (
    <div>
      <PageHeader title="API Keys"
        subtitle="Org-scoped machine keys for the Admin API (e.g. the Kubernetes operator, CI/CD). A key can only carry permissions you hold. Shown once at creation."
        action={<Button variant="primary" disabled={!canManageKeys}
          title={canManageKeys ? undefined : 'Requires security:write permission'} onClick={() => setCreating(true)}>
          <Plus size={14}/> New API key</Button>}/>

      {/* Newly created key banner */}
      {createdKey && (
        <div style={{
          background: "var(--ui-success-surface)", border: "0.5px solid var(--ui-success-text)", borderRadius: 12,
          padding: '16px 20px', marginBottom: 20, display: 'flex', alignItems: 'flex-start', gap: 16,
        }}>
          <div style={{ flex: 1 }}>
            <p style={{ fontWeight: 700, fontSize: 13, color: "var(--ui-success-text)", marginBottom: 8 }}>
              Copy your new API key — it won't be shown again
            </p>
            <code style={{
              display: 'block', padding: '8px 12px', borderRadius: 6, background: "var(--ui-surface)",
              border: '0.5px solid var(--clavex-border)', fontSize: 13, wordBreak: 'break-all',
              fontFamily: 'monospace', color: 'var(--clavex-ink)',
            }}>{createdKey}</code>
          </div>
          <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>
            <Button variant="secondary" style={{ ...btnPrimary, background: "var(--ui-surface)", color: 'var(--clavex-text)', border: '0.5px solid var(--clavex-border)' }}
              onClick={() => { navigator.clipboard.writeText(createdKey); toast.success('Copied!') }}>
              <Copy size={14} /> Copy
            </Button>
            <Button variant="unstyled" style={{ padding: '8px 12px', borderRadius: 8, fontSize: 13, border: 'none', background: 'transparent', cursor: 'pointer', color: 'var(--ui-muted)' }}
              onClick={() => setCreatedKey(null)}>Dismiss</Button>
          </div>
        </div>
      )}

      {/* Create form */}
      {creating && (
        <Modal open={creating && canManageKeys} title="Create API key" size="2xl" onClose={() => setCreating(false)}>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 16 }}>
            <div>

              <Input label={<>Name *</>}  style={inputStyle} value={form.name}
                onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
                placeholder="e.g. clavex-operator, CI/CD" />
            </div>
            <div>

              <Select label={<>Scope</>}  style={inputStyle} value={form.scope}
                onChange={e => setForm(f => ({ ...f, scope: e.target.value }))}>
                {SCOPE_OPTIONS.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
              </Select>
            </div>
            <div style={{ gridColumn: 'span 2' }}>

              <Input label={<>Expires at <span style={{ fontWeight: 400, color: 'var(--ui-muted)' }}>(optional)</span></>}  style={inputStyle} type="datetime-local" value={form.expires_at}
                onChange={e => setForm(f => ({ ...f, expires_at: e.target.value }))} />
            </div>
          </div>

          <label style={{ fontSize: 12, fontWeight: 500, display: 'block', marginBottom: 8 }}>
            Permissions * <span style={{ fontWeight: 400, color: 'var(--ui-muted)' }}>(only permissions you hold are listed)</span>
          </label>
          {grantable.length === 0 ? (
            <p style={{ fontSize: 12, color: 'var(--ui-muted)' }}>
              You hold no delegatable permissions, so you cannot mint a key.
            </p>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, maxHeight: 260, overflowY: 'auto', paddingRight: 4 }}>
              {grantable.map(p => (
                <label key={p.token} style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 12, cursor: 'pointer' }}>
                  <Input type="checkbox" checked={form.permissions.includes(p.token)}
                    onChange={() => togglePerm(p.token)} style={{ marginTop: 2 }} />
                  <span>
                    <code style={{ fontSize: 12, color: 'var(--ui-action)', fontWeight: 600 }}>{p.token}</code>
                    <span style={{ display: 'block', fontSize: 11, color: 'var(--ui-muted)' }}>{p.description}</span>
                  </span>
                </label>
              ))}
            </div>
          )}

          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 16 }}>
            <Button variant="secondary" style={{ padding: '7px 14px', borderRadius: 8, fontSize: 13, border: '0.5px solid var(--clavex-border)', background: "var(--ui-surface)", cursor: 'pointer' }}
              onClick={() => setCreating(false)}>Cancel</Button>
            <Button variant="primary" style={btnPrimary} onClick={handleCreate}
              disabled={!form.name.trim() || form.permissions.length === 0 || createM.isPending}>
              {createM.isPending ? 'Creating…' : 'Create key'}
            </Button>
          </div>
        </Modal>
      )}

      {/* Key list */}
      {isLoading ? (
        <p style={{ color: 'var(--ui-muted)', fontSize: 13 }}>Loading…</p>
      ) : keys.length === 0 ? (
        <Card style={{ ...card, textAlign: 'center', padding: 40, color: 'var(--ui-muted)' }}>
          <KeyRound size={36} style={{ opacity: 0.3, marginBottom: 12 }} />
          <p style={{ fontSize: 14 }}>No API keys yet</p>
        </Card>
      ) : (
        <div style={{ display: 'grid', gap: 8 }}>
          {keys.map(k => {
            const revoked = !k.is_active
            const expired = k.expires_at ? new Date(k.expires_at) < new Date() : false
            return (
              <Card key={k.id} style={{ ...card, display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6, flexWrap: 'wrap' }}>
                    <span style={{ fontWeight: 600, fontSize: 14 }}>{k.name}</span>
                    <span style={{ fontSize: 11, padding: '1px 8px', borderRadius: 12, background: "var(--ui-info-surface)", color: "var(--ui-info-text)" }}>{k.scope}</span>
                    {k.key_prefix && <code style={{ fontSize: 11, color: 'var(--ui-muted)' }}>{k.key_prefix}…</code>}
                    {revoked && <span style={{ fontSize: 11, padding: '1px 8px', borderRadius: 12, background: "var(--ui-danger-surface)", color: "var(--ui-danger-text)" }}>revoked</span>}
                    {!revoked && expired && <span style={{ fontSize: 11, padding: '1px 8px', borderRadius: 12, background: "var(--ui-warning-surface)", color: "var(--ui-warning-text)" }}>expired</span>}
                  </div>
                  {k.permissions && k.permissions.length > 0 && (
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 6 }}>
                      {k.permissions.map(p => (
                        <code key={p} style={{ fontSize: 10, padding: '1px 6px', borderRadius: 6, background: 'var(--ui-surface)', border: '0.5px solid var(--clavex-border)' }}>{p}</code>
                      ))}
                    </div>
                  )}
                  <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 12, color: 'var(--ui-muted)' }}>
                    <span>Created: {formatDate(k.created_at)}</span>
                    {k.last_used_at && <span>Last used: {formatDate(k.last_used_at)}</span>}
                    {k.expires_at && <span>Expires: {formatDate(k.expires_at)}</span>}
                  </div>
                </div>
                {!revoked && (
                  <Button variant="danger" style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '6px 12px', borderRadius: 8, fontSize: 12, border: "0.5px solid var(--ui-danger-surface)", background: "var(--ui-surface)", color: "var(--ui-danger-text)", cursor: 'pointer' }}
                    disabled={!canManageKeys} onClick={async () => { if ((await confirmAction(`Revoke API key "${k.name}"?`))) revokeM.mutate(k.id) }}>
                    <Trash2 size={13} /> Revoke
                  </Button>
                )}
              </Card>
            )
          })}
        </div>
      )}
    </div>
  )
}
