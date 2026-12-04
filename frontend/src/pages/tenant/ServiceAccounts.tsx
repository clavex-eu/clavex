import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Button, Input, Modal , Card } from '@/components/ui'
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useAuthStore } from '@/stores/auth'
import api from '@/lib/api'
import toast from 'react-hot-toast'
import { Bot, Plus, Trash2, Eye, EyeOff, Copy, RefreshCw } from 'lucide-react'

interface ServiceAccount {
  id: string
  name: string
  description?: string
  client_id: string
  scopes: string[]
  is_active: boolean
  created_at: string
  last_used_at?: string
}

interface CreateServiceAccountRequest {
  name: string
  description?: string
  scopes: string[]
}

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

const btnDanger: React.CSSProperties = {
  padding: '6px 12px', borderRadius: 8, fontSize: 12, border: 'none',
  background: "var(--ui-danger-surface)", color: "var(--ui-danger-text)", cursor: 'pointer',
}

export default function ServiceAccountsPage() {
  const { orgId } = useAuthStore()
  const qc = useQueryClient()
  const [creating, setCreating] = useState(false)
  const [form, setForm] = useState<CreateServiceAccountRequest>({ name: '', scopes: [] })
  const [newSecret, setNewSecret] = useState<{ client_id: string; client_secret: string } | null>(null)
  const [showSecret, setShowSecret] = useState(false)

  const { data: accounts = [], isLoading } = useQuery<ServiceAccount[]>({
    queryKey: ['service-accounts', orgId],
    queryFn: () => api.get(`/organizations/${orgId}/service-accounts`).then(r =>
      Array.isArray(r.data) ? r.data : (r.data?.items ?? [])),
    enabled: !!orgId,
  })

  const createMutation = useMutation({
    mutationFn: (body: CreateServiceAccountRequest) =>
      api.post(`/organizations/${orgId}/service-accounts`, body),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['service-accounts', orgId] })
      setNewSecret({ client_id: res.data.client_id, client_secret: res.data.client_secret })
      setCreating(false)
      setForm({ name: '', scopes: [] })
    },
    onError: () => toast.error('Failed to create service account'),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/organizations/${orgId}/service-accounts/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['service-accounts', orgId] })
      toast.success('Service account deleted')
    },
    onError: () => toast.error('Failed to delete'),
  })

  const rotateMutation = useMutation({
    mutationFn: (id: string) =>
      api.post(`/organizations/${orgId}/service-accounts/${id}/rotate-secret`),
    onSuccess: (res) => {
      setNewSecret({ client_id: res.data.client_id, client_secret: res.data.client_secret })
      toast.success('Secret rotated — copy it now, it won\'t be shown again')
    },
    onError: () => toast.error('Failed to rotate secret'),
  })

  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 28 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <Bot size={22} color="var(--ui-action)" />
          <div>
            <h1 style={{ fontSize: 20, fontWeight: 700, margin: 0 }}>Service Accounts</h1>
            <p style={{ fontSize: 13, margin: 0, color: 'var(--ui-muted)' }}>
              Machine-to-machine credentials for CI/CD pipelines and backend services
            </p>
          </div>
        </div>
        <Button variant="primary" style={btnPrimary} onClick={() => setCreating(true)}>
          <Plus size={14} /> New account
        </Button>
      </div>

      {/* New secret banner */}
      {newSecret && (
        <Card style={{ ...card, marginBottom: 20, background: "var(--ui-success-surface)", borderColor: "var(--ui-success-text)" }}>
          <p style={{ fontWeight: 600, color: "var(--ui-success-text)", margin: '0 0 8px' }}>
            ✓ Service account ready — copy the secret now
          </p>
          <div style={{ display: 'flex', gap: 8, marginBottom: 6 }}>
            <span style={{ fontSize: 12, color: 'var(--ui-muted)', minWidth: 90 }}>Client ID</span>
            <code style={{ fontSize: 12 }}>{newSecret.client_id}</code>
            <Button aria-label="Copy client ID" variant="unstyled" style={{ marginLeft: 'auto', background: 'none', border: 'none', cursor: 'pointer' }}
              onClick={() => { navigator.clipboard.writeText(newSecret.client_id); toast.success('Copied') }}>
              <Copy size={14} />
            </Button>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <span style={{ fontSize: 12, color: 'var(--ui-muted)', minWidth: 90 }}>Client Secret</span>
            <code style={{ fontSize: 12, flex: 1, wordBreak: 'break-all' }}>
              {showSecret ? newSecret.client_secret : '••••••••••••••••••••••••••••••'}
            </code>
            <Button aria-label="Show or hide client secret" variant="unstyled" style={{ background: 'none', border: 'none', cursor: 'pointer' }}
              onClick={() => setShowSecret(s => !s)}>
              {showSecret ? <EyeOff size={14} /> : <Eye size={14} />}
            </Button>
            <Button aria-label="Copy client secret" variant="unstyled" style={{ background: 'none', border: 'none', cursor: 'pointer' }}
              onClick={() => { navigator.clipboard.writeText(newSecret.client_secret); toast.success('Copied') }}>
              <Copy size={14} />
            </Button>
          </div>
          <Button variant="unstyled" style={{ marginTop: 12, fontSize: 12, color: "var(--ui-muted)", background: 'none', border: 'none', cursor: 'pointer' }}
            onClick={() => setNewSecret(null)}>
            Dismiss
          </Button>
        </Card>
      )}

      {/* Create form */}
      {creating && (
        <Modal open={creating} title="New service account" size="2xl" onClose={() => setCreating(false)}>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>

              <Input label={<>Name *</>}  style={inputStyle} value={form.name}
                onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
                placeholder="e.g. ci-deploy-bot" />
            </div>
            <div>

              <Input label={<>Description</>}  style={inputStyle} value={form.description ?? ''}
                onChange={e => setForm(f => ({ ...f, description: e.target.value }))}
                placeholder="Optional description" />
            </div>
            <div>

              <Input label={<>Scopes (space-separated)</>}  style={inputStyle} value={form.scopes.join(' ')}
                onChange={e => setForm(f => ({ ...f, scopes: e.target.value.split(' ').filter(Boolean) }))}
                placeholder="openid profile email" />
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
              <Button variant="secondary" style={{ padding: '7px 14px', borderRadius: 8, fontSize: 13, border: '0.5px solid var(--clavex-border)', background: "var(--ui-surface)", cursor: 'pointer' }}
                onClick={() => setCreating(false)}>Cancel</Button>
              <Button variant="primary" style={btnPrimary} onClick={() => createMutation.mutate(form)}
                disabled={!form.name || createMutation.isPending}>
                {createMutation.isPending ? 'Creating…' : 'Create'}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {/* List */}
      {isLoading ? (
        <p style={{ color: 'var(--ui-muted)', fontSize: 13 }}>Loading…</p>
      ) : accounts.length === 0 ? (
        <Card style={{ ...card, textAlign: 'center', padding: 40, color: 'var(--ui-muted)' }}>
          <Bot size={36} style={{ opacity: 0.3, marginBottom: 12 }} />
          <p style={{ fontSize: 14 }}>No service accounts yet</p>
        </Card>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {accounts.map(sa => (
            <Card key={sa.id} style={{ ...card, display: 'flex', alignItems: 'center', gap: 16 }}>
              <div style={{ flex: 1 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontWeight: 600, fontSize: 14 }}>{sa.name}</span>
                  <span style={{
                    fontSize: 11, padding: '2px 8px', borderRadius: 12,
                    background: sa.is_active ? "var(--ui-success-surface)" : "var(--ui-info-surface)",
                    color: sa.is_active ? "var(--ui-success-text)" : "var(--ui-info-text)",
                  }}>{sa.is_active ? 'active' : 'disabled'}</span>
                </div>
                {sa.description && <p style={{ fontSize: 12, color: 'var(--ui-muted)', margin: '2px 0 0' }}>{sa.description}</p>}
                <code style={{ fontSize: 11, color: 'var(--ui-muted)' }}>{sa.client_id}</code>
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <Button variant="secondary" style={{ ...btnDanger, background: "var(--ui-info-surface)", color: "var(--ui-info-text)", display: 'flex', alignItems: 'center', gap: 4 }}
                  onClick={() => rotateMutation.mutate(sa.id)} title="Rotate secret">
                  <RefreshCw size={12} /> Rotate
                </Button>
                <Button variant="danger" style={{ ...btnDanger, display: 'flex', alignItems: 'center', gap: 4 }}
                  onClick={async () => { if ((await confirmAction(`Delete "${sa.name}"?`))) deleteMutation.mutate(sa.id) }}>
                  <Trash2 size={12} /> Delete
                </Button>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
