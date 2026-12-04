import { TabBar } from '@/components/ui/TabBar'
import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Button, Input , Card , Modal } from '@/components/ui'
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import api, { toArr } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'
import toast from 'react-hot-toast'
import { Plus, Trash2, ArrowRightLeft, Shield } from 'lucide-react'

const card = {
  background: 'var(--clavex-surface-card)',
  border: "0.5px solid var(--ui-muted)",
  boxShadow: "0 1px 4px var(--ui-text)",
  borderRadius: 12,
  padding: '24px',
}
const inp = {
  width: '100%',
  background: 'var(--ui-surface)',
  border: '0.5px solid rgba(93,202,165,0.2)',
  borderRadius: 8,
  padding: '8px 12px',
  color: 'var(--clavex-text)',
  fontSize: 14,
  outline: 'none',
}
const lbl = { fontSize: 12, fontWeight: 600, color: 'var(--ui-action)', marginBottom: 4 }
const btn = (variant: 'primary' | 'danger' | 'ghost' = 'primary') => ({
  display: 'inline-flex', alignItems: 'center', gap: 6,
  padding: '8px 16px', borderRadius: 8, fontSize: 13, fontWeight: 600,
  cursor: 'pointer', border: 'none', transition: 'opacity 0.15s',
  ...(variant === 'primary' ? {
    background: 'var(--ui-action)', color: "var(--ui-nav)",
  } : variant === 'danger' ? {
    background: "var(--ui-danger-surface)", color: "var(--ui-danger-text)",
    border: "0.5px solid var(--ui-danger-text)",
  } : {
    background: 'transparent', color: 'var(--ui-action)',
    border: "0.5px solid var(--ui-muted)",
  }),
})

interface Trust {
  id: string
  target_org_slug?: string
  target_org_id: string
  source_org_slug?: string
  source_org_id: string
  allowed_scopes?: string[]
  allowed_client_ids?: string[]
  max_token_ttl?: number
  require_mfa?: boolean
  created_by?: string
  created_at: string
}

function TagInput({ value, onChange, placeholder }: {
  value: string[]; onChange: (v: string[]) => void; placeholder?: string
}) {
  const [draft, setDraft] = useState('')

  const add = () => {
    const t = draft.trim()
    if (t && !value.includes(t)) onChange([...value, t])
    setDraft('')
  }

  return (
    <div>
      <div style={{ display: 'flex', gap: 6, marginBottom: 6, flexWrap: 'wrap' }}>
        {value.map(v => (
          <span key={v} style={{
            display: 'inline-flex', alignItems: 'center', gap: 4,
            padding: '2px 8px', borderRadius: 20,
            background: "var(--ui-surface-muted)", color: 'var(--ui-action)',
            fontSize: 12,
          }}>
            {v}
            <Button variant="unstyled" onClick={() => onChange(value.filter(x => x !== v))}
              style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'inherit', padding: 0 }}>×</Button>
          </span>
        ))}
      </div>
      <div style={{ display: 'flex', gap: 6 }}>
        <Input
          style={{ ...inp, flex: 1 }}
          value={draft}
          onChange={e => setDraft(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && (e.preventDefault(), add())}
          placeholder={placeholder}
        />
        <Button variant="secondary" onClick={add} style={btn('ghost')}>Add</Button>
      </div>
    </div>
  )
}

export default function CrossOrgTrustPage() {
  const { orgId } = useAuthStore()
  const qc = useQueryClient()
  const [tab, setTab] = useState<'outbound' | 'inbound'>('outbound')
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState({
    target_org_slug: '',
    allowed_scopes: [] as string[],
    allowed_client_ids: [] as string[],
    max_token_ttl: '' as string,
    require_mfa: false,
  })

  const base = `/organizations/${orgId}/cross-org-trusts`

  const outboundQ = useQuery<Trust[]>({
    queryKey: ['cross-org-trusts', orgId],
    queryFn: () => api.get(base).then(r => toArr<Trust>(r.data)),
    enabled: !!orgId,
  })

  const inboundQ = useQuery<Trust[]>({
    queryKey: ['cross-org-trusts-inbound', orgId],
    queryFn: () => api.get(`${base}/inbound`).then(r => toArr<Trust>(r.data)),
    enabled: !!orgId,
  })

  const createM = useMutation({
    mutationFn: (body: typeof form) => api.post(base, {
      ...body,
      max_token_ttl: body.max_token_ttl ? parseInt(body.max_token_ttl, 10) : undefined,
    }),
    onSuccess: () => {
      toast.success('Trust created')
      qc.invalidateQueries({ queryKey: ['cross-org-trusts', orgId] })
      setShowCreate(false)
      setForm({ target_org_slug: '', allowed_scopes: [], allowed_client_ids: [], max_token_ttl: '', require_mfa: false })
    },
    onError: () => toast.error('Failed to create trust'),
  })

  const revokeM = useMutation({
    mutationFn: (id: string) => api.delete(`${base}/${id}`),
    onSuccess: () => {
      toast.success('Trust revoked')
      qc.invalidateQueries({ queryKey: ['cross-org-trusts', orgId] })
    },
    onError: () => toast.error('Failed to revoke trust'),
  })

  const outboundTrusts = outboundQ.data ?? []
  const inboundTrusts = inboundQ.data ?? []

  return (
    <div>
      {/* Header */}
      <div style={{ marginBottom: 28 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
          <ArrowRightLeft style={{ color: 'var(--ui-action)' }} className="h-5 w-5" />
          <h1 style={{ fontSize: 22, fontWeight: 700, color: 'var(--clavex-text)' }}>Cross-Org Trust</h1>
        </div>
        <p style={{ fontSize: 14, color: 'var(--ui-action)' }}>
          Allow users from other organizations to authenticate in this org (outbound trusts), or see which orgs trust yours (inbound).
        </p>
      </div>

      {/* Tabs */}
      <TabBar style={{ display: 'flex', gap: 4, marginBottom: 20, borderBottom: "0.5px solid var(--ui-muted)" }}>
        {(['outbound', 'inbound'] as const).map(t => (
          <Button role="tab" aria-selected={tab === t} tabIndex={tab === t ? 0 : -1} variant="unstyled" key={t} onClick={() => setTab(t)} style={{
            padding: '8px 18px', fontSize: 13, fontWeight: 600,
            background: 'none', border: 'none', cursor: 'pointer',
            color: tab === t ? 'var(--ui-action)' : 'var(--ui-action)',
            borderBottom: tab === t ? '2px solid var(--ui-action)' : '2px solid transparent',
            marginBottom: -1,
          }}>
            {t === 'outbound' ? 'Outbound Trusts' : 'Inbound Trusts'}
          </Button>
        ))}
      </TabBar>

      {tab === 'outbound' && (
        <div>
          <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 16 }}>
            <Button variant="primary" onClick={() => setShowCreate(v => !v)} style={btn()}>
              <Plus className="h-4 w-4" />
              New Trust
            </Button>
          </div>

          {/* Create form */}
          {showCreate && (
            <Modal open={showCreate} title="Create outbound trust" size="2xl" onClose={() => setShowCreate(false)}>
              <h3 style={{ fontSize: 15, fontWeight: 700, color: 'var(--clavex-text)', marginBottom: 16 }}>Create Outbound Trust</h3>
              <p>A trust limits the relationship. Delegation between different clients additionally requires an approved binding, explicit user consent and a signed delegation proof. Revoking a trust retains its record; existing relationships must be changed through a versioned policy update.</p>
              <div style={{ display: 'grid', gap: 14 }}>
                <div>

                  <Input label={<>Target Organization Slug *</>} style={inp} placeholder="e.g. acme-corp"
                    value={form.target_org_slug}
                    onChange={e => setForm(f => ({ ...f, target_org_slug: e.target.value }))} />
                </div>
                <div>
                  <p style={lbl}>Allowed Scopes (optional — no additional trust cap when empty)</p>
                  <TagInput value={form.allowed_scopes} onChange={v => setForm(f => ({ ...f, allowed_scopes: v }))} placeholder="openid, profile, email…" />
                </div>
                <div>
                  <p style={lbl}>Allowed Target Client IDs (required — no clients allowed when empty)</p>
                  <TagInput value={form.allowed_client_ids} onChange={v => setForm(f => ({ ...f, allowed_client_ids: v }))} placeholder="client UUID…" />
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                  <div>

                    <Input label={<>Max Token TTL (seconds, optional)</>} style={inp} type="number" min="60" max="86400" placeholder="e.g. 3600"
                      value={form.max_token_ttl}
                      onChange={e => setForm(f => ({ ...f, max_token_ttl: e.target.value }))} />
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, paddingTop: 22 }}>
                    <Input type="checkbox" id="require_mfa" checked={form.require_mfa}
                      onChange={e => setForm(f => ({ ...f, require_mfa: e.target.checked }))}
                      style={{ accentColor: 'var(--ui-action)', width: 16, height: 16 }} />
                    <label htmlFor="require_mfa" style={{ fontSize: 13, color: 'var(--clavex-text)', cursor: 'pointer' }}>
                      Require MFA on subject token
                    </label>
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
                  <Button variant="primary" onClick={() => createM.mutate(form)} disabled={!form.target_org_slug || form.allowed_client_ids.length === 0 || createM.isPending} style={btn()}>
                    {createM.isPending ? 'Creating…' : 'Create Trust'}
                  </Button>
                  <Button variant="primary" onClick={() => setShowCreate(false)} style={btn('ghost')}>Cancel</Button>
                </div>
              </div>
            </Modal>
          )}

          {/* Outbound list */}
          {outboundQ.isLoading ? (
            <p style={{ color: 'var(--ui-action)', fontSize: 14 }}>Loading…</p>
          ) : outboundTrusts.length === 0 ? (
            <Card style={{ ...card, textAlign: 'center', padding: '40px' }}>
              <Shield className="h-8 w-8 mx-auto mb-3" style={{ color: "var(--ui-muted)" }} />
              <p style={{ color: 'var(--ui-action)', fontSize: 14 }}>No outbound trusts configured</p>
            </Card>
          ) : (
            <div style={{ display: 'grid', gap: 10 }}>
              {outboundTrusts.map(t => (
                <Card key={t.id} style={{ ...card, display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                      <span style={{ fontSize: 15, fontWeight: 700, color: 'var(--clavex-text)' }}>
                        {t.target_org_slug ?? t.target_org_id}
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', fontSize: 12, color: 'var(--ui-action)' }}>
                      {t.allowed_scopes && t.allowed_scopes.length > 0 ? (
                        <span>Scopes: {t.allowed_scopes.join(', ')}</span>
                      ) : <span>No additional trust scope cap</span>}
                      {t.allowed_client_ids && t.allowed_client_ids.length > 0 ? (
                        <span>Clients: {t.allowed_client_ids.join(', ')}</span>
                      ) : <span>No clients allowed — configuration update required</span>}
                      {t.max_token_ttl != null && <span>Max TTL: {t.max_token_ttl}s</span>}
                      {t.require_mfa && <span style={{ color: 'var(--ui-action)' }}>MFA required</span>}
                      {t.created_by && <span>By: {t.created_by}</span>}
                      <span>Created: {new Date(t.created_at).toLocaleDateString()}</span>
                    </div>
                  </div>
                  <Button variant="danger"
                    onClick={async () => { if ((await confirmAction('Revoke this trust?'))) revokeM.mutate(t.id) }}
                    style={btn('danger')}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Revoke
                  </Button>
                </Card>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === 'inbound' && (
        <div>
          <p style={{ fontSize: 13, color: 'var(--ui-action)', marginBottom: 16 }}>
            These organizations have granted trust to your org. Inbound trusts are read-only.
          </p>
          {inboundQ.isLoading ? (
            <p style={{ color: 'var(--ui-action)', fontSize: 14 }}>Loading…</p>
          ) : inboundTrusts.length === 0 ? (
            <Card style={{ ...card, textAlign: 'center', padding: '40px' }}>
              <Shield className="h-8 w-8 mx-auto mb-3" style={{ color: "var(--ui-muted)" }} />
              <p style={{ color: 'var(--ui-action)', fontSize: 14 }}>No inbound trusts from other organizations</p>
            </Card>
          ) : (
            <div style={{ display: 'grid', gap: 10 }}>
              {inboundTrusts.map(t => (
                <Card key={t.id} style={{ ...card }}>
                  <div style={{ fontSize: 15, fontWeight: 700, color: 'var(--clavex-text)', marginBottom: 6 }}>
                    {t.source_org_slug ?? t.source_org_id}
                  </div>
                  <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', fontSize: 12, color: 'var(--ui-action)' }}>
                    {t.allowed_scopes && t.allowed_scopes.length > 0 ? (
                      <span>Scopes: {t.allowed_scopes.join(', ')}</span>
                    ) : <span>No additional trust scope cap</span>}
                    {t.allowed_client_ids && t.allowed_client_ids.length > 0 ? (
                      <span>Clients: {t.allowed_client_ids.join(', ')}</span>
                    ) : <span>No clients allowed — configuration update required</span>}
                    <span>Created: {new Date(t.created_at).toLocaleDateString()}</span>
                  </div>
                </Card>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
