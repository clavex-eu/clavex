import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Button, Input, Select, Card, TableContainer, Modal, ErrorState } from '@/components/ui'
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useAuthStore } from '@/stores/auth'
import api from '@/lib/api'
import { toArr } from '@/lib/api'
import toast from 'react-hot-toast'
import {
  ClipboardList, Plus, X, ChevronRight, ChevronDown,
  CheckCircle, XCircle, AlertCircle, Clock,
  Play, Ban, Loader2, RefreshCw,
} from 'lucide-react'

// ── Types ─────────────────────────────────────────────────────────────────────

type EntityType = 'client' | 'group' | 'role'
type CampaignStatus = 'pending' | 'active' | 'completed' | 'cancelled'
type Decision = 'confirmed' | 'deprecated' | ''

interface Campaign {
  id: string
  org_id: string
  name: string
  description?: string
  entity_type: EntityType
  frequency_days: number
  starts_at: string
  ends_at: string
  reminder_days: number[]
  auto_disable: boolean
  status: CampaignStatus
  created_by?: string
  created_at: string
  observed_counts?: { total: number; confirmed: number; deprecated: number; pending: number } | null
  total_items: number
  pending_items: number
  confirmed_items: number
  deprecated_items: number
}

interface ReviewItem {
  id: string
  campaign_id: string
  entity_type: EntityType
  entity_id: string
  entity_name: string
  reviewer_id: string
  decision: Decision
  comment?: string
  decided_at?: string
  review_token: string
}

// ── Shared styles ─────────────────────────────────────────────────────────────

const card: React.CSSProperties = {
  background: "var(--ui-surface)",
  border: '0.5px solid var(--clavex-border)',
  borderRadius: 12,
  padding: '20px 24px',
}
const inp: React.CSSProperties = {
  background: "var(--ui-surface)",
  color: 'var(--clavex-ink)',
  border: '0.5px solid var(--clavex-border-subtle)',
  borderRadius: 8,
  padding: '7px 11px',
  fontSize: 13,
  outline: 'none',
  width: '100%',
}

const btn = (variant: 'primary' | 'ghost' | 'danger' = 'primary'): React.CSSProperties => ({
  display: 'inline-flex',
  alignItems: 'center',
  gap: 6,
  padding: '7px 14px',
  borderRadius: 8,
  fontSize: 13,
  fontWeight: 600,
  cursor: 'pointer',
  border: variant === 'ghost' ? '0.5px solid var(--clavex-border-subtle)' : 'none',
  background:
    variant === 'primary' ? 'var(--ui-action)'
    : variant === 'danger'  ? "var(--ui-danger-text)"
    : "var(--ui-surface)",
  color: variant === 'ghost' ? 'var(--clavex-ink)' : "var(--ui-surface)",
})

const STATUS_CONFIG: Record<CampaignStatus, { color: string; bg: string; icon: typeof Clock; label: string }> = {
  pending:   { color: 'var(--ui-warning-text)', bg: 'var(--ui-warning-surface)', icon: Clock,        label: 'Pending'   },
  active:    { color: 'var(--ui-success-text)', bg: 'var(--ui-success-surface)', icon: CheckCircle,  label: 'Active'    },
  completed: { color: 'var(--ui-info-text)', bg: 'var(--ui-info-surface)', icon: CheckCircle,  label: 'Completed' },
  cancelled: { color: 'var(--ui-muted)', bg: 'var(--ui-surface-muted)', icon: Ban,          label: 'Cancelled' },
}

function StatusBadge({ status }: { status: CampaignStatus }) {
  const { color, bg, icon: Icon, label } = STATUS_CONFIG[status] ?? STATUS_CONFIG.pending
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11, fontWeight: 600, padding: '3px 9px', borderRadius: 20, background: bg, color }}>
      <Icon size={11} />
      {label}
    </span>
  )
}

function EntityTypeBadge({ type }: { type: EntityType }) {
  const colors: Record<EntityType, string> = {
    client: "var(--ui-info-text)",
    group:  "var(--ui-accent-text)",
    role:   "var(--ui-warning-text)",
  }
  return (
    <span style={{ fontSize: 11, padding: '2px 8px', borderRadius: 4, fontFamily: 'monospace', fontWeight: 600, background: "var(--ui-info-surface)", border: '0.5px solid var(--clavex-border-subtle)', color: colors[type] ?? "var(--ui-info-text)" }}>
      {type}
    </span>
  )
}

// ── Item row ──────────────────────────────────────────────────────────────────

function ItemRow({ item, orgId }: { item: ReviewItem; orgId: string }) {
  const qc = useQueryClient()
  const [comment, setComment] = useState('')
  const [deciding, setDeciding] = useState(false)

  const decide = useMutation({
    mutationFn: ({ decision }: { decision: 'confirmed' | 'deprecated' }) =>
      api.post(`/organizations/${orgId}/entity-review/decide`, {
        token: item.review_token,
        decision,
        comment: comment.trim() || undefined,
      }),
    onSuccess: (_, { decision }) => {
      toast.success(`Entity ${decision}`)
      setDeciding(false)
      qc.invalidateQueries({ queryKey: ['entity-review-items', orgId, item.campaign_id] })
      qc.invalidateQueries({ queryKey: ['entity-review-campaigns', orgId] })
    },
    onError: () => toast.error('Decision failed'),
  })

  const decisionColor: Record<Decision, string> = {
    confirmed:  "var(--ui-success-text)",
    deprecated: "var(--ui-danger-text)",
    '':         'var(--clavex-ink)',
  }

  const decided = !!item.decision

  return (
    <tr style={{ borderBottom: '0.5px solid var(--clavex-border)' }}>
      <td style={{ padding: '10px 16px', fontWeight: 600, color: 'var(--clavex-ink)', fontSize: 13 }}>{item.entity_name}</td>
      <td style={{ padding: '10px 16px' }}>
        <code style={{ fontSize: 11, color: 'var(--clavex-ink-muted)' }}>{item.entity_id.slice(0, 8)}…</code>
      </td>
      <td style={{ padding: '10px 16px' }}>
        {decided ? (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 12, color: decisionColor[item.decision], fontWeight: 600 }}>
            {item.decision === 'confirmed' ? <CheckCircle size={13} /> : <XCircle size={13} />}
            {item.decision}
          </span>
        ) : (
          <span style={{ fontSize: 12, color: 'var(--clavex-ink-muted)' }}>pending</span>
        )}
      </td>
      <td style={{ padding: '10px 16px', textAlign: 'right' }}>
        {!decided && !deciding && (
          <Button variant="secondary" style={{ ...btn('ghost'), padding: '5px 10px', fontSize: 12 }} onClick={() => setDeciding(true)}>
            Review
          </Button>
        )}
        {deciding && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Input
              style={{ ...inp, width: 140, padding: '4px 8px', fontSize: 12 }}
              placeholder="Comment (optional)"
              value={comment}
              onChange={e => setComment(e.target.value)}
            />
            <Button variant="primary"
              style={{ ...btn('primary'), padding: '5px 10px', fontSize: 12 }}
              onClick={() => decide.mutate({ decision: 'confirmed' })}
              disabled={decide.isPending}
              title="Confirm"
            >
              <CheckCircle size={13} />
            </Button>
            <Button variant="secondary"
              style={{ background: "var(--ui-danger-surface)", border: "0.5px solid var(--ui-danger-surface)", color: "var(--ui-danger-text)", borderRadius: 8, padding: '5px 10px', fontSize: 12, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 4, fontWeight: 600 }}
              onClick={() => decide.mutate({ decision: 'deprecated' })}
              disabled={decide.isPending}
              title="Deprecate"
            >
              <XCircle size={13} /> Deprecate
            </Button>
            <Button aria-label="Remove item" variant="unstyled"
              style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--clavex-ink-muted)', padding: 4 }}
              onClick={() => setDeciding(false)}
            >
              <X size={13} />
            </Button>
          </div>
        )}
      </td>
    </tr>
  )
}

// ── Campaign card ─────────────────────────────────────────────────────────────

function CampaignCard({ campaign, orgId }: { campaign: Campaign; orgId: string }) {
  const qc = useQueryClient()
  const [expanded, setExpanded] = useState(false)
  const [reviewerId, setReviewerId] = useState('')

  const { data: items = [], isLoading: itemsLoading } = useQuery<ReviewItem[]>({
    queryKey: ['entity-review-items', orgId, campaign.id],
    queryFn: () =>
      api.get(`/organizations/${orgId}/entity-review-campaigns/${campaign.id}/items`)
        .then(r => toArr<ReviewItem>(r.data)),
    enabled: expanded,
  })

  const activate = useMutation({
    mutationFn: (rid: string) =>
      api.post(`/organizations/${orgId}/entity-review-campaigns/${campaign.id}/activate`, {
        reviewer_id: rid,
      }),
    onSuccess: () => {
      toast.success('Campaign activated')
      qc.invalidateQueries({ queryKey: ['entity-review-campaigns', orgId] })
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg ?? 'Activation failed')
    },
  })

  const cancel = useMutation({
    mutationFn: () =>
      api.delete(`/organizations/${orgId}/entity-review-campaigns/${campaign.id}`),
    onSuccess: () => {
      toast.success('Campaign cancelled')
      qc.invalidateQueries({ queryKey: ['entity-review-campaigns', orgId] })
    },
    onError: () => toast.error('Cancel failed'),
  })

  const observed = campaign.observed_counts
  const pct = observed && observed.total > 0
    ? Math.round(((observed.confirmed + observed.deprecated) / observed.total) * 100)
    : 0

  return (
    <Card style={{ ...card, padding: 0, overflow: 'hidden' }}>
      {/* Header */}
      <div
        style={{ padding: '14px 20px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 12 }}
        onClick={() => setExpanded(e => !e)}
      >
        {expanded
          ? <ChevronDown size={15} style={{ color: 'var(--clavex-ink-muted)', flexShrink: 0 }} />
          : <ChevronRight size={15} style={{ color: 'var(--clavex-ink-muted)', flexShrink: 0 }} />}

        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 2 }}>
            <span style={{ fontWeight: 700, color: 'var(--clavex-ink)', fontSize: 14 }}>{campaign.name}</span>
            <EntityTypeBadge type={campaign.entity_type} />
            <StatusBadge status={campaign.status} />
          </div>
          {campaign.description && (
            <p style={{ fontSize: 12, color: 'var(--clavex-ink-muted)', margin: 0, lineHeight: 1.4 }}>{campaign.description}</p>
          )}
        </div>

        <span>{observed ? observed.total + ' observed' : observed === undefined ? 'Counts not supplied' : 'Counts unavailable'} · Scope unverified</span>
        <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexShrink: 0 }}>
          {observed && observed.total > 0 && (
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--clavex-ink)' }}>{pct}%</div>
              <div style={{ fontSize: 10, color: 'var(--clavex-ink-muted)' }}>
                {observed.confirmed + observed.deprecated}/{observed.total} reviewed
              </div>
            </div>
          )}
          <div style={{ fontSize: 11, color: 'var(--clavex-ink-muted)', textAlign: 'right' }}>
            <div>Ends {new Date(campaign.ends_at).toLocaleDateString()}</div>
            {campaign.frequency_days > 0 && <div>Every {campaign.frequency_days}d</div>}
          </div>
        </div>
      </div>

      {expanded && (
        <div style={{ borderTop: '0.5px solid var(--clavex-border)' }}>
          {/* Activate panel (pending campaigns) */}
          {campaign.status === 'pending' && (
            <div style={{ padding: '14px 20px', background: "var(--ui-warning-surface)", borderBottom: "0.5px solid var(--ui-warning-text)", display: 'flex', alignItems: 'center', gap: 12 }}>
              <AlertCircle size={16} style={{ color: "var(--ui-warning-text)", flexShrink: 0 }} />
              <div style={{ flex: 1 }}>
                <p style={{ fontSize: 13, color: "var(--ui-warning-text)", fontWeight: 600, margin: 0 }}>Campaign pending — enter reviewer user ID to activate</p>
              </div>
              <Input
                style={{ ...inp, width: 240 }}
                placeholder="Reviewer UUID"
                value={reviewerId}
                onChange={e => setReviewerId(e.target.value)}
              />
              <Button variant="primary"
                style={btn('primary')}
                onClick={() => {
                  if (!reviewerId.trim()) { toast.error('Reviewer ID required'); return }
                  activate.mutate(reviewerId.trim())
                }}
                disabled={activate.isPending}
              >
                {activate.isPending ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
                Activate
              </Button>
            </div>
          )}

          {/* Progress bar */}
          {observed && observed.total > 0 && (
            <div style={{ padding: '10px 20px', display: 'flex', alignItems: 'center', gap: 12, borderBottom: '0.5px solid var(--clavex-border)' }}>
              <div style={{ flex: 1, height: 6, background: "var(--ui-info-surface)", borderRadius: 3, overflow: 'hidden' }}>
                <div style={{ height: '100%', width: `${pct}%`, background: 'var(--ui-action)', borderRadius: 3, transition: 'width .3s' }} />
              </div>
              <div style={{ display: 'flex', gap: 14, fontSize: 11, flexShrink: 0 }}>
                <span style={{ color: "var(--ui-success-text)" }}>✓ {observed.confirmed} confirmed</span>
                <span style={{ color: "var(--ui-danger-text)" }}>✗ {observed.deprecated} deprecated</span>
                <span style={{ color: 'var(--clavex-ink-muted)' }}>⋯ {observed.pending} pending</span>
              </div>
            </div>
          )}

          {/* Items table */}
          {itemsLoading && (
            <p style={{ padding: '20px', fontSize: 13, color: 'var(--clavex-ink-muted)' }}>Loading items…</p>
          )}
          {!itemsLoading && items.length === 0 && (
            <p style={{ padding: '20px', fontSize: 13, color: 'var(--clavex-ink-muted)' }}>
              No review items yet.{campaign.status === 'pending' ? ' Activate the campaign to generate items.' : ''}
            </p>
          )}
          {items.length > 0 && (
            <TableContainer label="Entity Review table"><table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
              <thead>
                <tr style={{ background: 'var(--ui-surface)' }}>
                  {['Entity', 'ID', 'Decision', ''].map(h => (
                    <th key={h} style={{ padding: '8px 16px', textAlign: 'left', fontSize: 11, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--clavex-ink-muted)', borderBottom: '0.5px solid var(--clavex-border)' }}>
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {items.map(item => (
                  <ItemRow key={item.id} item={item} orgId={orgId} />
                ))}
              </tbody>
            </table></TableContainer>
          )}

          {/* Cancel */}
          {(campaign.status === 'pending' || campaign.status === 'active') && (
            <div style={{ padding: '12px 20px', borderTop: '0.5px solid var(--clavex-border)', display: 'flex', justifyContent: 'flex-end' }}>
              <Button variant="primary"
                style={{ ...btn('ghost'), color: "var(--ui-danger-text)", borderColor: "var(--ui-danger-surface)" }}
                onClick={async () => { if ((await confirmAction('Cancel this campaign?'))) cancel.mutate() }}
                disabled={cancel.isPending}
              >
                {cancel.isPending ? <Loader2 size={14} className="animate-spin" /> : <Ban size={14} />}
                Cancel Campaign
              </Button>
            </div>
          )}
        </div>
      )}
    </Card>
  )
}

// ── Create form ───────────────────────────────────────────────────────────────

const initialDraft = {
    name: '',
    description: '',
    entity_type: 'client' as EntityType,
    frequency_days: 90,
    starts_at: '',
    ends_at: '',
    reviewer_id: '',
    auto_disable: true,
  }

function CreateForm({ orgId, onDone, form, setForm }: {
  orgId: string
  onDone: () => void
  form: typeof initialDraft
  setForm: React.Dispatch<React.SetStateAction<typeof initialDraft>>
}) {
  const qc = useQueryClient()
  const [saving, setSaving] = useState(false)

  const set = (k: keyof typeof form, v: unknown) => setForm(f => ({ ...f, [k]: v }))

  const create = async () => {
    if (!form.name.trim()) { toast.error('Name is required'); return }
    if (!form.ends_at)    { toast.error('End date is required'); return }
    if (!form.reviewer_id.trim()) { toast.error('Reviewer ID is required'); return }
    setSaving(true)
    try {
      await api.post(`/organizations/${orgId}/entity-review-campaigns`, {
        ...form,
        name: form.name.trim(),
        description: form.description.trim() || undefined,
        starts_at: form.starts_at ? new Date(form.starts_at).toISOString() : undefined,
        ends_at: new Date(form.ends_at).toISOString(),
      })
      toast.success('Campaign created')
      qc.invalidateQueries({ queryKey: ['entity-review-campaigns', orgId] })
      onDone()
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg ?? 'Create failed')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card style={{ ...card, borderColor: 'var(--ui-action)' }} className="space-y-4">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ fontWeight: 700, fontSize: 15, color: 'var(--clavex-ink)' }}>New Entity Review Campaign</span>
        <Button aria-label="Remove item" variant="unstyled" style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--clavex-ink-muted)' }} onClick={onDone}>
          <X size={16} />
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <div>

          <Input label={<>Campaign Name</>}  style={inp} value={form.name} onChange={e => set('name', e.target.value)} placeholder="e.g. Q2 Client Audit" />
        </div>
        <div>

          <Select label={<>Entity Type</>}  style={{ ...inp, cursor: 'pointer' }} value={form.entity_type} onChange={e => set('entity_type', e.target.value as EntityType)}>
            <option value="client">OIDC Clients</option>
            <option value="group">Groups</option>
            <option value="role">Roles</option>
          </Select>
        </div>
        <div>

          <Input label={<>Reviewer User ID</>}  style={inp} value={form.reviewer_id} onChange={e => set('reviewer_id', e.target.value)} placeholder="UUID of reviewer user" />
        </div>
        <div>

          <Input label={<>Recurrence (days, 0 = one-off)</>}  style={inp} type="number" min={0} value={form.frequency_days} onChange={e => set('frequency_days', Number(e.target.value))} />
        </div>
        <div>

          <Input label={<>Starts At (optional)</>}  style={inp} type="datetime-local" value={form.starts_at} onChange={e => set('starts_at', e.target.value)} />
        </div>
        <div>

          <Input label={<>Ends At *</>}  style={inp} type="datetime-local" value={form.ends_at} onChange={e => set('ends_at', e.target.value)} />
        </div>
        <div style={{ gridColumn: 'span 2' }}>

          <Input label={<>Description</>}  style={inp} value={form.description} onChange={e => set('description', e.target.value)} placeholder="Optional description" />
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Input type="checkbox" id="auto-disable" checked={form.auto_disable} onChange={e => set('auto_disable', e.target.checked)} style={{ accentColor: 'var(--ui-action)', width: 14, height: 14 }} />
          <label htmlFor="auto-disable" style={{ fontSize: 13, color: 'var(--clavex-ink)', cursor: 'pointer' }}>Auto-disable deprecated entities on campaign end</label>
        </div>
      </div>

      <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
        <Button variant="secondary" style={btn('ghost')} onClick={onDone}>Cancel</Button>
        <Button variant="primary" style={btn('primary')} onClick={create} disabled={saving}>
          {saving ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
          Create Campaign
        </Button>
      </div>
    </Card>
  )
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function EntityReviewPage() {
  const { orgId } = useAuthStore()
  if (!orgId) return null
  return <CampaignList key={orgId} orgId={orgId} />
}

function CampaignList({ orgId }: { orgId: string }) {
  const [form, setForm] = useState(initialDraft)
  const closeForm = () => { setForm(initialDraft); setCreating(false) }
  const qc = useQueryClient()
  const [creating, setCreating] = useState(false)
  const [filter, setFilter] = useState<CampaignStatus | 'all'>('all')

  const { data: campaigns = [], isLoading, isError, refetch } = useQuery<Campaign[]>({
    queryKey: ['entity-review-campaigns', orgId],
    queryFn: () =>
      api.get(`/organizations/${orgId}/entity-review-campaigns?includeCoverage=true`)
        .then(r => toArr<Campaign>(r.data)),
    enabled: !!orgId,
  })

  if (isLoading) return <p role="status">Loading campaigns…</p>
  if (isError) {
    return <ErrorState message="Campaigns unavailable. Check access or try again." retry={() => void refetch()} />
  }

  const visible = filter === 'all' ? campaigns : campaigns.filter(c => c.status === filter)
  const counts = {
    active:    campaigns.filter(c => c.status === 'active').length,
    pending:   campaigns.filter(c => c.status === 'pending').length,
    completed: campaigns.filter(c => c.status === 'completed').length,
    cancelled: campaigns.filter(c => c.status === 'cancelled').length,
  }

  return (
    <div>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 28 }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 6 }}>
            <ClipboardList size={20} style={{ color: 'var(--ui-action)' }} />
            <h1 style={{ fontSize: 20, fontWeight: 700, color: 'var(--clavex-ink)', margin: 0 }}>
              Entity Review Campaigns
            </h1>
          </div>
          <p style={{ fontSize: 13, color: 'var(--clavex-ink-muted)', margin: 0, lineHeight: 1.6, maxWidth: 560 }}>
            Periodic Object Lifecycle Management reviews for OIDC clients, groups, and roles.
            Reviewers confirm or deprecate stale entities on a scheduled cadence.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <Button aria-label="Refresh data" variant="secondary" style={btn('ghost')} onClick={() => qc.invalidateQueries({ queryKey: ['entity-review-campaigns', orgId] })}>
            <RefreshCw size={13} />
          </Button>
          <Button variant="primary" style={btn('primary')} onClick={() => setCreating(true)} disabled={creating}>
            <Plus size={13} /> New Campaign
          </Button>
        </div>
      </div>

      {creating && (
        <Modal open={creating} title="Create review campaign" size="2xl" onClose={closeForm}>
          <CreateForm orgId={orgId} form={form} setForm={setForm} onDone={closeForm} />
        </Modal>
      )}

      {/* Summary tiles */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4,1fr)', gap: 12, marginBottom: 20 }}>
        {(['all', 'active', 'pending', 'completed'] as const).map(s => (
          <Card
            key={s}
            style={{
              ...card,
              padding: '12px 16px',
              cursor: 'pointer',
              borderColor: filter === s ? 'var(--ui-action)' : 'var(--clavex-border)',
              background: filter === s ? "var(--ui-success-surface)" : "var(--ui-surface)",
            }}
            onClick={() => setFilter(s)}
          >
            <p style={{ fontSize: 11, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--clavex-ink-muted)', marginBottom: 4 }}>{s}</p>
            <p style={{ fontSize: 22, fontWeight: 700, color: 'var(--clavex-ink)', margin: 0 }}>
              {s === 'all' ? campaigns.length : counts[s as CampaignStatus]}
            </p>
          </Card>
        ))}
      </div>

      {visible.length === 0 && !creating && (
        <Card style={{ ...card, textAlign: 'center', padding: '48px 24px', borderStyle: 'dashed' }}>
          <ClipboardList size={36} style={{ color: 'var(--clavex-ink-muted)', margin: '0 auto 12px' }} />
          <p style={{ fontWeight: 600, color: 'var(--clavex-ink)', marginBottom: 8 }}>No campaigns</p>
          <p style={{ fontSize: 13, color: 'var(--clavex-ink-muted)', marginBottom: 20 }}>
            Create a campaign to start reviewing stale OIDC clients, groups, or roles.
          </p>
          <Button variant="primary" style={btn('primary')} onClick={() => setCreating(true)}>
            <Plus size={14} /> New Campaign
          </Button>
        </Card>
      )}

      <div className="space-y-3">
        {visible.map(c => (
          <CampaignCard key={c.id} campaign={c} orgId={orgId} />
        ))}
      </div>
    </div>
  )
}
