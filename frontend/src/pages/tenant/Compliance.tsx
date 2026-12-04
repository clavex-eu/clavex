import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Input, Textarea, Select, Button , Card } from '@/components/ui'
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import api, { toArr } from '@/lib/api'
import { useAuthStore } from '@/stores/auth'
import toast from 'react-hot-toast'
import { Plus, Edit2, Trash2, FileText } from 'lucide-react'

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

const LEGAL_BASIS_OPTIONS = [
  'Consent', 'Contract', 'Legal Obligation', 'Vital Interests',
  'Public Task', 'Legitimate Interests',
]

const DATA_CATEGORY_OPTIONS = [
  'basic identity', 'contact', 'financial', 'health', 'biometric',
  'location', 'behavioral', 'special category', 'criminal',
]

interface ProcessingRecord {
  id: string
  org_id: string
  activity_name: string
  purpose: string
  legal_basis: string
  data_categories: string[]
  data_subjects: string
  retention_period: string
  recipients: unknown
  processors: unknown
  is_active: boolean
  created_at: string
  updated_at: string
}

type FormData = {
  activity_name: string
  purpose: string
  legal_basis: string
  data_categories: string[]
  data_subjects: string
  retention_period: string
  recipients: string
  processors: string
  is_active: boolean
}

const emptyForm = (): FormData => ({
  activity_name: '',
  purpose: '',
  legal_basis: 'Consent',
  data_categories: [],
  data_subjects: '',
  retention_period: '',
  recipients: '',
  processors: '',
  is_active: true,
})

function RecordForm({
  initial,
  onSave,
  onCancel,
  isPending,
}: {
  initial: FormData
  onSave: (f: FormData) => void
  onCancel: () => void
  isPending: boolean
}) {
  const [form, setForm] = useState<FormData>(initial)
  const set = (k: keyof FormData, v: unknown) => setForm(f => ({ ...f, [k]: v }))

  const toggleCategory = (cat: string) => {
    set('data_categories', form.data_categories.includes(cat)
      ? form.data_categories.filter(c => c !== cat)
      : [...form.data_categories, cat])
  }

  return (
    <div style={{ display: 'grid', gap: 14 }}>
      <div>

        <Input label={<>Activity Name *</>} style={inp} value={form.activity_name} onChange={e => set('activity_name', e.target.value)} placeholder="e.g. User Authentication" />
      </div>
      <div>

        <Textarea label={<>Purpose *</>} style={{ ...inp, minHeight: 72, resize: 'vertical' }} value={form.purpose} onChange={e => set('purpose', e.target.value)} placeholder="Describe the processing purpose…" />
      </div>
      <div>

        <Select label={<>Legal Basis *</>} style={inp} value={form.legal_basis} onChange={e => set('legal_basis', e.target.value)}>
          {LEGAL_BASIS_OPTIONS.map(o => <option key={o}>{o}</option>)}
        </Select>
      </div>
      <div>
        <p style={lbl}>Data Categories</p>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {DATA_CATEGORY_OPTIONS.map(cat => (
            <Button variant="secondary" key={cat} onClick={() => toggleCategory(cat)} style={{
              padding: '4px 10px', borderRadius: 20, fontSize: 12, cursor: 'pointer',
              border: '0.5px solid ' + (form.data_categories.includes(cat) ? 'var(--ui-action)' : "var(--ui-muted)"),
              background: form.data_categories.includes(cat) ? "var(--ui-muted)" : 'transparent',
              color: form.data_categories.includes(cat) ? 'var(--ui-action)' : 'var(--ui-action)',
            }}>
              {cat}
            </Button>
          ))}
        </div>
      </div>
      <div>

        <Input label={<>Data Subjects</>} style={inp} value={form.data_subjects} onChange={e => set('data_subjects', e.target.value)} placeholder="e.g. customers, employees" />
      </div>
      <div>

        <Input label={<>Retention Period</>} style={inp} value={form.retention_period} onChange={e => set('retention_period', e.target.value)} placeholder="e.g. 2 years, 90 days" />
      </div>
      <div>

        <Textarea label={<>Recipients (JSON or plain text)</>} style={{ ...inp, minHeight: 60, resize: 'vertical' }} value={form.recipients} onChange={e => set('recipients', e.target.value)} placeholder='["Marketing dept", "Analytics vendor"]' />
      </div>
      <div>

        <Textarea label={<>Processors (JSON or plain text)</>} style={{ ...inp, minHeight: 60, resize: 'vertical' }} value={form.processors} onChange={e => set('processors', e.target.value)} placeholder='["AWS EU", "Stripe"]' />
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Input type="checkbox" id="is_active" checked={form.is_active} onChange={e => set('is_active', e.target.checked)} />
        <label htmlFor="is_active" style={{ fontSize: 13, color: 'var(--clavex-text)', cursor: 'pointer' }}>Active</label>
      </div>
      <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
        <Button variant="primary" onClick={() => onSave(form)} disabled={!form.activity_name || !form.purpose || isPending} style={btn()}>
          {isPending ? 'Saving…' : 'Save Record'}
        </Button>
        <Button variant="secondary" onClick={onCancel} style={btn('ghost')}>Cancel</Button>
      </div>
    </div>
  )
}

function parseJson(v: unknown): string {
  if (!v) return ''
  if (typeof v === 'string') return v
  return JSON.stringify(v)
}

function toPayload(form: FormData) {
  let recipients: unknown = form.recipients
  let processors: unknown = form.processors
  try { recipients = JSON.parse(form.recipients) } catch { /* keep string */ }
  try { processors = JSON.parse(form.processors) } catch { /* keep string */ }
  return { ...form, recipients, processors }
}

export default function CompliancePage() {
  const { orgId } = useAuthStore()
  const qc = useQueryClient()
  const [showCreate, setShowCreate] = useState(false)
  const [editing, setEditing] = useState<ProcessingRecord | null>(null)

  const base = `/organizations/${orgId}/compliance/processing-records`

  const recordsQ = useQuery<ProcessingRecord[]>({
    queryKey: ['processing-records', orgId],
    queryFn: () => api.get(base).then(r => toArr<ProcessingRecord>(r.data)),
    enabled: !!orgId,
  })

  const createM = useMutation({
    mutationFn: (form: FormData) => api.post(base, toPayload(form)),
    onSuccess: () => {
      toast.success('Record created')
      qc.invalidateQueries({ queryKey: ['processing-records', orgId] })
      setShowCreate(false)
    },
    onError: () => toast.error('Failed to create record'),
  })

  const updateM = useMutation({
    mutationFn: ({ id, form }: { id: string; form: FormData }) => api.put(`${base}/${id}`, toPayload(form)),
    onSuccess: () => {
      toast.success('Record updated')
      qc.invalidateQueries({ queryKey: ['processing-records', orgId] })
      setEditing(null)
    },
    onError: () => toast.error('Failed to update record'),
  })

  const deleteM = useMutation({
    mutationFn: (id: string) => api.delete(`${base}/${id}`),
    onSuccess: () => {
      toast.success('Record deleted')
      qc.invalidateQueries({ queryKey: ['processing-records', orgId] })
    },
    onError: () => toast.error('Failed to delete record'),
  })

  const records = recordsQ.data ?? []

  return (
    <div>
      {/* Header */}
      <div style={{ marginBottom: 28 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
          <FileText style={{ color: 'var(--ui-action)' }} className="h-5 w-5" />
          <h1 style={{ fontSize: 22, fontWeight: 700, color: 'var(--clavex-text)' }}>GDPR Compliance</h1>
        </div>
        <p style={{ fontSize: 14, color: 'var(--ui-action)' }}>
          Manage Article 30 Records of Processing Activities (RoPA) required by GDPR.
        </p>
      </div>

      {/* Stats */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12, marginBottom: 24 }}>
        {[
          { label: 'Total Records', value: records.length },
          { label: 'Active', value: records.filter(r => r.is_active).length },
          { label: 'Inactive', value: records.filter(r => !r.is_active).length },
        ].map(s => (
          <Card key={s.label} style={{ ...card, padding: '16px 20px' }}>
            <p style={{ fontSize: 24, fontWeight: 700, color: 'var(--ui-action)' }}>{s.value}</p>
            <p style={{ fontSize: 12, color: 'var(--ui-action)' }}>{s.label}</p>
          </Card>
        ))}
      </div>

      {/* Create button + form */}
      <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 16 }}>
        <Button variant="primary" onClick={() => setShowCreate(v => !v)} style={btn()}>
          <Plus className="h-4 w-4" />
          New Record
        </Button>
      </div>

      {showCreate && (
        <Card style={{ ...card, marginBottom: 20 }}>
          <h3 style={{ fontSize: 15, fontWeight: 700, color: 'var(--clavex-text)', marginBottom: 16 }}>New Processing Record</h3>
          <RecordForm
            initial={emptyForm()}
            onSave={f => createM.mutate(f)}
            onCancel={() => setShowCreate(false)}
            isPending={createM.isPending}
          />
        </Card>
      )}

      {/* Records list */}
      {recordsQ.isLoading ? (
        <p style={{ color: 'var(--ui-action)', fontSize: 14 }}>Loading…</p>
      ) : records.length === 0 ? (
        <Card style={{ ...card, textAlign: 'center', padding: '40px' }}>
          <FileText className="h-8 w-8 mx-auto mb-3" style={{ color: "var(--ui-muted)" }} />
          <p style={{ color: 'var(--ui-action)', fontSize: 14 }}>No processing records yet</p>
        </Card>
      ) : (
        <div style={{ display: 'grid', gap: 12 }}>
          {records.map(r => (
            <Card key={r.id} style={card}>
              {editing?.id === r.id ? (
                <div>
                  <h3 style={{ fontSize: 14, fontWeight: 700, color: 'var(--clavex-text)', marginBottom: 14 }}>Edit Record</h3>
                  <RecordForm
                    initial={{
                      activity_name: r.activity_name,
                      purpose: r.purpose,
                      legal_basis: r.legal_basis,
                      data_categories: r.data_categories ?? [],
                      data_subjects: r.data_subjects ?? '',
                      retention_period: r.retention_period ?? '',
                      recipients: parseJson(r.recipients),
                      processors: parseJson(r.processors),
                      is_active: r.is_active,
                    }}
                    onSave={f => updateM.mutate({ id: r.id, form: f })}
                    onCancel={() => setEditing(null)}
                    isPending={updateM.isPending}
                  />
                </div>
              ) : (
                <div>
                  <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16, marginBottom: 10 }}>
                    <div style={{ flex: 1 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span style={{ fontSize: 15, fontWeight: 700, color: 'var(--clavex-text)' }}>{r.activity_name}</span>
                        {r.is_active
                          ? <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 20, background: "var(--ui-surface-muted)", color: 'var(--ui-action)' }}>ACTIVE</span>
                          : <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 20, background: "var(--ui-danger-surface)", color: "var(--ui-danger-text)" }}>INACTIVE</span>
                        }
                      </div>
                      <p style={{ fontSize: 13, color: 'var(--ui-action)', marginTop: 4 }}>{r.purpose}</p>
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                      <Button variant="secondary" onClick={() => setEditing(r)} style={btn('ghost')}>
                        <Edit2 className="h-3.5 w-3.5" /> Edit
                      </Button>
                      <Button aria-label="Remove item" variant="danger" onClick={async () => { if ((await confirmAction('Delete this record?'))) deleteM.mutate(r.id) }} style={btn('danger')}>
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))', gap: 10 }}>
                    {[
                      { label: 'Legal Basis', value: r.legal_basis },
                      { label: 'Data Subjects', value: r.data_subjects },
                      { label: 'Retention', value: r.retention_period },
                      { label: 'Data Categories', value: (r.data_categories ?? []).join(', ') || '—' },
                    ].map(f => (
                      <div key={f.label}>
                        <p style={{ fontSize: 10, fontWeight: 700, color: "var(--ui-muted)", letterSpacing: '1px', marginBottom: 2 }}>{f.label.toUpperCase()}</p>
                        <p style={{ fontSize: 12, color: 'var(--clavex-text)' }}>{f.value || '—'}</p>
                      </div>
                    ))}
                  </div>
                  {(Boolean(r.recipients) || Boolean(r.processors)) && (
                    <div style={{ marginTop: 10, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                      {Boolean(r.recipients) && (
                        <div>
                          <p style={{ fontSize: 10, fontWeight: 700, color: "var(--ui-muted)", letterSpacing: '1px', marginBottom: 2 }}>RECIPIENTS</p>
                          <p style={{ fontSize: 12, color: 'var(--clavex-text)' }}>{String(parseJson(r.recipients))}</p>
                        </div>
                      )}
                      {Boolean(r.processors) && (
                        <div>
                          <p style={{ fontSize: 10, fontWeight: 700, color: "var(--ui-muted)", letterSpacing: '1px', marginBottom: 2 }}>PROCESSORS</p>
                          <p style={{ fontSize: 12, color: 'var(--clavex-text)' }}>{String(parseJson(r.processors))}</p>
                        </div>
                      )}
                    </div>
                  )}
                  <p style={{ fontSize: 11, color: "var(--ui-muted)", marginTop: 10 }}>
                    Updated: {new Date(r.updated_at).toLocaleDateString()}
                  </p>
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
