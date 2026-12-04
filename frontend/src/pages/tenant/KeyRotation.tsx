import { confirmAction } from '@/components/ui/ConfirmationHost'
import { Select, Input, Button , Card } from '@/components/ui'
import FederationCredentials from '@/components/FederationCredentials'
import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useAuthStore } from '@/stores/auth'
import api from '@/lib/api'
import toast from 'react-hot-toast'
import { RotateCw, Lock, ShieldCheck } from 'lucide-react'

interface KeyEntry {
  key_kind: string
  rotation_policy: string
  rotation_interval_days: number
  last_rotated_at: string | null
  schedulable: boolean
  rotatable: boolean
  kid?: string
  reason?: string
}

interface KeyRotationStatus {
  keys: KeyEntry[]
  byok_active: boolean
  can_manage: boolean
}

const KIND_LABELS: Record<string, { title: string; subtitle: string }> = {
  oidc: { title: 'OIDC Signing Key', subtitle: 'Classical RSA key (PS256) used to sign OIDC/JWT tokens' },
  pqc: { title: 'PQC Signing Key', subtitle: 'Post-quantum ML-DSA-65 key (FIPS 204) published in JWKS' },
  byok: { title: 'Organization Key (BYOK)', subtitle: 'Key you provided through your own key management' },
}

const card: React.CSSProperties = {
  background: 'var(--ui-surface)',
  border: '0.5px solid var(--clavex-border)',
  borderRadius: 12,
  padding: '20px 24px',
  marginBottom: 16,
}

const inputStyle: React.CSSProperties = {
  padding: '6px 10px', borderRadius: 8, border: '0.5px solid var(--clavex-border)',
  fontSize: 13, background: "var(--ui-surface)", color: 'var(--clavex-text)', width: 90,
}

const btnPrimary: React.CSSProperties = {
  display: 'flex', alignItems: 'center', gap: 6,
  padding: '7px 14px', borderRadius: 8, fontSize: 13, fontWeight: 500,
  background: 'var(--ui-action)', color: "var(--ui-surface)", border: 'none', cursor: 'pointer',
}

function formatDate(iso: string | null) {
  if (!iso) return 'never'
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

function KeyCard({ entry, orgId, canManage }: { entry: KeyEntry; orgId: string; canManage: boolean }) {
  const qc = useQueryClient()
  const label = KIND_LABELS[entry.key_kind] ?? { title: entry.key_kind, subtitle: '' }
  const [policy, setPolicy] = useState(entry.rotation_policy)
  const [interval, setInterval] = useState(entry.rotation_interval_days || 90)

  // Keep local edits in sync when the server data refreshes.
  useEffect(() => {
    setPolicy(entry.rotation_policy)
    setInterval(entry.rotation_interval_days || 90)
  }, [entry.rotation_policy, entry.rotation_interval_days])

  const save = useMutation({
    mutationFn: (body: object) => api.put(`/organizations/${orgId}/key-rotation/${entry.key_kind}`, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['key-rotation', orgId] })
      toast.success(`${label.title} policy updated`)
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(msg || 'Failed to update policy')
    },
  })

  const rotate = useMutation({
    mutationFn: () => api.post(`/organizations/${orgId}/key-rotation/${entry.key_kind}/rotate`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['key-rotation', orgId] })
      toast.success(`${label.title} rotated`)
    },
    onError: (e: unknown) => {
      const message = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast.error(message || 'Failed to rotate tenant key')
    },
  })

  // OIDC and PQC keys are both per-org now, so an org admin manages their own
  // rotation policy for each. Non-schedulable entries (an imported BYOK OIDC
  // key, or the BYOK card) are read-only and show a reason instead.
  const editable = entry.schedulable && canManage
  const dirty = policy !== entry.rotation_policy || interval !== entry.rotation_interval_days

  return (
    <Card style={card}>
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
        <div style={{ display: 'flex', gap: 12 }}>
          {entry.schedulable
            ? <ShieldCheck size={20} color="var(--ui-action)" style={{ marginTop: 2 }} />
            : <Lock size={20} color="var(--ui-muted)" style={{ marginTop: 2 }} />}
          <div>
            <h2 style={{ fontSize: 15, fontWeight: 600, margin: 0 }}>{label.title}</h2>
            <p style={{ fontSize: 12, margin: '2px 0 0', color: 'var(--ui-muted)' }}>{label.subtitle}</p>
            {entry.kid && <p style={{ fontSize: 12, margin: '6px 0 0', overflowWrap: 'anywhere' }}>Active key: <code>{entry.kid}</code></p>}
            {entry.key_kind !== 'byok' && (
              <p style={{ fontSize: 12, margin: '6px 0 0', color: 'var(--ui-muted)' }}>
                Last rotated: <strong>{formatDate(entry.last_rotated_at)}</strong>
              </p>
            )}
          </div>
        </div>
        <span style={{
          fontSize: 11, padding: '2px 10px', borderRadius: 12, whiteSpace: 'nowrap',
          background: entry.rotation_policy === 'scheduled' ? "var(--ui-success-surface)" : "var(--ui-info-surface)",
          color: entry.rotation_policy === 'scheduled' ? "var(--ui-success-text)" : "var(--ui-info-text)",
        }}>
          {entry.schedulable ? entry.rotation_policy : 'manual only'}
        </span>
      </div>

      {editable ? (
        <div style={{ display: 'flex', alignItems: 'flex-end', gap: 16, marginTop: 16, flexWrap: 'wrap' }}>
          <div>

            <Select label={<>Rotation policy</>}  value={policy} onChange={e => setPolicy(e.target.value)}
              style={{ ...inputStyle, width: 140 }}>
              <option value="manual">Manual</option>
              <option value="scheduled">Scheduled</option>
            </Select>
          </div>
          {policy === 'scheduled' && (
            <div>

              <Input label={<>Every (days)</>}  type="number" min={1} max={3650} value={interval}
                onChange={e => setInterval(parseInt(e.target.value) || 90)} style={inputStyle} />
            </div>
          )}
          <Button  variant="primary" style={{ ...btnPrimary, opacity: dirty && !save.isPending ? 1 : 0.5 }}
            disabled={!dirty || save.isPending}
            onClick={() => save.mutate({ rotation_policy: policy, rotation_interval_days: interval })}>
            <RotateCw size={14} /> {save.isPending ? 'Saving…' : 'Save'}
          </Button>
          {entry.rotatable && (
            <Button  variant="primary" type="button" style={{ ...btnPrimary, opacity: rotate.isPending ? 0.5 : 1 }}
              disabled={rotate.isPending || save.isPending}
              onClick={async () => {
                if ((await confirmAction(`Rotate this tenant's ${label.title} now? A new key will sign subsequent tokens. The retired key remains available during the grace period.`))) rotate.mutate()
              }}>
              <RotateCw size={14} /> {rotate.isPending ? 'Rotating…' : 'Rotate now'}
            </Button>
          )}

        </div>
      ) : (
        <div style={{ marginTop: 14, padding: '10px 14px', borderRadius: 8, background: "var(--ui-warning-surface)", border: "0.5px solid var(--ui-warning-text)" }}>
          <p style={{ fontSize: 12, margin: 0, color: "var(--ui-warning-text)" }}>{entry.reason || (canManage ? 'This key requires manual management.' : 'Security write permission is required to manage this tenant’s keys.')}</p>
        </div>
      )}
    </Card>
  )
}

export default function KeyRotationPage() {
  const { orgId } = useAuthStore()

  const { data, isLoading, isError } = useQuery<KeyRotationStatus>({
    queryKey: ['key-rotation', orgId],
    queryFn: () => api.get(`/organizations/${orgId}/key-rotation`).then(r => r.data),
    enabled: !!orgId,
  })

  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 28 }}>
        <RotateCw size={22} color="var(--ui-action)" />
        <div>
          <h1 style={{ fontSize: 20, fontWeight: 700, margin: 0 }}>Key Rotation</h1>
          <p style={{ fontSize: 13, margin: 0, color: 'var(--ui-muted)' }}>
            Manage this tenant’s signing keys and rotation schedule. Retired keys remain available for verification during the grace period; installation keys are managed separately.
          </p>
        </div>
      </div>

      {isLoading ? (
        <p style={{ color: 'var(--ui-muted)', fontSize: 13 }}>Loading…</p>
      ) : isError ? (
        <p role="alert">Unable to load tenant key settings. Use an administrator account belonging to this tenant with security access.</p>
      ) : (
        <>
          {(data?.keys ?? []).map(entry => (
            <KeyCard key={entry.key_kind} entry={entry} orgId={orgId!} canManage={data?.can_manage ?? false} />
          ))}
          <SSHCARotationCard orgId={orgId!} />
          <DeviceCARotationCard orgId={orgId!} />
          {orgId && <FederationCredentials orgId={orgId} />}
        </>
      )}
    </div>
  )
}

interface RotationStatus {
  id?: string
  state: string
  old_ca_fingerprint?: string
  new_ca_fingerprint?: string
  started_at?: string
  cutover_ready_at?: string
}

const STATE_META: Record<string, { label: string; color: string; bg: string }> = {
  idle: { label: 'Idle', color: 'var(--ui-info-text)', bg: 'var(--ui-info-surface)' },
  rotating: { label: 'Rotating', color: 'var(--ui-warning-text)', bg: 'var(--ui-warning-surface)' },
  cutover_ready: { label: 'Cutover ready', color: 'var(--ui-info-text)', bg: 'var(--ui-info-surface)' },
  rollback: { label: 'Rolled back', color: 'var(--ui-danger-text)', bg: 'var(--ui-danger-surface)' },
}

function SSHCARotationCard({ orgId }: { orgId: string }) {
  const qc = useQueryClient()
  const { data, isLoading, isError } = useQuery<RotationStatus>({
    queryKey: ['ssh-ca-rotation', orgId],
    queryFn: () => api.get(`/organizations/${orgId}/pam/ssh-ca/rotation`).then(r => r.data),
    enabled: !!orgId,
    retry: false,
  })

  const start = useMutation({
    mutationFn: () => api.post(`/organizations/${orgId}/pam/ssh-ca/rotation/start`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ssh-ca-rotation', orgId] }); toast.success('SSH CA rotation started') },
    onError: (e: unknown) => toast.error((e as { response?: { data?: { message?: string } } })?.response?.data?.message || 'Failed to start rotation'),
  })
  const abort = useMutation({
    mutationFn: (id: string) => api.post(`/organizations/${orgId}/pam/ssh-ca/rotation/${id}/abort`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ssh-ca-rotation', orgId] }); toast.success('Rotation aborted') },
    onError: () => toast.error('Failed to abort'),
  })

  // Manual force (admin) of mark-ready / complete, behind an explicit typed
  // confirmation (not a browser confirm()).
  const [confirmStep, setConfirmStep] = useState<null | 'mark-ready' | 'complete'>(null)
  const [confirmText, setConfirmText] = useState('')
  const forceErr = (e: unknown) => toast.error((e as { response?: { data?: { message?: string } } })?.response?.data?.message || 'Action failed')
  const closeConfirm = () => { setConfirmStep(null); setConfirmText('') }
  const markReady = useMutation({
    mutationFn: (id: string) => api.post(`/organizations/${orgId}/pam/ssh-ca/rotation/${id}/mark-ready`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ssh-ca-rotation', orgId] }); toast.success('Marked propagation ready'); closeConfirm() },
    onError: forceErr,
  })
  const complete = useMutation({
    mutationFn: (id: string) => api.post(`/organizations/${orgId}/pam/ssh-ca/rotation/${id}/complete`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ssh-ca-rotation', orgId] }); toast.success('Rotation completed'); closeConfirm() },
    onError: forceErr,
  })

  if (isError) {
    return (
      <Card style={{ ...card, background: "var(--ui-info-surface)" }}>
        <h2 style={{ fontSize: 15, fontWeight: 600, margin: 0 }}>SSH Certificate Authority</h2>
        <p style={{ fontSize: 12, margin: '6px 0 0', color: 'var(--ui-muted)' }}>
          No SSH CA is configured for this organization, or you lack permission to view it.
        </p>
      </Card>
    )
  }

  const state = data?.state ?? 'idle'
  const meta = STATE_META[state] ?? STATE_META.idle
  const active = state === 'rotating' || state === 'cutover_ready'

  return (
    <Card style={card}>
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
        <div style={{ display: 'flex', gap: 12 }}>
          <ShieldCheck size={20} color="var(--ui-action)" style={{ marginTop: 2 }} />
          <div>
            <h2 style={{ fontSize: 15, fontWeight: 600, margin: 0 }}>SSH Certificate Authority</h2>
            <p style={{ fontSize: 12, margin: '2px 0 0', color: 'var(--ui-muted)' }}>
              Staged Vault CA rotation with an intermediate checkpoint (start → propagation ready → complete).
            </p>
          </div>
        </div>
        <span style={{ fontSize: 11, padding: '2px 10px', borderRadius: 12, whiteSpace: 'nowrap', background: meta.bg, color: meta.color }}>
          {isLoading ? '…' : meta.label}
        </span>
      </div>

      {active && (
        <div style={{ marginTop: 14, fontSize: 12, color: 'var(--ui-muted)' }}>
          {data?.old_ca_fingerprint && <div>Current CA: <code style={{ fontSize: 11 }}>{data.old_ca_fingerprint}</code></div>}
          {data?.new_ca_fingerprint && <div>Incoming CA: <code style={{ fontSize: 11 }}>{data.new_ca_fingerprint}</code></div>}
        </div>
      )}

      <div style={{ display: 'flex', gap: 8, marginTop: 16, flexWrap: 'wrap' }}>
        {!active && (
          <Button  variant="primary" style={{ ...btnPrimary, opacity: start.isPending ? 0.5 : 1 }} disabled={start.isPending}
            onClick={() => start.mutate()}>
            <RotateCw size={14} /> {start.isPending ? 'Starting…' : 'Start rotation'}
          </Button>
        )}
        {state === 'rotating' && data?.id && (
          <Button variant="primary" style={btnPrimary} onClick={() => { setConfirmStep('mark-ready'); setConfirmText('') }}>
            Mark propagation ready
          </Button>
        )}
        {state === 'cutover_ready' && data?.id && (
          <Button variant="primary" style={btnPrimary} onClick={() => { setConfirmStep('complete'); setConfirmText('') }}>
            Complete rotation
          </Button>
        )}
        {active && data?.id && (
          <Button variant="danger" style={{ ...btnPrimary, background: 'transparent', color: "var(--ui-danger-text)", border: "0.5px solid var(--ui-danger-text)" }}
            disabled={abort.isPending}
            onClick={async () => { if ((await confirmAction('Abort the rotation? The new CA is discarded; the current CA is untouched.'))) abort.mutate(data.id!) }}>
            Abort
          </Button>
        )}
      </div>

      {confirmStep && data?.id && (
        <div style={{ marginTop: 14, padding: '14px', borderRadius: 8, background: "var(--ui-danger-surface)", border: "0.5px solid var(--ui-danger-surface)" }}>
          <p style={{ fontSize: 12, margin: 0, color: "var(--ui-danger-text)", fontWeight: 600 }}>
            {confirmStep === 'mark-ready' ? 'Force mark propagation ready?' : 'Force complete rotation?'}
          </p>
          <p style={{ fontSize: 12, margin: '6px 0 0', color: "var(--ui-danger-text)" }}>
            Forcing this step without confirmed propagation to all devices may cause SSH access failures on devices that
            haven't received the new CA key yet. Only proceed if you have verified propagation through your own process.
          </p>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 12, flexWrap: 'wrap' }}>
            <Input value={confirmText} onChange={e => setConfirmText(e.target.value)} placeholder="Type CONFIRM"
              style={{ ...inputStyle, width: 160 }} />
            <Button variant="primary"
              style={{ ...btnPrimary, background: "var(--ui-danger-surface)", opacity: confirmText === 'CONFIRM' ? 1 : 0.5 }}
              disabled={confirmText !== 'CONFIRM' || markReady.isPending || complete.isPending}
              onClick={() => (confirmStep === 'mark-ready' ? markReady : complete).mutate(data.id!)}>
              {confirmStep === 'mark-ready' ? 'Confirm mark ready' : 'Confirm complete'}
            </Button>
            <Button variant="secondary" style={{ ...btnPrimary, background: 'transparent', color: 'var(--clavex-text)', border: '0.5px solid var(--clavex-border)' }}
              onClick={closeConfirm}>Cancel</Button>
          </div>
        </div>
      )}

      {active && !confirmStep && (
        <div style={{ marginTop: 14, padding: '10px 14px', borderRadius: 8, background: "var(--ui-info-surface)", border: "0.5px solid var(--ui-info-surface)" }}>
          <p style={{ fontSize: 12, margin: 0, color: "var(--ui-info-text)" }}>
            {state === 'rotating'
              ? 'Normally the fleet consumer marks propagation ready once every host trusts the new CA.'
              : 'Normally the consumer completes the rotation to promote the new CA and start the grace window.'}
          </p>
          <p style={{ fontSize: 11, margin: '8px 0 0', color: "var(--ui-info-text)" }}>
            The consumer (e.g. Keel) uses an <strong>Agent Token</strong> scoped <code>pam:ssh_ca:rotation:manage</code>{' '}
            (create one on the Agent Tokens page). The buttons above let an admin force the step manually.
          </p>
        </div>
      )}
    </Card>
  )
}

function DeviceCARotationCard({ orgId }: { orgId: string }) {
  const qc = useQueryClient()
  const { data, isLoading, isError } = useQuery<RotationStatus>({
    queryKey: ['device-ca-rotation', orgId],
    queryFn: () => api.get(`/organizations/${orgId}/devices/ca/rotation`).then(r => r.data),
    enabled: !!orgId,
    retry: false,
  })

  const start = useMutation({
    mutationFn: () => api.post(`/organizations/${orgId}/devices/ca/rotation/start`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['device-ca-rotation', orgId] }); toast.success('Device CA rotation started') },
    onError: (e: unknown) => toast.error((e as { response?: { data?: { message?: string } } })?.response?.data?.message || 'Failed to start rotation'),
  })
  const abort = useMutation({
    mutationFn: (id: string) => api.post(`/organizations/${orgId}/devices/ca/rotation/${id}/abort`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['device-ca-rotation', orgId] }); toast.success('Rotation aborted') },
    onError: () => toast.error('Failed to abort'),
  })

  // Manual force (admin) of mark-ready / complete, behind an explicit typed
  // confirmation (not a browser confirm()).
  const [confirmStep, setConfirmStep] = useState<null | 'mark-ready' | 'complete'>(null)
  const [confirmText, setConfirmText] = useState('')
  const forceErr = (e: unknown) => toast.error((e as { response?: { data?: { message?: string } } })?.response?.data?.message || 'Action failed')
  const closeConfirm = () => { setConfirmStep(null); setConfirmText('') }
  const markReady = useMutation({
    mutationFn: (id: string) => api.post(`/organizations/${orgId}/devices/ca/rotation/${id}/mark-ready`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['device-ca-rotation', orgId] }); toast.success('Marked propagation ready'); closeConfirm() },
    onError: forceErr,
  })
  const complete = useMutation({
    mutationFn: (id: string) => api.post(`/organizations/${orgId}/devices/ca/rotation/${id}/complete`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['device-ca-rotation', orgId] }); toast.success('Rotation completed'); closeConfirm() },
    onError: forceErr,
  })

  if (isError) {
    return (
      <Card style={{ ...card, background: "var(--ui-info-surface)" }}>
        <h2 style={{ fontSize: 15, fontWeight: 600, margin: 0 }}>Device Certificate Authority</h2>
        <p style={{ fontSize: 12, margin: '6px 0 0', color: 'var(--ui-muted)' }}>
          No Device CA is configured for this organization, or you lack permission to view it.
        </p>
      </Card>
    )
  }

  const state = data?.state ?? 'idle'
  const meta = STATE_META[state] ?? STATE_META.idle
  const active = state === 'rotating' || state === 'cutover_ready'

  return (
    <Card style={card}>
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
        <div style={{ display: 'flex', gap: 12 }}>
          <ShieldCheck size={20} color="var(--ui-action)" style={{ marginTop: 2 }} />
          <div>
            <h2 style={{ fontSize: 15, fontWeight: 600, margin: 0 }}>Device Certificate Authority</h2>
            <p style={{ fontSize: 12, margin: '2px 0 0', color: 'var(--ui-muted)' }}>
              Staged Vault Device CA rotation with an intermediate checkpoint (start → propagation ready → complete).
            </p>
          </div>
        </div>
        <span style={{ fontSize: 11, padding: '2px 10px', borderRadius: 12, whiteSpace: 'nowrap', background: meta.bg, color: meta.color }}>
          {isLoading ? '…' : meta.label}
        </span>
      </div>

      {active && (
        <div style={{ marginTop: 14, fontSize: 12, color: 'var(--ui-muted)' }}>
          {data?.old_ca_fingerprint && <div>Current CA: <code style={{ fontSize: 11 }}>{data.old_ca_fingerprint}</code></div>}
          {data?.new_ca_fingerprint && <div>Incoming CA: <code style={{ fontSize: 11 }}>{data.new_ca_fingerprint}</code></div>}
        </div>
      )}

      <div style={{ display: 'flex', gap: 8, marginTop: 16, flexWrap: 'wrap' }}>
        {!active && (
          <Button  variant="primary" style={{ ...btnPrimary, opacity: start.isPending ? 0.5 : 1 }} disabled={start.isPending}
            onClick={() => start.mutate()}>
            <RotateCw size={14} /> {start.isPending ? 'Starting…' : 'Start rotation'}
          </Button>
        )}
        {state === 'rotating' && data?.id && (
          <Button variant="primary" style={btnPrimary} onClick={() => { setConfirmStep('mark-ready'); setConfirmText('') }}>
            Mark propagation ready
          </Button>
        )}
        {state === 'cutover_ready' && data?.id && (
          <Button variant="primary" style={btnPrimary} onClick={() => { setConfirmStep('complete'); setConfirmText('') }}>
            Complete rotation
          </Button>
        )}
        {active && data?.id && (
          <Button variant="danger" style={{ ...btnPrimary, background: 'transparent', color: "var(--ui-danger-text)", border: "0.5px solid var(--ui-danger-text)" }}
            disabled={abort.isPending}
            onClick={async () => { if ((await confirmAction('Abort the rotation? The new CA is discarded; the current CA is untouched.'))) abort.mutate(data.id!) }}>
            Abort
          </Button>
        )}
      </div>

      {confirmStep && data?.id && (
        <div style={{ marginTop: 14, padding: '14px', borderRadius: 8, background: "var(--ui-danger-surface)", border: "0.5px solid var(--ui-danger-surface)" }}>
          <p style={{ fontSize: 12, margin: 0, color: "var(--ui-danger-text)", fontWeight: 600 }}>
            {confirmStep === 'mark-ready' ? 'Force mark propagation ready?' : 'Force complete rotation?'}
          </p>
          <p style={{ fontSize: 12, margin: '6px 0 0', color: "var(--ui-danger-text)" }}>
            Forcing this step without confirmed propagation to all devices may cause mTLS access failures on devices that
            haven't received the new CA cert yet. Only proceed if you have verified propagation through your own process.
          </p>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 12, flexWrap: 'wrap' }}>
            <Input value={confirmText} onChange={e => setConfirmText(e.target.value)} placeholder="Type CONFIRM"
              style={{ ...inputStyle, width: 160 }} />
            <Button variant="primary"
              style={{ ...btnPrimary, background: "var(--ui-danger-surface)", opacity: confirmText === 'CONFIRM' ? 1 : 0.5 }}
              disabled={confirmText !== 'CONFIRM' || markReady.isPending || complete.isPending}
              onClick={() => (confirmStep === 'mark-ready' ? markReady : complete).mutate(data.id!)}>
              {confirmStep === 'mark-ready' ? 'Confirm mark ready' : 'Confirm complete'}
            </Button>
            <Button variant="secondary" style={{ ...btnPrimary, background: 'transparent', color: 'var(--clavex-text)', border: '0.5px solid var(--clavex-border)' }}
              onClick={closeConfirm}>Cancel</Button>
          </div>
        </div>
      )}

      {active && !confirmStep && (
        <div style={{ marginTop: 14, padding: '10px 14px', borderRadius: 8, background: "var(--ui-info-surface)", border: "0.5px solid var(--ui-info-surface)" }}>
          <p style={{ fontSize: 12, margin: 0, color: "var(--ui-info-text)" }}>
            {state === 'rotating'
              ? 'Normally the fleet consumer marks propagation ready once every device trusts the new CA.'
              : 'Normally the consumer completes the rotation to promote the new CA and start the grace window.'}
          </p>
          <p style={{ fontSize: 11, margin: '8px 0 0', color: "var(--ui-info-text)" }}>
            The consumer (e.g. keel-mqtt-gateway) uses an <strong>Agent Token</strong> scoped <code>device_pki:ca_rotation:manage</code>{' '}
            (create one on the Agent Tokens page). The buttons above let an admin force the step manually.
          </p>
        </div>
      )}
    </Card>
  )
}
