import { Select, Button , DialogSurface } from '@/components/ui'
import { useEffect, useState, useCallback } from 'react'
import { useAuthStore } from '@/stores/auth'
import api, { toArr } from '@/lib/api'
import toast from 'react-hot-toast'
import { ShieldOff, ShieldCheck, RotateCcw, Clock, Hash, Eye, AlertTriangle } from 'lucide-react'

interface IssuedCredential {
  id: string
  user_id?: string
  vct: string
  sd_jwt_hash: string
  issued_at: string
  expires_at?: string
  is_revoked: boolean
  is_suspended: boolean
  revoked_at?: string
  revocation_reason?: string
  status_list_id?: string
  status_index?: number
}

interface PresentationSession {
  id: string
  request_id: string
  status: string
  created_at: string
  vp_claims?: Record<string, unknown>
}

function StatusBadge({ revoked, suspended }: { revoked: boolean; suspended: boolean }) {
  if (suspended) return <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium" style={{ background: "var(--ui-warning-surface)", color: "var(--ui-warning-text)" }}><Clock size={10} /> Suspended</span>
  return revoked ? (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium"
      style={{ background: "var(--ui-danger-surface)", color: "var(--ui-danger)" }}>
      <ShieldOff size={10} /> Revoked
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium"
      style={{ background: 'var(--clavex-50)', color: 'var(--clavex-700)' }}>
      <ShieldCheck size={10} /> Valid
    </span>
  )
}

function RevokeModal({
  cred,
  onClose,
  onRevoked,
}: {
  cred: IssuedCredential
  onClose: () => void
  onRevoked: () => void
}) {
  const orgId = useAuthStore((s) => s.orgId)
  const [reason, setReason] = useState('')
  const [loading, setLoading] = useState(false)

  const submit = async () => {
    setLoading(true)
    try {
      await api.post(`/organizations/${orgId}/oid4vci/issued/${cred.id}/revoke`, { reason })
      toast.success('Credential revoked')
      onRevoked()
    } catch {
      toast.error('Revocation failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <DialogSurface open title={<>Revoke Credential</>} onClose={onClose} size="md">
      <div className="rounded-xl p-6 w-full max-w-md" style={{ background: "var(--ui-surface)", border: '0.5px solid var(--clavex-border)' }}>
        <h3 className="text-lg font-semibold mb-1" style={{ color: 'var(--clavex-ink)' }}>Revoke Credential</h3>
        <p className="text-sm mb-4" style={{ color: 'var(--clavex-ink-subtle)' }}>
          Revocation is permanent. Use suspension for a temporary restriction. Credential type: <span className="font-mono text-xs" style={{ color: 'var(--ui-action)' }}>{cred.vct}</span>
        </p>
        <div className="mb-4">

          <Select label={<>Revocation reason <span style={{ color: 'var(--ui-muted)' }}>(optional)</span></>}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            className="w-full rounded-lg px-3 py-2 text-sm"
            style={{ background: "var(--ui-surface)", color: 'var(--clavex-ink)', border: '0.5px solid var(--clavex-border)' }}
          >
            <option value="">— select reason —</option>
            <option value="keyCompromise">Key Compromise</option>
            <option value="caCompromise">CA Compromise</option>
            <option value="affiliationChanged">Affiliation Changed</option>
            <option value="superseded">Superseded</option>
            <option value="cessationOfOperation">Cessation of Operation</option>
            <option value="privilegeWithdrawn">Privilege Withdrawn</option>
          </Select>
        </div>
        <div className="flex gap-3 justify-end">
          <Button variant="secondary" onClick={onClose} className="px-4 py-2 rounded-lg text-sm" style={{ color: 'var(--clavex-ink-subtle)' }}>
            Cancel
          </Button>
          <Button variant="danger"
            onClick={submit}
            disabled={loading}
            className="px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2"
            style={{ background: "var(--ui-danger-surface)", color: "var(--ui-surface)" }}
          >
            {loading ? <RotateCcw size={14} className="animate-spin" /> : <ShieldOff size={14} />}
            Revoke
          </Button>
        </div>
      </div>
    </DialogSurface>
  )
}

export default function CredentialStatusPage() {
  const orgId = useAuthStore((s) => s.orgId)
  const [creds, setCreds] = useState<IssuedCredential[]>([])
  const [sessions, setSessions] = useState<PresentationSession[]>([])
  const [loading, setLoading] = useState(true)
  const [revokeTarget, setRevokeTarget] = useState<IssuedCredential | null>(null)
  const [selected, setSelected] = useState<IssuedCredential | null>(null)

  const load = useCallback(async () => {
    if (!orgId) return
    setLoading(true)
    try {
      const [cResult, sResult] = await Promise.allSettled([
        api.get(`/organizations/${orgId}/oid4vci/issued`),
        api.get(`/organizations/${orgId}/oid4vp/sessions`),
      ])
      if (cResult.status === 'fulfilled') {
        setCreds(toArr<IssuedCredential>(cResult.value.data))
      } else {
        toast.error('Failed to load credentials')
      }
      if (sResult.status === 'fulfilled') {
        setSessions(toArr<PresentationSession>(sResult.value.data))
      }
    } catch {
      toast.error('Failed to load credentials')
    } finally {
      setLoading(false)
    }
  }, [orgId])

  useEffect(() => { load() }, [load])

  const handleRestore = async (cred: IssuedCredential) => {
    try {
      await api.post(`/organizations/${orgId}/oid4vci/issued/${cred.id}/restore`)
      toast.success('Credential restored')
      load()
    } catch {
      toast.error('Restore failed')
    }
  }

  const handleSuspend = async (cred: IssuedCredential) => {
    try {
      await api.post(`/organizations/${orgId}/oid4vci/issued/${cred.id}/suspend`, {})
      toast.success('Credential suspended')
      load()
    } catch { toast.error('Suspension failed') }
  }

  const validCount = creds.filter((c) => !c.is_revoked && !c.is_suspended).length
  const revokedCount = creds.filter((c) => c.is_revoked).length
  const presentedCount = sessions.filter((s) => s.status === 'verified').length

  const cardStyle = {
    background: "var(--ui-surface)",
    border: '0.5px solid var(--clavex-border)',
    borderRadius: 12,
    padding: '20px 24px',
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold" style={{ color: 'var(--clavex-ink)' }}>Credential Status</h1>
        <p className="text-sm mt-1" style={{ color: 'var(--clavex-ink-subtle)' }}>
          JWT Token Status Lists — suspend or permanently revoke credentials and track presentations
        </p>
      </div>

      {/* Stats row */}
      <div className="grid grid-cols-3 gap-4">
        {[
          { label: 'Valid', value: validCount, color: 'var(--ui-action)', icon: ShieldCheck },
          { label: 'Revoked', value: revokedCount, color: 'var(--ui-danger-text)', icon: ShieldOff },
          { label: 'Presented (VP)', value: presentedCount, color: 'var(--ui-accent-text)', icon: Eye },
        ].map(({ label, value, color, icon: Icon }) => (
          <div key={label} style={cardStyle}>
            <div className="flex items-center gap-3">
              <Icon size={20} style={{ color }} />
              <div>
                <p className="text-2xl font-bold" style={{ color }}>{value}</p>
                <p className="text-xs" style={{ color: 'var(--clavex-ink-subtle)' }}>{label}</p>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Two-panel layout */}
      <div className="grid grid-cols-5 gap-4">
        {/* Issued credentials list */}
        <div className="col-span-3" style={cardStyle}>
          <h2 className="text-sm font-semibold mb-3" style={{ color: 'var(--clavex-ink)' }}>Issued Credentials</h2>
          {loading ? (
            <p className="text-xs py-4 text-center" style={{ color: 'var(--ui-muted)' }}>Loading…</p>
          ) : creds.length === 0 ? (
            <p className="text-xs py-4 text-center" style={{ color: 'var(--ui-muted)' }}>No credentials issued yet</p>
          ) : (
            <div className="space-y-2 max-h-[480px] overflow-y-auto pr-1">
              {creds.map((c) => (
                <div
                  key={c.id}
                  onClick={() => setSelected(c)}
                  className="flex items-center gap-3 p-3 rounded-lg cursor-pointer transition-colors"
                  style={{
                    background: selected?.id === c.id ? "var(--ui-muted)" : "var(--ui-muted)",
                    border: `1px solid ${selected?.id === c.id ? "var(--ui-muted)" : "var(--ui-muted)"}`,
                  }}
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <span className="text-xs font-mono font-medium truncate" style={{ color: 'var(--clavex-ink)' }}>{c.vct}</span>
                      <StatusBadge revoked={c.is_revoked} suspended={c.is_suspended} />
                    </div>
                    <div className="flex items-center gap-3 text-xs" style={{ color: 'var(--ui-muted)' }}>
                      <span className="flex items-center gap-1">
                        <Clock size={9} /> {new Date(c.issued_at).toLocaleDateString()}
                      </span>
                      {c.user_id && (
                        <span className="flex items-center gap-1">
                          <Hash size={9} /> {c.user_id.slice(0, 8)}…
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="flex gap-1.5 flex-shrink-0">
                    {c.is_suspended ? (
                      <Button variant="secondary"
                        onClick={(e) => { e.stopPropagation(); handleRestore(c) }}
                        className="px-2.5 py-1 rounded text-xs font-medium"
                        style={{ background: "var(--ui-surface-muted)", color: 'var(--ui-action)' }}
                        title="Restore credential"
                      >
                        Restore
                      </Button>
                    ) : null}
                    {!c.is_revoked && !c.is_suspended && c.status_list_id && (
                      <Button variant="secondary" onClick={(e) => { e.stopPropagation(); handleSuspend(c) }} className="px-2.5 py-1 rounded text-xs font-medium" style={{ background: "var(--ui-warning-surface)", color: "var(--ui-warning-text)" }}>Suspend</Button>
                    )}
                    {!c.is_revoked && (
                      <Button variant="danger"
                        onClick={(e) => { e.stopPropagation(); setRevokeTarget(c) }}
                        className="px-2.5 py-1 rounded text-xs font-medium"
                        style={{ background: "var(--ui-danger-surface)", color: "var(--ui-danger-text)" }}
                        title="Revoke credential"
                      >
                        Revoke
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Right panel: detail + VP sessions */}
        <div className="col-span-2 flex flex-col gap-4">
          {/* Credential detail */}
          <div style={{ ...cardStyle, flex: '0 0 auto' }}>
            <h2 className="text-sm font-semibold mb-3" style={{ color: 'var(--clavex-ink)' }}>
              {selected ? 'Credential Detail' : 'Select a credential'}
            </h2>
            {selected ? (
              <div className="space-y-2 text-xs" style={{ color: 'var(--clavex-ink-muted)' }}>
                <div><span style={{ color: 'var(--ui-muted)' }}>ID:</span>
                  <span className="ml-2 font-mono text-[10px]">{selected.id}</span></div>
                <div><span style={{ color: 'var(--ui-muted)' }}>VCT:</span>
                  <span className="ml-2 font-mono" style={{ color: 'var(--ui-action)' }}>{selected.vct}</span></div>
                <div><span style={{ color: 'var(--ui-muted)' }}>Issued:</span>
                  <span className="ml-2">{new Date(selected.issued_at).toLocaleString()}</span></div>
                {selected.expires_at && (
                  <div><span style={{ color: 'var(--ui-muted)' }}>Expires:</span>
                    <span className="ml-2">{new Date(selected.expires_at).toLocaleString()}</span></div>
                )}
                {selected.status_index !== undefined && (
                  <div><span style={{ color: 'var(--ui-muted)' }}>Status slot:</span>
                    <span className="ml-2 font-mono">#{selected.status_index}</span></div>
                )}
                {selected.is_revoked && (
                  <div className="mt-2 p-2 rounded" style={{ background: "var(--ui-danger-surface)", border: "1px solid var(--ui-danger-text)" }}>
                    <p className="flex items-center gap-1.5 font-medium" style={{ color: "var(--ui-danger-text)" }}>
                      <AlertTriangle size={11} /> Revoked {selected.revoked_at ? new Date(selected.revoked_at).toLocaleDateString() : ''}
                    </p>
                    {selected.revocation_reason && (
                      <p className="mt-0.5" style={{ color: 'var(--clavex-ink-subtle)' }}>Reason: {selected.revocation_reason}</p>
                    )}
                  </div>
                )}
                <div className="mt-2 pt-2" style={{ borderTop: "1px solid var(--ui-muted)" }}>
                  <span style={{ color: 'var(--ui-muted)' }}>SD-JWT hash:</span>
                  <p className="font-mono text-[10px] mt-0.5 break-all" style={{ color: 'var(--ui-muted)' }}>
                    {selected.sd_jwt_hash}
                  </p>
                </div>
              </div>
            ) : (
              <p className="text-xs" style={{ color: 'var(--ui-muted)' }}>
                Click a credential to inspect its details and status.
              </p>
            )}
          </div>

          {/* Recent VP presentations */}
          <div style={{ ...cardStyle, flex: '1 1 0' }}>
            <h2 className="text-sm font-semibold mb-3" style={{ color: 'var(--clavex-ink)' }}>VP Presentation Log</h2>
            {sessions.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--ui-muted)' }}>No presentations yet</p>
            ) : (
              <div className="space-y-2 max-h-[200px] overflow-y-auto pr-1">
                {sessions.slice(0, 20).map((s) => (
                  <div key={s.id} className="flex items-center justify-between p-2 rounded"
                    style={{ background: "var(--ui-surface-muted)", border: "1px solid var(--ui-muted)" }}>
                    <span className="text-xs font-mono truncate max-w-[120px]" style={{ color: 'var(--clavex-ink-subtle)' }}>
                      {s.request_id.slice(0, 12)}…
                    </span>
                    <div className="flex items-center gap-2">
                      <span className="text-[10px]" style={{ color: "var(--ui-muted)" }}>
                        {new Date(s.created_at).toLocaleDateString()}
                      </span>
                      <span
                        className="text-[10px] px-1.5 py-0.5 rounded font-medium"
                        style={{
                          background: s.status === 'verified'
                            ? "var(--ui-muted)"
                            : s.status === 'failed'
                              ? "var(--ui-danger-text)"
                              : "var(--ui-warning-text)",
                          color: s.status === 'verified'
                            ? 'var(--ui-action)'
                            : s.status === 'failed'
                              ? "var(--ui-danger-text)"
                              : "var(--ui-warning-text)",
                        }}
                      >
                        {s.status}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {revokeTarget && (
        <RevokeModal
          cred={revokeTarget}
          onClose={() => setRevokeTarget(null)}
          onRevoked={() => { setRevokeTarget(null); load() }}
        />
      )}
    </div>
  )
}
