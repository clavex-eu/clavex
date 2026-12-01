import { useAuthStore } from '@/stores/auth'
import SwedenConnectProvider from '@/components/SwedenConnectProvider'
import IdentityProvidersPage from '@/components/IdentityProvidersPage'

export default function TenantIdentityProvidersPage() {
  const orgId = useAuthStore((s) => s.orgId)
  return <IdentityProvidersPage orgId={orgId!} />
}

export function TenantSwedenConnectPage() {
  const orgId = useAuthStore((s) => s.orgId)
  return orgId ? <SwedenConnectProvider orgId={orgId} /> : null
}
