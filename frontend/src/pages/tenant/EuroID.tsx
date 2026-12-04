import { ArrowLeft, ArrowRight, Globe } from 'lucide-react'
import { Link, NavLink, Navigate, useParams } from 'react-router'
import { Badge, Card, PageHeader, Spinner } from '@/components/ui'
import { BundIDSAML, NationalBroker } from '@/components/NationalProviderForms'
import SwedenConnectProvider from '@/components/SwedenConnectProvider'
import { schemes, useNationalInventory, type Scheme } from '@/lib/federationProviders'
import api from '@/lib/api'
import { useAuthStore } from '@/stores/auth'
import SPIDConfig from './SPIDConfig'
import NationalIdentity from '@/components/NationalIdentity'
import EidasPage from './EidasPage'
import EidasRPMetadata from './EidasRPMetadata'

const sections: Record<Scheme, Record<string, string>> = {
  spid: { overview: 'Overview', configuration: 'Federation configuration', metadata: 'Metadata', identities: 'External identities', audit: 'Audit' },
  cie: { overview: 'Overview', broker: 'Federation configuration', 'broker-identities': 'External identities', 'broker-audit': 'Audit' },
  bundid: { overview: 'Overview', broker: 'OIDC broker', 'broker-identities': 'OIDC identities', 'broker-audit': 'OIDC audit', saml: 'SAML service provider', 'saml-identities': 'SAML identities', 'saml-audit': 'SAML audit' },
  'sweden-connect': { overview: 'Overview', configuration: 'Federation configuration', metadata: 'Metadata', identities: 'External identities', audit: 'Audit' },
  eidas: { overview: 'Overview', configuration: 'Federation configuration', metadata: 'RP metadata', identities: 'External identities', audit: 'Audit' },
}

const ownership: Record<Scheme, string> = {
  spid: 'The platform owns the shared service provider registration, signing credential and IdP trust. This organization controls activation, assurance and requested attributes.',
  cie: 'The organization supplies its CIE client credentials and selects the registration environment. Each broker retains its existing identity mapping and provisioning policy.',
  bundid: 'The organization owns its OIDC registrations and SAML service provider configuration. Each protocol uses its own trust and authentication settings.',
  'sweden-connect': 'This organization manages its provider and bindings through the SQL authority. The installation provisions signing, decryption and trust references.',
  eidas: 'The organization manages its node connection, trusted certificate and assurance. RP metadata is generated for registration with the trust authority.',
}

function SchemeDetail({ orgId, scheme, tab }: { orgId: string; scheme: Scheme; tab: string }) {
  if (tab === 'overview') return null
  const brokerSection = tab === 'broker-identities' ? 'identities' : tab === 'broker-audit' ? 'audit' : 'configuration'
  switch (scheme) {
    case 'spid': return tab === 'identities' || tab === 'audit' ? <NationalIdentity scheme="spid" orgId={orgId} section={tab} /> : tab === 'metadata' ? <Card className="space-y-2 p-5">
      <h2 className="font-semibold">Shared service provider metadata</h2>
      <p className="text-sm text-gray-600">The signed XML represents the platform registration used by this organization.</p>
      <a className="text-sm font-medium text-emerald-800 underline" href={`${(api.defaults.baseURL ?? '').replace(/\/api\/v1$/, '')}/spid/metadata`} target="_blank" rel="noreferrer">Open signed SPID metadata</a>
    </Card> : <><SPIDConfig embedded /><NationalIdentity scheme="spid" orgId={orgId} section="configuration" /></>
    case 'cie': return <NationalBroker orgId={orgId} scheme="cie" section={brokerSection} />
    case 'bundid': return tab === 'saml' ? <><BundIDSAML orgId={orgId} /><NationalIdentity scheme="bundid-saml" orgId={orgId} section="configuration" /></> :
      tab === 'saml-identities' || tab === 'saml-audit' ? <NationalIdentity scheme="bundid-saml" orgId={orgId}
        section={tab === 'saml-audit' ? 'audit' : 'identities'} /> : <NationalBroker orgId={orgId} scheme="bundid" section={brokerSection} />
    case 'sweden-connect': return <SwedenConnectProvider key={orgId} orgId={orgId} section={tab === 'audit' || tab === 'identities' || tab === 'metadata' ? tab : 'configuration'} />
    case 'eidas': return tab === 'metadata' ? <EidasRPMetadata /> : tab === 'identities' || tab === 'audit' ?
      <NationalIdentity scheme="eidas" orgId={orgId} section={tab} /> :
      <><EidasPage /><NationalIdentity scheme="eidas" orgId={orgId} section="configuration" /></>
  }
}

export default function EuroID() {
  const { orgSlug, scheme, section } = useParams()
  const orgId = useAuthStore(state => state.orgId)
  if (!orgId) return <p role="status">Select an organization to manage EuroID.</p>
  return <EuroDirectory key={orgId} orgId={orgId} base={`/admin/${orgSlug}/euroid`} scheme={scheme} section={section} />
}

function EuroDirectory({ orgId, base, scheme, section }: { orgId: string; base: string; scheme?: string; section?: string }) {
  const inventory = useNationalInventory(orgId)
  const entry = schemes.find(item => item.id === scheme)
  if (scheme && !entry) return <Navigate to={base} replace />
  const tab = section || 'overview'

  if (entry) {
    if (!Object.prototype.hasOwnProperty.call(sections[entry.id], tab)) return <Navigate to={`${base}/${entry.id}`} replace />
    const rows = inventory.rows.filter(row => row.scheme === entry.id)
    const tabs = Object.entries(sections[entry.id]).filter(([key]) => !['identities', 'audit', 'saml-identities', 'saml-audit', 'broker-identities', 'broker-audit'].includes(key) ||
      rows.some(row => row.status !== 'Mounted' && (!key.startsWith('saml-') || row.tab === 'saml') && (!key.startsWith('broker-') || row.tab === 'broker')))
    return (
      <div className="space-y-5">
        <Link to={base} className="inline-flex items-center gap-2 text-sm text-gray-700 underline"><ArrowLeft size={15} /> EuroID</Link>
        <PageHeader title={entry.name} subtitle={`${entry.territory} · ${entry.protocol} · ${entry.ownership}`} />
        <nav aria-label={`${entry.name} sections`} className="flex flex-wrap gap-2 border-b border-gray-200">
          {tabs.map(([key, label]) => <NavLink key={key} end to={`${base}/${entry.id}${key === 'overview' ? '' : '/' + key}`}
            className={({ isActive }) => `border-b-2 px-3 py-2 text-sm ${isActive ? 'border-emerald-600 font-semibold text-emerald-800' : 'border-transparent text-gray-600 hover:text-gray-900'}`}>{label}</NavLink>)}
        </nav>
        {tab === 'overview' && <Card className="divide-y divide-gray-100">
          <p className="p-4 text-sm text-gray-700">{ownership[entry.id]}</p>
          {rows.map(row => <Link key={row.id} to={`${base}/${row.scheme}/${row.tab}`} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm hover:bg-gray-50">
            <span><strong>{row.name}</strong> · {row.protocol}{row.environment && ` · ${row.environment}`}</span>
            <Badge variant={row.status === 'Enabled' ? 'green' : 'gray'}>{row.status}</Badge>
          </Link>)}
          {inventory.loading && <div className="p-4"><Spinner /></div>}
          {!inventory.loading && rows.length === 0 && <p className="p-4 text-sm text-gray-600">
            {inventory.failed.length ? 'Some configuration statuses are unavailable.' : 'No configuration for this organization.'}
          </p>}
        </Card>}
        <SchemeDetail orgId={orgId} scheme={entry.id} tab={tab} />
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <PageHeader title="EuroID" subtitle="National and European identity federation for this organization" />
      {inventory.failed.length > 0 && <p role="status" className="text-sm text-amber-800">Configuration unavailable for {inventory.failed.join(', ')}.</p>}
      <div className="grid items-stretch gap-4 md:grid-cols-2 xl:grid-cols-3">
        {schemes.map(scheme => {
          const rows = inventory.rows.filter(row => row.scheme === scheme.id)
          const enabled = rows.filter(row => row.status === 'Enabled').length
          const unavailable = inventory.failed.length > 0 && rows.length === 0
          return <Link key={scheme.id} to={`${base}/${scheme.id}`} className="group">
            <Card className="flex h-full flex-col gap-3 p-5 transition-colors group-hover:border-emerald-500">
              <div className="flex items-center justify-between gap-2">
                <Globe className="text-emerald-700" size={19} />
                <Badge variant={enabled ? 'green' : 'gray'}>
                  {inventory.loading ? 'Checking' : enabled ? `${enabled} enabled` : rows.length ? 'Configured' : unavailable ? 'Status unavailable' : 'Not configured'}
                </Badge>
              </div>
              <div><h2 className="font-semibold text-gray-900">{scheme.name}</h2><p className="text-xs text-gray-600">{scheme.territory} · {scheme.protocol}</p></div>
              <p className="flex-1 text-sm text-gray-600">{scheme.detail}</p>
              <span className="flex items-center justify-between gap-2 border-t border-gray-100 pt-3 text-xs font-medium text-gray-700">
                {scheme.ownership}<ArrowRight size={15} />
              </span>
            </Card>
          </Link>
        })}
      </div>
    </div>
  )
}
