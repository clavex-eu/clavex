import { AdminPageFrame } from '@/components/ui/AdminPageFrame'
import { Button, Select } from '@/components/ui'
import { Outlet, NavLink, useNavigate, useParams, useLocation } from 'react-router'
import { useAuthStore } from '@/stores/auth'
import { doLogout } from '@/lib/logout'
import { Users, Shield, KeyRound, Palette, FileText, LogOut, LayoutDashboard, ArrowLeft, Network, FolderOpen, Activity, Settings2, Globe, Layers, ShieldCheck, ShieldAlert, Award, BadgeCheck, BarChart2, FlaskConical, Webhook, Share2, ScrollText, Radio, Brain, SlidersHorizontal, QrCode, Rocket, ScanLine, Zap, Database, ClipboardCheck, GitBranch, ShieldOff, Sparkles, Bot, Cpu, Share, ArrowRightLeft, MailCheck, Gauge, LayoutTemplate, UserPlus, PieChart, Antenna, Router, Store, RotateCw, type LucideIcon } from 'lucide-react'
import { reservedTenantNavigation } from '@distribution'
import { ClavexLogo } from '@/components/logo/ClavexLogo'

type NavItem = { to: string; icon: LucideIcon; label: string; end?: boolean }
type NavGroup = { label: string; items: NavItem[] }

export default function TenantLayout() {
  const { orgSlug } = useParams<{ orgSlug: string }>()
  const { email, isSuperAdmin } = useAuthStore()
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const base = `/admin/${orgSlug}`

  const navGroups: NavGroup[] = [
    {
      label: 'Get Started',
      items: [
        { to: `${base}/onboarding`, icon: Rocket, label: 'Launch' },
      ],
    },
    {
      label: 'Directory',
      items: [
        { to: base,              icon: LayoutDashboard, label: 'Overview',  end: true },
        { to: `${base}/users`,   icon: Users,           label: 'Users'               },
        { to: `${base}/roles`,   icon: Shield,          label: 'Roles'               },
        { to: `${base}/groups`,  icon: FolderOpen,      label: 'Groups'              },
      ],
    },
    {
      label: 'Applications',
      items: [
        { to: `${base}/clients`,          icon: KeyRound, label: 'OIDC Clients'       },
        { to: `${base}/client-scopes`,    icon: Layers,   label: 'Client Scopes'      },
        { to: `${base}/service-accounts`, icon: Bot,      label: 'Service Accounts'   },
        { to: `${base}/agent-tokens`,     icon: Cpu,      label: 'Agent Tokens (MCP)' },
        { to: `${base}/api-keys`,         icon: KeyRound, label: 'API Keys'           },
        { to: `${base}/wsfed-rps`,        icon: Globe,    label: 'WS-Federation'      },
        { to: `${base}/app-families`,     icon: Layers,   label: 'App Families'       },
        { to: `${base}/ldap`,             icon: Network,  label: 'Sync (LDAP)'        },
      ],
    },
    {
      label: 'Identity & Access',
      items: [
        { to: `${base}/identity-providers`, icon: Globe, label: 'Identity Providers' },
        { to: `${base}/openid-federation`, icon: Shield, label: 'OpenID Federation' },
        { to: `${base}/login-flows`,      icon: GitBranch,      label: 'Login Flows'      },
        { to: `${base}/actions`,          icon: Zap,            label: 'Actions V2'       },
        { to: `${base}/lifecycle-rules`,  icon: Zap,            label: 'Lifecycle Rules'  },
        { to: `${base}/lifecycle-report`, icon: PieChart,       label: 'Lifecycle Report' },
        { to: `${base}/access-reviews`,   icon: ClipboardCheck, label: 'Access Reviews'   },
        { to: `${base}/admin-delegation`, icon: Shield,         label: 'Delegated Admins' },
        { to: `${base}/cross-org-trust`,  icon: ArrowRightLeft, label: 'Cross-Org Trust'  },
      ],
    },
    {
      label: 'EU Identity',
      items: [
        { to: `${base}/euroid`, icon: Globe, label: 'EuroID' },
      ],
    },
    {
      label: 'Digital Credentials',
      items: [
        { to: `${base}/credential-offers`,    icon: QrCode,   label: 'Wallet'                 },
        { to: `${base}/verified-credentials`, icon: Award,    label: 'Clavex Verified'        },
        { to: `${base}/marketplace`,          icon: Store,    label: 'Credential Marketplace' },
        { to: `${base}/wallet-verifier`,      icon: ScanLine, label: 'Wallet Verifier'        },
        { to: `${base}/qtsp-assessment`,      icon: Award,    label: 'QTSP Readiness'          },
      ],
    },
    {
      label: 'Tools',
      items: [
        { to: `${base}/ai-assistant`, icon: Sparkles, label: 'AI Assistant' },
      ],
    },
    {
      label: 'Security',
      items: [
        { to: `${base}/security-center`,             icon: ShieldCheck, label: 'Security Center'     },
        { to: `${base}/shield-dashboard`,            icon: ShieldAlert, label: 'Threat Intelligence' },
        { to: `${base}/risk-dashboard`,              icon: BarChart2,   label: 'Risk Dashboard'      },
        { to: `${base}/login-intelligence`,          icon: Brain,       label: 'Login Intelligence'  },
        { to: `${base}/lockout-admin`,               icon: ShieldOff,   label: 'Guard Unlock'        },
        { to: `${base}/ip-rules`,                    icon: Network,     label: 'IP Rules'            },
        { to: `${base}/security/breached-passwords`, icon: ShieldAlert, label: 'Breached Passwords'  },
        { to: `${base}/captcha`,                     icon: ShieldCheck, label: 'CAPTCHA'             },
        { to: `${base}/passkey-policy`,              icon: ShieldCheck, label: 'Keys'                },
        { to: `${base}/passkey-exchange`,            icon: KeyRound,    label: 'Keys Portability'    },
        { to: `${base}/mds-catalog`,                 icon: Database,    label: 'TrustScore (MDS3)'   },
        { to: `${base}/key-rotation`,                icon: RotateCw,    label: 'Key Rotation'        },
      ],
    },
    {
      label: 'Authorization',
      items: [
        { to: `${base}/fga`,                   icon: Share,            label: 'Fine-Grained Authz' },
        { to: `${base}/policy-editor`,         icon: SlidersHorizontal,label: 'Shield'             },
        { to: `${base}/policy-simulate`,       icon: FlaskConical,     label: 'Policy Dry-Run'     },
        { to: `${base}/policy-batch-simulate`, icon: BarChart2,        label: 'Batch Simulate'     },
        { to: `${base}/pam`,                   icon: KeyRound,         label: 'Privileged Access'  },
        { to: `${base}/device-ca`,             icon: Router,           label: 'Device CA'          },
        { to: `${base}/grants`,                icon: ScrollText,       label: 'Consent Grants'     },
      ],
    },
    {
      label: 'Compliance',
      items: [
        { to: `${base}/compliance`,      icon: FileText,       label: 'GDPR Compliance'   },
        { to: `${base}/audit`,           icon: FileText,       label: 'Audit Log'         },
        { to: `${base}/audit-sinks`,     icon: Antenna,        label: 'Audit Sinks'       },
        { to: `${base}/scim-compliance`, icon: ClipboardCheck, label: 'SCIM Audit Trail'  },
        { to: `${base}/ssf-streams`,     icon: Radio,          label: 'Signals (SSF/CAEP)'},
        { to: `${base}/cae-monitor`,     icon: Zap,            label: 'CAE Token Push'    },
        { to: `${base}/entity-review`,   icon: ClipboardCheck, label: 'Entity Review'     },
        { to: `${base}/credentials`,     icon: BadgeCheck,     label: 'Credential Status' },
      ],
    },
    {
      label: 'Configuration',
      items: [
        { to: `${base}/settings`,        icon: Settings2,      label: 'Settings'          },
        { to: `${base}/branding`,        icon: Palette,        label: 'Branding'          },
        { to: `${base}/login-template`,  icon: LayoutTemplate, label: 'Login Template'    },
        { to: `${base}/email-policy`,    icon: MailCheck,      label: 'Email Policy'      },
        { to: `${base}/rate-limits`,     icon: Gauge,          label: 'Rate Limits'       },
        { to: `${base}/enrichment-hook`, icon: Zap,            label: 'Claims Enrichment' },
        { to: `${base}/auto-enroll`,     icon: UserPlus,       label: 'Auto-Enroll'       },
        { to: `${base}/scim-push`,       icon: Share2,         label: 'Sync'              },
        { to: `${base}/stream`,          icon: Zap,            label: 'Clavex Stream'     },
        { to: `${base}/webhooks`,        icon: Webhook,        label: 'Webhooks'          },
        { to: `${base}/sessions`,        icon: Activity,       label: 'Sessions'          },
        ...reservedTenantNavigation(base),
        { to: `${base}/custom-domains`,  icon: Globe,          label: 'Custom Domains'    },
      ],
    },
  ]

  return (
    <div className="flex h-screen" style={{ background: 'var(--ui-canvas)' }}>
      <aside
        className="hidden w-56 lg:flex flex-col flex-shrink-0"
        style={{ background: 'var(--clavex-dark)', borderRight: "0.5px solid var(--ui-nav-muted)" }}
      >
        {/* Logo */}
        <div className="h-16 flex items-center px-5" style={{ borderBottom: "0.5px solid var(--ui-nav-muted)" }}>
          <ClavexLogo variant="dark" size={0.55} />
        </div>

        {/* Realm indicator */}
        <div className="px-4 py-3" style={{ borderBottom: "0.5px solid var(--ui-nav-muted)" }}>
          <div className="flex items-center gap-2">
            <span
              className="block h-1.5 w-1.5 rounded-full flex-shrink-0"
              style={{ background: 'var(--clavex-primary)' }}
            />
            <span style={{ fontSize: 12, fontWeight: 600, color: "var(--ui-nav-text)" }} className="truncate">{orgSlug}</span>
          </div>
          <p style={{ fontSize: 10, color: "var(--ui-nav-muted)", marginTop: 2 }}>Active Space</p>
        </div>

        {/* Nav */}
        <nav className="flex-1 p-3 space-y-4 overflow-y-auto">
          {navGroups.map((group) => (
            <div key={group.label}>
              <p style={{
                fontSize: 10, fontWeight: 700, letterSpacing: '1.5px',
                color: "var(--ui-nav-muted)",
                padding: '4px 12px',
                textTransform: 'uppercase',
              }}>{group.label}</p>
              <div className="space-y-0.5 mt-1">
                {group.items.map(({ to, icon: Icon, label, end }) => (
                  <NavLink
                    key={to}
                    to={to}
                    end={end}
                    className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}
                  >
                    <Icon className="h-4 w-4" />
                    {label}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        {/* Footer */}
        <div className="p-4" style={{ borderTop: "0.5px solid var(--ui-nav-muted)" }}>
          {isSuperAdmin && (
            <Button variant="unstyled"
              onClick={() => navigate('/admin/orgs')}
              style={{ color: "var(--ui-nav-muted)", fontSize: 12 }}
              className="flex items-center gap-2 w-full px-2 py-1.5 rounded-lg hover:text-[#9FE1CB] transition-colors mb-3"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              All Spaces
            </Button>
          )}
          <div className="flex items-center gap-3">
            <div
              className="h-8 w-8 rounded-full flex items-center justify-center flex-shrink-0"
              style={{ background: 'var(--clavex-dark-surface)', border: '0.5px solid var(--clavex-primary)' }}
            >
              <span style={{ color: 'var(--clavex-400)', fontSize: 11, fontWeight: 700 }}>
                {email?.[0]?.toUpperCase() ?? 'A'}
              </span>
            </div>
            <div className="flex-1 min-w-0">
              <p style={{ fontSize: 12, fontWeight: 500, color: "var(--ui-nav-text)" }} className="truncate">{email}</p>
              <p style={{ fontSize: 10, color: "var(--ui-nav-muted)" }}>Admin</p>
            </div>
            <Button variant="unstyled"
              onClick={async () => { await doLogout(); navigate('/login') }}
              style={{ color: "var(--ui-nav-muted)", padding: 4, borderRadius: 6 }}
              className="hover:text-red-400 transition-colors"
              title="Sign out"
            >
              <LogOut className="h-4 w-4" />
            </Button>
          </div>
        </div>
      </aside>

      <main className="min-w-0 flex-1 overflow-y-auto">
        <header className="ui-dark-navigation lg:hidden p-4" style={{ background: 'var(--clavex-dark)' }}>
          <div className="flex items-center justify-between gap-4 mb-3">
            <ClavexLogo variant="dark" size={0.55} />
            <Button variant="unstyled"
              type="button"
              aria-label="Sign out"
              className="p-2 rounded-lg text-white focus-visible:outline-2 focus-visible:outline-offset-2"
              onClick={async () => { await doLogout(); navigate('/login') }}
            >
              <LogOut className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>

          <Select label={<>Navigate in {orgSlug}</>}
            id="tenant-mobile-navigation"
            className="w-full min-w-0 rounded-lg p-2 text-sm bg-white text-slate-900"
            value={navGroups.flatMap(group => group.items).find(item => item.to === pathname || (item.to.endsWith('/euroid') && pathname.startsWith(item.to + '/')))?.to ?? ''}
            onChange={event => { if (event.target.value) navigate(event.target.value) }}
          >
            <option value="" disabled>Choose a page</option>
            {isSuperAdmin && <option value="/admin/orgs">All Spaces</option>}
            {navGroups.map(group => (
              <optgroup key={group.label} label={group.label}>
                {group.items.map(item => <option key={item.to} value={item.to}>{item.label}</option>)}
              </optgroup>
            ))}
          </Select>
        </header>
        <div className="max-w-6xl mx-auto p-4 sm:p-8">
          <AdminPageFrame><Outlet /></AdminPageFrame>
        </div>
      </main>
    </div>
  )
}
