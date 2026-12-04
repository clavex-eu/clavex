import { useState, useEffect, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { Dialog, DialogPanel, DialogTitle } from '@headlessui/react'
import { Menu, X } from 'lucide-react'
import { ClavexLogo } from '@/components/logo/ClavexLogo'
import { Button } from './index'
export function ResponsiveSidebar({ children }: { children: ReactNode }) {
 const [open,setOpen]=useState(false),{pathname}=useLocation()
 useEffect(()=>setOpen(false),[pathname])
 return <><aside className="ui-sidebar hidden lg:flex">{children}</aside>
  <div className="ui-mobile-sidebar-bar lg:hidden"><ClavexLogo variant="dark" size={.55} /><Button variant="unstyled" aria-label="Open administration navigation" onClick={()=>setOpen(true)}><Menu size={24}/></Button></div>
  <Dialog open={open} onClose={()=>setOpen(false)} className="fixed inset-0 z-50 lg:hidden"><div className="ui-backdrop fixed inset-0" aria-hidden="true"/><DialogPanel className="ui-sidebar fixed inset-y-0 left-0 max-w-[90vw] overflow-y-auto"><DialogTitle className="sr-only">Administration navigation</DialogTitle><Button variant="unstyled" className="self-end p-3" aria-label="Close navigation" onClick={()=>setOpen(false)}><X size={20}/></Button>{children}</DialogPanel></Dialog>
 </>
}
