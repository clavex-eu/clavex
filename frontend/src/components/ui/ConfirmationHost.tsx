import { useState, useEffect } from 'react'
import { ConfirmationDialog } from './index'
type Request = { message: string; resolve: (accepted: boolean) => void; previous: Element | null; pathname:string }
let current: Request | null = null
const listeners = new Set<(value: Request | null) => void>()
/** Cancel concurrent requests rather than accidentally confirming a second action. */
export function confirmAction(message: string): Promise<boolean> {
  if (current || listeners.size === 0) return Promise.resolve(false)
  return new Promise(resolve => {current = {message,resolve,previous:document.activeElement,pathname:location.pathname};listeners.forEach(fn=>fn(current))})
}
export function ConfirmationHost() {
  const [request,setRequest]=useState<Request|null>(null)
  useEffect(()=>{listeners.add(setRequest);return ()=>{listeners.delete(setRequest);if(current){current.resolve(false);current=null}}},[])
  function finish(accepted: boolean) {const pending=current;current=null;listeners.forEach(fn=>fn(null));pending?.resolve(accepted && pending.pathname===location.pathname);if(pending?.previous instanceof HTMLElement)requestAnimationFrame(()=>pending.previous instanceof HTMLElement && pending.previous.focus())}
  return <ConfirmationDialog open={!!request} title="Confirm operation" description={request?.message ?? ''} onClose={()=>finish(false)} onConfirm={()=>finish(true)} />
}
