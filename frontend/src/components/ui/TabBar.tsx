import type { HTMLAttributes, KeyboardEvent } from 'react'
import { cn } from '@/lib/cn'
/** Controlled tabs retain their page's existing state and content. */
export function TabBar({children,className,onKeyDown,...props}:HTMLAttributes<HTMLDivElement>) {
 function navigate(event:KeyboardEvent<HTMLDivElement>){
  onKeyDown?.(event);if(event.defaultPrevented||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return
  const tabs=Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role=tab]:not(:disabled)'));const index=tabs.indexOf(event.target as HTMLButtonElement);if(index<0)return
  const next=event.key==='Home'?0:event.key==='End'?tabs.length-1:(index+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length
  event.preventDefault();tabs[next]?.focus();tabs[next]?.click()
 }
 return <div {...props} role="tablist" className={cn('ui-tab-bar',className)} onKeyDown={navigate}>{children}</div>
}
