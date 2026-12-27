import React, { useEffect, useId, useRef } from 'react'
import { X } from 'lucide-react'

interface ModalProps {
  open: boolean
  onClose: () => void
  title: string
  children: React.ReactNode
  showClose?: boolean
  size?: 'md' | 'xl'
}

/** Open dialogs, the one on top last. */
const stack: symbol[] = []

export default function Modal({ open, onClose, title, children, showClose = true, size = 'md' }: ModalProps) {
  const titleId = useId()
  const typed = useRef(false)
  const closeRef = useRef<(() => void) | null>(null)
  closeRef.current = showClose ? onClose : null

  // Escape closes the dialog on top, but never throws away something that was typed or dropped into it.
  useEffect(() => {
    if (!open) return
    const me = Symbol('dialog')
    stack.push(me)
    typed.current = false
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing) return
      if (stack[stack.length - 1] === me && !typed.current) closeRef.current?.()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => {
      stack.splice(stack.indexOf(me), 1)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  if (!open) return null
  const maxWidth = size === 'xl' ? 'max-w-5xl' : 'max-w-3xl'
  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onInput={() => { typed.current = true }}
        onDrop={() => { typed.current = true }}
        className={`bg-card border border-border rounded-xl w-full ${maxWidth} max-h-[90vh] flex flex-col overflow-hidden`}
      >
        {/* Header stays outside the scroll area so content never slides under or over it. */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-border shrink-0 bg-card">
          <h3 id={titleId} className="text-lg font-semibold">{title}</h3>
          {showClose && <button type="button" onClick={onClose} className="p-1 rounded hover:bg-muted"><X className="w-5 h-5" /></button>}
        </div>
        <div className="p-6 overflow-y-auto min-h-0">{children}</div>
      </div>
    </div>
  )
}
