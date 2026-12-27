import { KeyboardEvent, useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { ChevronDown, LucideIcon, MoreHorizontal } from 'lucide-react'
import { cn } from '../../lib/utils'
import { computePopoverPosition, PopoverPosition } from '../../lib/popover'
import { Button } from './Button'
import { IconButton } from './IconButton'

export interface MenuItem {
  label: string
  icon?: LucideIcon
  onSelect: () => void
  disabled?: boolean
  danger?: boolean
  /** Draw a divider above this item. */
  separated?: boolean
}

export interface MenuProps {
  items: MenuItem[]
  'aria-label': string
  /** Text on the button, for a menu that is a main action of the page. */
  label?: string
  className?: string
}

/**
 * A "..." button, or one with a label, that opens a list of labelled actions. The list is rendered into the body, so a
 * scrolling table does not cut it off.
 */
export function Menu({ items, 'aria-label': ariaLabel, label, className }: MenuProps) {
  const [open, setOpen] = useState(false)
  const [position, setPosition] = useState<PopoverPosition | null>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const menuId = useId()

  const close = (refocus: boolean) => {
    setOpen(false)
    setPosition(null)
    if (refocus) triggerRef.current?.focus()
  }

  useLayoutEffect(() => {
    if (!open || !triggerRef.current || !menuRef.current) return
    const rect = triggerRef.current.getBoundingClientRect()
    const { offsetWidth, offsetHeight } = menuRef.current
    // Line up the end edges: the button usually sits at the end of a row.
    const anchor = { left: rect.right - offsetWidth, top: rect.top, bottom: rect.bottom } as DOMRect
    setPosition(computePopoverPosition(anchor, offsetWidth, offsetHeight, 4))
  }, [open])

  // Items cannot take focus while the menu is still hidden for measuring.
  useEffect(() => {
    if (position) menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')?.focus({ preventScroll: true })
  }, [position])

  useEffect(() => {
    if (!open) return
    const dismiss = () => {
      setOpen(false)
      setPosition(null)
    }
    // Scroll events can arrive after the scrolling is over, or come from an unrelated panel, so only
    // close once the button has moved away from the menu.
    const openedAt = triggerRef.current?.getBoundingClientRect()
    const onScroll = () => {
      const now = triggerRef.current?.getBoundingClientRect()
      if (!now || !openedAt || Math.abs(now.top - openedAt.top) > 1 || Math.abs(now.left - openedAt.left) > 1) dismiss()
    }
    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as Node
      if (!menuRef.current?.contains(target) && !triggerRef.current?.contains(target)) dismiss()
    }
    document.addEventListener('mousedown', onMouseDown)
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', dismiss)
    return () => {
      document.removeEventListener('mousedown', onMouseDown)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', dismiss)
    }
  }, [open])

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape' || e.key === 'Tab') {
      e.preventDefault()
      close(true)
      return
    }
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return
    e.preventDefault()
    const enabled = [...(menuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? [])]
    if (!enabled.length) return
    const current = enabled.indexOf(document.activeElement as HTMLButtonElement)
    const next = e.key === 'Home' ? 0
      : e.key === 'End' ? enabled.length - 1
        : (current + (e.key === 'ArrowDown' ? 1 : -1) + enabled.length) % enabled.length
    enabled[next].focus()
  }

  const trigger = {
    ref: triggerRef,
    'aria-label': ariaLabel,
    'aria-haspopup': 'menu',
    'aria-expanded': open,
    'aria-controls': open ? menuId : undefined,
    onClick: () => (open ? close(false) : setOpen(true)),
  } as const

  return (
    <>
      {label ? (
        <Button type="button" icon={ChevronDown} iconPosition="right" className={className} {...trigger}>{label}</Button>
      ) : (
        <IconButton icon={MoreHorizontal} size="md" className={cn(open && 'bg-muted text-foreground', className)} {...trigger} />
      )}
      {open && createPortal(
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label={ariaLabel}
          onKeyDown={onKeyDown}
          className="fixed z-50 min-w-44 rounded-lg border border-border bg-card p-1 shadow-lg"
          style={position ?? { left: 0, top: 0, visibility: 'hidden' }}
        >
          {items.map((item) => (
            <div key={item.label} role="none" className={cn(item.separated && 'mt-1 border-t border-border pt-1')}>
              <button
                type="button"
                role="menuitem"
                tabIndex={-1}
                disabled={item.disabled}
                onClick={() => {
                  close(true)
                  item.onSelect()
                }}
                className={cn(
                  'flex w-full items-center gap-2 rounded px-2 py-1.5 text-start text-sm focus:outline-none disabled:cursor-not-allowed disabled:opacity-40',
                  item.danger
                    ? 'text-red-400 enabled:hover:bg-red-500/10 focus:bg-red-500/10'
                    : 'text-foreground enabled:hover:bg-muted focus:bg-muted'
                )}
              >
                {item.icon && <item.icon className="h-4 w-4 shrink-0 opacity-70" />}
                {item.label}
              </button>
            </div>
          ))}
        </div>,
        document.body
      )}
    </>
  )
}
