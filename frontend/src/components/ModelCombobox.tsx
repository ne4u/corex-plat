import { useEffect, useMemo, useRef, useState } from 'react'
import { ChevronDown } from 'lucide-react'

interface ModelComboboxProps {
  id?: string
  value: string
  options: string[]
  onChange: (value: string) => void
  placeholder?: string
  className?: string
  inputClassName?: string
}

/**
 * Free-text input with a themed suggestion list (replaces the native
 * <datalist> popup, which can't be styled and ignores the app theme).
 * Opening the list shows every option; typing narrows it down.
 */
export default function ModelCombobox({
  id, value, options, onChange, placeholder, className = '', inputClassName = '',
}: ModelComboboxProps) {
  const [open, setOpen] = useState(false)
  const [filtering, setFiltering] = useState(false)
  const [active, setActive] = useState(-1)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const listRef = useRef<HTMLUListElement | null>(null)

  const visible = useMemo(() => {
    const q = value.trim().toLowerCase()
    if (!filtering || !q) return options
    return options.filter((o) => o.toLowerCase().includes(q))
  }, [options, value, filtering])

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    return () => document.removeEventListener('mousedown', onDown)
  }, [open])

  useEffect(() => {
    if (active < 0) return
    listRef.current?.children[active]?.scrollIntoView({ block: 'nearest' })
  }, [active])

  const openList = () => {
    setFiltering(false)
    setActive(Math.max(0, options.indexOf(value)))
    setOpen(true)
  }

  const select = (v: string) => {
    onChange(v)
    setOpen(false)
    setFiltering(false)
  }

  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      if (!open) return openList()
      setActive((i) => Math.min(visible.length - 1, i + 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (open) setActive((i) => Math.max(0, i - 1))
    } else if (e.key === 'Enter' && open) {
      e.preventDefault()
      if (active >= 0 && visible[active]) select(visible[active])
      else setOpen(false)
    } else if (e.key === 'Escape' && open) {
      e.stopPropagation()
      setOpen(false)
    }
  }

  const hasOptions = options.length > 0

  return (
    <div ref={rootRef} className={`relative ${className}`}>
      <input
        id={id}
        className={`input w-full ${hasOptions ? 'pe-8' : ''} ${inputClassName}`}
        role="combobox"
        aria-expanded={open && hasOptions}
        aria-autocomplete="list"
        autoComplete="off"
        placeholder={placeholder}
        value={value}
        onFocus={() => hasOptions && openList()}
        onClick={() => hasOptions && !open && openList()}
        onChange={(e) => {
          onChange(e.target.value)
          setFiltering(true)
          // Nothing is highlighted while typing, so Enter keeps a custom model
          // instead of swapping in the first suggestion that contains it.
          setActive(-1)
          if (hasOptions) setOpen(true)
        }}
        onKeyDown={onKeyDown}
      />
      {hasOptions && (
        <button
          type="button"
          tabIndex={-1}
          aria-label="Toggle model list"
          className="absolute inset-y-0 end-0 px-2 text-muted-foreground hover:text-secondary-foreground"
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => (open ? setOpen(false) : openList())}
        >
          <ChevronDown className={`h-4 w-4 transition-transform ${open ? 'rotate-180' : ''}`} />
        </button>
      )}
      {open && hasOptions && (
        <ul
          ref={listRef}
          role="listbox"
          className="absolute z-30 mt-1 w-full max-h-60 overflow-y-auto rounded-lg border border-border bg-card py-1 shadow-lg"
        >
          {visible.length === 0 ? (
            <li className="px-3 py-1.5 text-xs text-muted-foreground">—</li>
          ) : (
            visible.map((o, i) => (
              <li
                key={o}
                role="option"
                aria-selected={o === value}
                onMouseDown={(e) => { e.preventDefault(); select(o) }}
                onMouseEnter={() => setActive(i)}
                className={`cursor-pointer px-3 py-1.5 text-xs font-mono truncate ${
                  i === active ? 'bg-muted text-foreground' : 'text-secondary-foreground'
                } ${o === value ? 'font-semibold text-primary' : ''}`}
              >
                {o}
              </li>
            ))
          )}
        </ul>
      )}
    </div>
  )
}
