import { useEffect, useState } from 'react'

/** The value once it has not changed for a moment, so that not every key typed is a request. */
export default function useDebounced<T>(value: T, delay = 300): T {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), delay)
    return () => clearTimeout(timer)
  }, [value, delay])
  return settled
}
