import { useEffect, useState } from 'react'
import { mcp } from '../../services/api'

export interface Team { id: number; name: string; slug: string }

export function useTeams(): Team[] {
  const [teams, setTeams] = useState<Team[]>([])
  useEffect(() => {
    mcp.teams.list().then(r => setTeams(r.data)).catch(() => setTeams([]))
  }, [])
  return teams
}

export function teamName(teams: Team[], id: number | null | undefined, global: string): string {
  if (id == null) return global
  return teams.find(team => team.id === id)?.name ?? `#${id}`
}

export function nullIfEmpty<T extends Record<string, unknown>>(data: T, keys: (keyof T)[]): T {
  const out = { ...data }
  for (const k of keys) {
    if (out[k] === '') (out as Record<string, unknown>)[k as string] = null
  }
  return out
}
