export interface ScriptBehavior {
  id: string
  label: string
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical' | string
  evidence: string
}

export interface ScriptAnalysis {
  id: number
  script_id: number
  content_hash: string
  content_source: string | null
  status: 'pending' | 'running' | 'done' | 'error' | string
  category: string | null
  risk_score: number | null
  risk_level: string | null
  behaviors: ScriptBehavior[]
  summary: string | null
  static_score: number | null
  llm_score: number | null
  engine: string | null
  provider: string | null
  model: string | null
  error: string | null
  requested_by: string | null
  created_at: string | null
  completed_at: string | null
  is_current?: boolean
}

export const ANALYSIS_CATEGORIES = [
  'first_party', 'framework', 'analytics', 'advertising', 'tag_manager', 'payment', 'support_chat',
  'consent', 'social', 'ab_testing', 'security', 'fonts_styles', 'unknown', 'suspicious',
] as const

export const RISK_LEVELS = ['low', 'medium', 'high', 'critical'] as const

export const TRUST_LEVELS = ['vendor', 'neutral', 'bad'] as const
export const RULE_SOURCES = ['user', 'builtin', 'ai'] as const

export interface DomainRule {
  id: number
  pattern: string
  source: (typeof RULE_SOURCES)[number]
  category: string
  trust: (typeof TRUST_LEVELS)[number]
  enabled: boolean
  note: string | null
  created_by: string | null
  created_at: string | null
  updated_at: string | null
  matching_scripts: number | null
}

export interface DomainRuleTestResult {
  host: string
  category: string
  vendor: boolean
  rule: { id: number | null; pattern: string; category: string; trust: string; source: string } | null
}

export const EXCLUSION_MATCH_TYPES = ['domain', 'starts_with', 'ends_with', 'contains', 'wildcard', 'exact'] as const
export const EXCLUSION_ACTIONS = ['drop', 'ignore'] as const
export const EXCLUSION_RESOURCE_TYPES = ['script', 'connect', 'img', 'style', 'font', 'frame', 'object', 'other'] as const

export interface Exclusion {
  id: number
  match_type: (typeof EXCLUSION_MATCH_TYPES)[number]
  pattern: string
  resource_type: string | null
  action: (typeof EXCLUSION_ACTIONS)[number]
  enabled: boolean
  note: string | null
  created_by: string | null
  created_at: string | null
  updated_at: string | null
  matching_scripts: number
}

export interface ExclusionPurgeResult {
  dry_run: boolean
  matched: number
  removed: number
  ignored: number
  kept_manual: number
  with_change_alerts: number
  examples: string[]
}
