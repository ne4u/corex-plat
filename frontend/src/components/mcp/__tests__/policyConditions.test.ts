import { describe, expect, it } from 'vitest'
import { isUnfinished, newCondition, readExpression, writeExpression, type Condition } from '../policyConditions'

const one = (condition: Partial<Condition>) => writeExpression([[{ ...newCondition(), ...condition }]])

describe('conditions of policies', () => {
  it.each([
    'mcp.server = "jira"',
    'mcp.tool ~ "^github__(get|list)_" and mcp.identity != "claude-ci"',
    'mcp.server = "a" and mcp.tool = "a__x" or mcp.server = "b"',
    'mcp.tool in ["a__x", "a__y"] or mcp.tool not in ["b__x"]',
    'not mcp.tool contains "delete"',
    'mcp.arg["path"] contains ".."',
    'mcp.arg["count"] > 5 and mcp.arg["force"] = true and mcp.arg["id"] = 12',
    // Not the same with and without quotes.
    'mcp.arg["dry_run"] = "false" and mcp.arg["dry_run"] != false and mcp.arg["id"] = "12" or mcp.arg["dry_run"] = false',
    'mcp.identity = true or mcp.identity = "true"',
    'mcp.arg["id"] in [5, 6] or mcp.arg["id"] in ["5", "6"]',
    'mcp.arg["path"] exists or auth.claim["email"] not exists',
    'ip.src in $network:office or ip.src not in $network:partners.v2',
    'mcp.arg["cmd"] ~ "\\d+ \\\\ \\"x\\""',
    'principal.scopes contains "jira:admin"',
  ])('shows %s and writes the same again', (text) => {
    const read = readExpression(text)
    expect(read).not.toBeNull()
    expect(readExpression(writeExpression(read!))).toEqual(read)
    if (!text.includes('\\')) expect(writeExpression(read!)).toBe(text)
  })

  it.each([
    'mcp.server = "a" and (mcp.tool = "x" or mcp.tool = "y")',
    'not (mcp.server = "a" and mcp.tool = "x")',
    'mcp.server = "a" or true',
    'mcp.arg["x"] = ""',
    'mcp.tool in $pattern:tools',
    'not mcp.arg["count"] > 5',
    'mcp.arg["count"] >= 5',
    // The form would write these in a way that means something else.
    'mcp.arg["count"] contains 5',
    'mcp.arg["count"] > "5"',
    'mcp.arg["id"] in [5, "a"]',
    'mcp.server = "a" and',
  ])('leaves %s to the text', (text) => {
    expect(readExpression(text)).toBeNull()
  })

  it('writes text as text, even if it looks like a number or a list', () => {
    // Without the quotes, the gateway would never find the first, and refuse the second.
    expect(one({ field: 'mcp.arg', key: 'path', operator: 'contains', values: ['5'] })).toBe('mcp.arg["path"] contains "5"')
    expect(one({ field: 'mcp.arg', key: 'cmd', operator: 'contains', values: ['$('] })).toBe('mcp.arg["cmd"] contains "$("')
    // Without them, these would match every identity, and an empty argument.
    expect(one({ field: 'mcp.identity', operator: 'is', values: ['true'] })).toBe('mcp.identity = "true"')
    expect(one({ field: 'mcp.arg', key: 'force', operator: 'is', values: ['false'] })).toBe('mcp.arg["force"] = "false"')
  })

  it('keeps the kind of a value that is changed, if it still is one', () => {
    const [[condition]] = readExpression('mcp.arg["id"] = 12')!
    expect(one({ ...condition, values: ['13'] })).toBe('mcp.arg["id"] = 13')
    expect(one({ ...condition, values: ['true'] })).toBe('mcp.arg["id"] = "true"')
    expect(one({ ...condition, operator: 'contains' })).toBe('mcp.arg["id"] contains "12"')
  })

  it('starts with a condition about a tool', () => {
    expect(readExpression(' ')).toEqual([[newCondition()]])
    expect(newCondition()).toEqual({ field: 'mcp.tool', key: '', operator: 'is', values: [] })
  })

  it.each([
    one({}),
    one({ field: 'mcp.arg', operator: 'is', values: ['x'] }),
    one({ field: 'mcp.arg', operator: 'exists' }),
    one({ operator: 'oneOf' }),
    one({ operator: 'startsNotWith' }),
    one({ field: 'ip.src', operator: 'notInNetwork' }),
    'mcp.server = and mcp.tool = "x"',
    'mcp.tool = "x" or mcp.server contains or ip.src = "10.0.0.1"',
  ])('knows that %s is not finished', (text) => {
    expect(isUnfinished(text)).toBe(true)
  })

  it.each(['mcp.tool = "x"', 'mcp.arg["q"] contains "a = "', 'mcp.arg["in"] exists', 'mcp.tool in ["x"]', 'mcp.identity = "and"', 'true'])('knows that %s is finished', (text) => {
    expect(isUnfinished(text)).toBe(false)
  })
})
