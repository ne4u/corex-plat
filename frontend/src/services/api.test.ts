/// <reference types="vitest/globals" />
import { AxiosError } from 'axios'
import { getErrorDetail } from './api'

describe('getErrorDetail', () => {
  it('formats FastAPI/Pydantic validation detail arrays', () => {
    const err = new AxiosError('Request failed')
    err.response = {
      data: {
        detail: [
          { loc: ['body', 'ciphers'], msg: 'Value error, TLS_* names are unsupported', type: 'value_error' },
          { loc: ['body', 'name'], msg: 'Field required', type: 'missing' },
        ],
      },
    } as any

    expect(getErrorDetail(err, 'fallback')).toBe('TLS_* names are unsupported; Field required')
  })

  it('keeps string detail responses unchanged', () => {
    const err = new AxiosError('Request failed')
    err.response = { data: { detail: 'cipher suite not found' } } as any

    expect(getErrorDetail(err, 'fallback')).toBe('cipher suite not found')
  })
})
