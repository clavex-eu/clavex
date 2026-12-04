import { test } from 'node:test'
import assert from 'node:assert/strict'
import { AxiosError } from 'axios'
import { apiErrorMessage } from '../src/lib/errors.ts'

test('safe error reporting handles normal errors, opaque throws and malformed response bodies', () => {
  assert.equal(apiErrorMessage(new Error('Offline'), 'Fallback'), 'Offline')
  for (const value of [undefined, null, 13, 'opaque', { message: 'unverified' }]) {
    assert.equal(apiErrorMessage(value, 'Fallback'), 'Fallback')
  }
  const error = new AxiosError('Request failed')
  assert.equal(apiErrorMessage(error, 'Fallback'), 'Request failed')
  Object.defineProperty(error, 'response', { value: { data: { message: 'Permission denied' } }, configurable: true })
  assert.equal(apiErrorMessage(error, 'Fallback'), 'Permission denied')
  Object.defineProperty(error, 'response', { value: { data: { message: { secret: 'never stringify arbitrary bodies' } } } })
  assert.equal(apiErrorMessage(error, 'Fallback'), 'Request failed')
})
