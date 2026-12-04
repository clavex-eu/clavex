import { isAxiosError } from 'axios'

/** Preserve server error messages only after narrowing their actual runtime shape. */
export function apiErrorMessage(error: unknown, fallback: string): string {
  if (isAxiosError<unknown>(error)) {
    const data = error.response?.data
    if (data && typeof data === 'object' && 'message' in data && typeof data.message === 'string') return data.message
    return error.message || fallback
  }
  return error instanceof Error ? error.message || fallback : fallback
}
