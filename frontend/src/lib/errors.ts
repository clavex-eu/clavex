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

// Match the API contract exactly. Other conflicts require different recovery.
export function isConflict(error: unknown, message: string): boolean {
  return isAxiosError<{message?: string}>(error) && error.response?.status === 409 &&
    error.response.data?.message === message
}

export function destinationError(error: unknown, credential: string, fallback: string): string {
  return isConflict(error, 'destination changed: supply replacement credentials or explicitly clear them where supported')
    ? `Destination changed. Nothing was saved. Verify the destination and enter a new ${credential}, or restore the original destination before saving. Keep the existing credential at its original destination.`
    : fallback
}
