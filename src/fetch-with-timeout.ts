export async function fetchWithTimeout<T>(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  readResponse: (response: Response) => Promise<T>,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new DOMException("The operation timed out", "TimeoutError"));
  }, timeoutMs);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    return await readResponse(response);
  } finally {
    // Pending timers prevent Durable Object hibernation. Keep the deadline
    // through body consumption, then release it on both success and failure.
    clearTimeout(timer);
  }
}

// Waiting for a shared token must not abort the refresh another deployment needs.
export async function beforeDeadline<T>(deadline: number, operation: () => Promise<T>): Promise<T> {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new Error("deadline elapsed");
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("deadline elapsed")), remaining);
    });
    return await Promise.race([operation(), timeout]);
  } finally {
    clearTimeout(timer);
  }
}
