/** JSON request helper: returns the parsed body or throws with the server's message. */
export async function api<T = any>(url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method: body === undefined ? 'GET' : 'POST',
    credentials: 'include',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => null);
  if (res.status === 401 || data?.code === 'PASSWORD_CHANGE_REQUIRED') {
    window.dispatchEvent(new Event('sentinel:session-changed'));
  }
  if (!res.ok) throw new Error(data?.error || `Request failed (${res.status}).`);
  return data as T;
}
