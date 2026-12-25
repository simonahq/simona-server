const ERROR_MESSAGES: Record<number, string> = {
  400: 'Check the input, manifest and unit configuration.',
  401: 'Sign in again or check your credentials.',
  409: 'The product changed or upload sequence mismatched.',
  413: 'File exceeds 100 MiB or item limit exceeded.',
  415: 'Binary file cannot be opened as UTF-8 text.',
  429: 'Too many requests. Try again later.',
};

export interface ApiClient {
  rawPost(
    op: string,
    body: BodyInit,
    headers?: Record<string, string>,
  ): Promise<Response>;
  request(op: string, data?: Record<string, unknown>): Promise<Response>;
  api<T = Record<string, unknown>>(
    op: string,
    data?: Record<string, unknown>,
  ): Promise<T>;
}

export function createApiClient(
  getToken: () => string,
  getSignal: () => AbortSignal | undefined,
  onUnauthorized: () => void,
): ApiClient {
  async function rawPost(
    op: string,
    body: BodyInit,
    headers: Record<string, string> = {},
  ): Promise<Response> {
    const response = await fetch(`./api/${op}`, {
      method: 'POST',
      headers: {
        ...headers,
        Authorization: `Bearer ${getToken()}`,
      },
      body,
      signal: getSignal(),
    });

    if (response.status === 401) {
      onUnauthorized();
    }

    if (!response.ok) {
      const msg =
        ERROR_MESSAGES[response.status] ??
        `Request failed (${response.status})`;
      throw new Error(msg);
    }

    return response;
  }

  async function request(
    op: string,
    data: Record<string, unknown> = {},
  ): Promise<Response> {
    return rawPost(op, JSON.stringify(data), {
      'Content-Type': 'application/json',
    });
  }

  async function api<T = Record<string, unknown>>(
    op: string,
    data?: Record<string, unknown>,
  ): Promise<T> {
    const response = await request(op, data);
    return (await response.json()) as T;
  }

  return { rawPost, request, api };
}
