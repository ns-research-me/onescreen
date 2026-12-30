export interface MockRes {
  statusCode: number
  headers: Record<string, string>
  body: any
  bodyText: string
  setHeader(key: string, value: unknown): void
  status(code: number): MockRes
  json(body: unknown): MockRes
  end(): MockRes
}

export function makeRes(): MockRes {
  const res: MockRes = {
    statusCode: 0,
    headers: {},
    body: undefined,
    bodyText: '',
    setHeader(key: string, value: unknown) {
      res.headers[key.toLowerCase()] = String(value)
    },
    status(code: number) {
      res.statusCode = code
      return res
    },
    json(body: unknown) {
      res.body = body
      res.bodyText = JSON.stringify(body)
      return res
    },
    end() {
      return res
    },
  }
  return res
}

export function makeReq(
  url: string,
  options: { method?: string; headers?: Record<string, string> } = {},
): { method: string; url: string; headers: Record<string, string> } {
  return { method: options.method ?? 'GET', url, headers: { ...(options.headers ?? {}) } }
}

export function upstreamEdge(overrides: Record<string, any> = {}, content: Record<string, any> = {}, offers?: any[]) {
  return {
    node: {
      id: 'tm123',
      objectType: 'MOVIE',
      content: {
        title: 'Test Title',
        originalReleaseYear: 2020,
        shortDescription: 'A description',
        posterUrl: '/poster/123/{profile}/.{format}',
        scoring: { imdbScore: 7.5 },
        ...content,
      },
      offers: offers ?? [
        {
          monetizationType: 'FLATRATE',
          standardWebURL: 'https://www.netflix.com/title/1',
          package: { packageId: 1, clearName: 'Netflix', shortName: 'NFLX' },
        },
      ],
      ...overrides,
    },
  }
}

export function okGraphQL(edges: any[]): Response {
  return new Response(JSON.stringify({ data: { popularTitles: { edges } } }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  })
}
