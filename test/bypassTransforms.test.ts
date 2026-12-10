import { describe, expect, it } from 'vitest';
import {
  BYPASS_TRANSFORM_ORDER,
  extractRawTargetPath,
  generateBypassVariants,
} from '@core/bypass/transforms';

describe('§8 bypass transforms exact mutation coverage', () => {
  it('extractRawTargetPath and replaceRawPath handle origins, root paths, no-scheme, and leading slashes', () => {
    expect(extractRawTargetPath('http://127.0.0.1//admin/users?a=1#frag')).toBe('//admin/users?a=1#frag');
    expect(extractRawTargetPath('https://api.example.com')).toBe('/');
    expect(extractRawTargetPath('https://api.example.com/v1/items')).toBe('/v1/items');
    expect(extractRawTargetPath('not-a-valid-url')).toBe('/not-a-valid-url');
    expect(extractRawTargetPath('/already/rel')).toBe('/already/rel');

    const rootOrigin = generateBypassVariants(
      { findingId: 'root', method: 'GET', url: 'https://api.example.com', headers: { 'X-B': '2', 'a-x': '1' } },
      40
    );
    expect(rootOrigin.variants.some((v) => v.transformChain[0] === 'trailing_slash' && v.url === 'https://api.example.com//')).toBe(true);
    expect(rootOrigin.variants.every((v) => v.headers['a-x'] === '1' && v.headers['x-b'] === '2')).toBe(true);

    const relGen = generateBypassVariants({ findingId: 'rel', method: 'GET', url: 'rel/path' }, 5);
    expect(relGen.variants.some((v) => v.transformChain[0] === 'trailing_slash' && v.rawPath === '/rel/path/' && v.url === '/rel/path/')).toBe(true);
    expect(relGen.variants.some((v) => v.transformChain[0] === 'path_encoding' && v.rawPath === '//rel/path')).toBe(true);
    expect(relGen.variants.some((v) => v.transformChain[0] === 'path_encoding' && v.rawPath === '/./rel/path')).toBe(true);
    expect(relGen.truncated).toBe(true);
    expect(relGen.totalGenerated).toBeGreaterThan(5);
  });

  it('canonicalizes header ordering and casing deterministically across requestHash & variant IDs', () => {
    const a = generateBypassVariants(
      { findingId: 'canon', method: 'GET', url: 'https://127.0.0.1/api/v1/orders', headers: { 'Z-Last': '2', 'a-first': '1', Skip: undefined as unknown as string } },
      20
    );
    const b = generateBypassVariants(
      { findingId: 'canon', method: 'GET', url: 'https://127.0.0.1/api/v1/orders', headers: { 'A-First': '1', 'z-last': '2' } },
      20
    );
    expect(a.variants.map((v) => v.requestHash)).toEqual(b.variants.map((v) => v.requestHash));
    expect(a.variants.map((v) => v.id)).toEqual(b.variants.map((v) => v.id));
    expect(a.truncated).toBe(false);
    // Exact cap boundary: maxVariants === totalGenerated => truncated must be false
    const exact = generateBypassVariants(
      { findingId: 'canon', method: 'GET', url: 'https://127.0.0.1/api/v1/orders' },
      a.totalGenerated
    );
    expect(exact.truncated).toBe(false);
    expect(exact.variants).toHaveLength(a.totalGenerated);
  });

  it('exercises all transform names, edge inputs, and deduplication against baseHash and duplicate variants', () => {
    expect(BYPASS_TRANSFORM_ORDER).toHaveLength(10);

    const v1 = generateBypassVariants(
      {
        findingId: 'f1',
        method: 'GET',
        url: 'https://127.0.0.1/api/v1/orders/102?foo=bar',
        headers: { 'content-type': 'text/plain' }, // forces alternate_content_type text/plain duplicate against baseHash
      },
      40
    );
    const byTransform = (name: string) => v1.variants.filter((v) => v.transformChain[0] === name);
    expect(byTransform('version_swap').map((v) => v.rawPath)).toContain('/api/v2/orders/102?foo=bar');
    expect(byTransform('version_swap').map((v) => v.rawPath)).toContain('/api/orders/102?foo=bar');
    expect(byTransform('trailing_slash').map((v) => v.rawPath)).toContain('/api/v1/orders/102/?foo=bar');
    // Numeric last segment '102' produces no case variation cleanly; alphabetic segment 'orders' toggles to 'Orders'
    expect(byTransform('case_toggle')).toEqual([]);
    const alphaCase = generateBypassVariants({ findingId: 'ac', method: 'GET', url: 'https://127.0.0.1/api/v1/orders?foo=bar' }, 40);
    expect(alphaCase.variants.some((v) => v.transformChain[0] === 'case_toggle' && v.rawPath === '/api/v1/Orders?foo=bar')).toBe(true);
    expect(byTransform('matrix_param').map((v) => v.rawPath)).toContain('/api/v1/orders/102;karo=1?foo=bar');
    expect(byTransform('path_encoding').map((v) => v.rawPath)).toContain('//api/v1/orders/102?foo=bar');
    expect(byTransform('path_encoding').map((v) => v.rawPath)).toContain('/./api/v1/orders/102?foo=bar');
    expect(byTransform('path_encoding').map((v) => v.rawPath)).toContain('/%61pi/v1/orders/102?foo=bar');
    // text/plain duplicate of base request must be deduplicated cleanly
    expect(byTransform('alternate_content_type').some((v) => v.headers['content-type'] === 'text/plain')).toBe(false);

    // Leading char < 0x10 tests padStart(2, '0')
    const lowChar = generateBypassVariants({ findingId: 'low', method: 'GET', url: 'https://127.0.0.1/%09tab' }, 30);
    expect(lowChar.variants.length).toBeGreaterThan(0);

    // /v1 alone at root drops cleanly to '/'
    const rootVer = generateBypassVariants({ findingId: 'rv', method: 'GET', url: 'https://127.0.0.1/v1' }, 30);
    expect(rootVer.variants.some((v) => v.transformChain[0] === 'version_swap' && v.rawPath === '/')).toBe(true);
    expect(rootVer.variants.some((v) => v.transformChain[0] === 'version_swap' && v.rawPath === '/v2')).toBe(true);

    const v2 = generateBypassVariants({ findingId: 'f2', method: 'GET', url: 'https://127.0.0.1/api/v2/items' }, 40);
    expect(v2.variants.some((v) => v.transformChain[0] === 'version_swap' && v.rawPath === '/api/v1/items')).toBe(true);

    const noVer = generateBypassVariants({ findingId: 'f3', method: 'GET', url: 'https://127.0.0.1/api/orders/102' }, 40);
    expect(noVer.variants.some((v) => v.transformChain[0] === 'version_swap' && v.rawPath === '/api/v2/orders/102')).toBe(true);

    const slashSingle = generateBypassVariants({ findingId: 'f4', method: 'GET', url: 'https://127.0.0.1/a/' }, 40);
    expect(slashSingle.variants.some((v) => v.transformChain[0] === 'trailing_slash' && v.rawPath === '/a')).toBe(true);

    const upperSeg = generateBypassVariants({ findingId: 'f5', method: 'GET', url: 'https://127.0.0.1/Orders' }, 40);
    expect(upperSeg.variants.some((v) => v.transformChain[0] === 'case_toggle' && v.rawPath === '/ORDERS')).toBe(true);

    const singleChar = generateBypassVariants({ findingId: 'f6', method: 'GET', url: 'https://127.0.0.1/z' }, 40);
    expect(singleChar.variants.some((v) => v.transformChain[0] === 'case_toggle' && v.rawPath === '/Z')).toBe(true);
  });

  it('exercises duplicate_key, alternate_content_type, safe_method_swap, graphql_transform, and bulk_sibling edge branches', () => {
    const withQueryJson = generateBypassVariants(
      {
        findingId: 'f-dup',
        method: 'POST',
        url: 'https://127.0.0.1/api/orders/102?id=99&mode=view',
        headers: { 'X-User': 'alice', Authorization: 'Bearer tok' },
        body: JSON.stringify({ id: 99, nested: { a: 1 } }),
      },
      40
    );

    const dupPaths = withQueryJson.variants.filter((v) => v.transformChain[0] === 'duplicate_key').map((v) => v.rawPath);
    expect(dupPaths).toContain('/api/orders/102?id=99&mode=view&id=99_dup');
    expect(dupPaths).toContain('/api/orders/102?id=99_dup&id=99&mode=view');
    expect(dupPaths).toContain('/api/orders/102?id[]=99&id[]=dup');

    const altCt = withQueryJson.variants.filter((v) => v.transformChain[0] === 'alternate_content_type');
    expect(altCt.some((v) => v.headers['content-type'] === 'application/x-www-form-urlencoded' && v.body === 'id=99&nested=%7B%22a%22%3A1%7D')).toBe(true);
    expect(altCt.some((v) => v.headers['content-type'] === 'text/plain' && v.body === '{"id":99,"nested":{"a":1}}')).toBe(true);

    const methodSwaps = withQueryJson.variants.filter((v) => v.transformChain[0] === 'safe_method_swap');
    expect(methodSwaps.some((v) => v.method === 'GET' && v.rawPath === '/api/orders/102?id=99&mode=view')).toBe(true);
    expect(methodSwaps.some((v) => v.headers['x-http-method-override'] === 'GET')).toBe(true);
    expect(methodSwaps.some((v) => v.headers['x-original-url'] === '/admin')).toBe(true);
    expect(methodSwaps.some((v) => v.headers['x-forwarded-for'] === '127.0.0.1')).toBe(true);

    const bulk = withQueryJson.variants.filter((v) => v.transformChain[0] === 'bulk_sibling').map((v) => v.rawPath);
    expect(bulk).toContain('/api/orders?id=99&mode=view');
    expect(bulk).toContain('/api/orders/bulk?id=99&mode=view');

    // Bare '?' query string + key without '='
    const bareQ = generateBypassVariants({ findingId: 'q1', method: 'GET', url: 'https://127.0.0.1/item?' }, 30);
    expect(bareQ.variants.some((v) => v.transformChain[0] === 'duplicate_key' && v.rawPath === '/item?id=1&id=2')).toBe(true);
    const flagQ = generateBypassVariants({ findingId: 'q2', method: 'GET', url: 'https://127.0.0.1/item?flag' }, 30);
    expect(flagQ.variants.some((v) => v.transformChain[0] === 'duplicate_key' && v.rawPath === '/item?flag&flag=1_dup')).toBe(true);

    // GraphQL POST without body, invalid JSON body, and GET without ?query=
    const postGqlNoBody = generateBypassVariants({ findingId: 'g1', method: 'POST', url: 'https://127.0.0.1/graphql' }, 30);
    expect(postGqlNoBody.variants.some((v) => v.transformChain[0] === 'graphql_transform' && v.method === 'GET' && v.rawPath === '/graphql?query=%7B__typename%7D')).toBe(true);
    expect(postGqlNoBody.skipped[0]?.transform).toBe('safe_method_swap');
    expect(postGqlNoBody.skipped[0]?.reason).toContain('non-idempotent POST');

    const postGqlBadJson = generateBypassVariants({ findingId: 'g2', method: 'POST', url: 'https://127.0.0.1/graphql', body: '{not-json' }, 30);
    expect(postGqlBadJson.variants.some((v) => v.transformChain[0] === 'graphql_transform' && v.rawPath === '/graphql?query=%7B__typename%7D')).toBe(true);

    const getGqlNoParam = generateBypassVariants({ findingId: 'g3', method: 'GET', url: 'https://127.0.0.1/graphql', headers: { Authorization: 'Bearer x' } }, 30);
    const gqlPostFallback = getGqlNoParam.variants.find((v) => v.transformChain[0] === 'graphql_transform');
    expect(gqlPostFallback?.method).toBe('POST');
    expect(gqlPostFallback?.body).toBe('{"query":"{__typename}"}');
    expect(gqlPostFallback?.headers['content-type']).toBe('application/json');
    expect(gqlPostFallback?.headers['authorization']).toBeUndefined();

    // GET swap checks both HEAD and safe headers + non-JSON array body fallback
    const plainPost = generateBypassVariants({ findingId: 'f-raw', method: 'POST', url: 'https://127.0.0.1/items', body: '[1,2,3]', allowNonIdempotentMethodSwap: true }, 40);
    expect(plainPost.variants.some((v) => v.headers['content-type'] === 'application/x-www-form-urlencoded' && v.body === '[1,2,3]')).toBe(true);
    expect(plainPost.variants.some((v) => v.rawPath === '/items?id=1&id=2')).toBe(true);
    expect(plainPost.variants.some((v) => v.rawPath === '/items?id=2&id=1')).toBe(true);
    expect(plainPost.variants.some((v) => v.rawPath === '/items?id[]=1&id[]=2')).toBe(true);
    const getHead = generateBypassVariants({ findingId: 'gh', method: 'GET', url: 'https://127.0.0.1/items' }, 40);
    expect(getHead.variants.some((v) => v.transformChain[0] === 'safe_method_swap' && v.method === 'HEAD')).toBe(true);
  });
});
