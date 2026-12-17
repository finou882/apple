/**
 * Cloudflare Worker: メディア中継プロキシ（全公開HTTPSホスト対応・SSRF対策版）
 *
 * 使い方:
 *   GET https://<your-worker>.workers.dev/?key=<SECRET_KEY>&mode=inline|download&url=<encoded_https_url>
 *
 * 環境変数 (Cloudflare Workers Settings -> Variables and Secrets):
 *   SECRET_KEY : 任意のランダムなシークレット文字列を推奨（未設定時は DEFAULT_SECRET_KEY を使用）
 */

const DEFAULT_SECRET_KEY = 'pig';

/**
 * true  : すべての公開HTTPSドメインを許可（プライベートIP・ローカルホスト等のSSRF対象のみブロック）
 * false : 下の ALLOWED_HOSTS（ワイルドカード対応）に一致するドメインのみ許可
 */
const ALLOW_ALL_PUBLIC_HOSTS = true;

// ALLOW_ALL_PUBLIC_HOSTS = false の場合に使用する許可ホスト一覧（* / ? のワイルドカード対応）
const ALLOWED_HOSTS = [
  'googlevideo.com',
  'ytimg.com',
  'cdninstagram.com',
  'fbcdn.net',
  'fbsbx.com',
  'twimg.com',
  'twitter.com',
  'x.com',
  '*tiktokcdn*',
  'tiktokv.com',
  'byteoversea.com',
  'muscdn.com',
  'vimeocdn.com',
  'akamaized.net',
  'sndcdn.com',
  'redd.it',
  'redditmedia.com',
  'pinimg.com',
  'dmc.nico',
  'nicovideo.jp',
  'bilivideo.com',
  'hdslb.com',
  'iwara.tv',
];

const MAX_REDIRECTS = 5;

/**
 * ブラウザからの直接コール（Worker Direct Caller 等）を許可するための共通CORSヘッダ
 */
function buildCorsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
    'Access-Control-Allow-Headers': 'Range, Content-Type',
    'Access-Control-Expose-Headers': 'Content-Type, Content-Length, Content-Range, Accept-Ranges, Content-Disposition',
  };
}

/**
 * CORSヘッダ付きでテキストレスポンスを返すヘルパー
 */
function textResponse(message, status) {
  return new Response(message, {
    status,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      ...buildCorsHeaders(),
    },
  });
}

/**
 * IPv4アドレスがプライベート・ループバック・予約済み範囲かを判定（SSRF防止）
 */
function isPrivateOrReservedIPv4(hostname) {
  const parts = hostname.split('.');
  if (parts.length !== 4) return false;

  const nums = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
    nums.push(n);
  }

  const [a, b] = nums;
  if (a === 0) return true;                          // 0.0.0.0/8 (This network)
  if (a === 10) return true;                         // 10.0.0.0/8 (Private)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true;                        // 127.0.0.0/8 (Loopback)
  if (a === 169 && b === 254) return true;           // 169.254.0.0/16 (Link-local / Cloud Metadata)
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12 (Private)
  if (a === 192 && b === 0 && nums[2] === 0) return true;   // 192.0.0.0/24
  if (a === 192 && b === 0 && nums[2] === 2) return true;   // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true;           // 192.168.0.0/16 (Private)
  if (a === 198 && (b === 18 || b === 19)) return true;     // 198.18.0.0/15 (Benchmark)
  if (a >= 224) return true;                         // 224.0.0.0/4+ (Multicast / Reserved)

  return false;
}

/**
 * 内部ネットワーク・メタデータ等への不正アクセス（SSRF）を防ぐホスト検証
 */
function isBlockedInternalHost(hostname) {
  const host = (hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host) return true;

  // 単一ラベル（localhost, metadata 等）やローカル専用TLDを拒否
  if (!host.includes('.')) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa')
  ) {
    return true;
  }

  // IPv6 リテラルは内部アドレス回避のため拒否
  if (host.includes(':') || host.startsWith('[')) return true;

  // 10進整数や16進表記によるIP偽装を拒否（例: 0x7f000001, 2130706433）
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(host)) return true;

  // プライベート・予約済みIPv4アドレスを拒否
  if (isPrivateOrReservedIPv4(host)) return true;

  return false;
}

/**
 * ワイルドカード（* / ?）対応の許可ホスト判定
 */
function isMatchedAllowList(hostname) {
  const host = hostname.toLowerCase();
  return ALLOWED_HOSTS.some((pattern) => {
    const p = pattern.toLowerCase().trim();
    if (p === '*') return true;
    if (p.includes('*') || p.includes('?')) {
      const escaped = p
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '.*')
        .replace(/\?/g, '.');
      return new RegExp('^' + escaped + '$', 'i').test(host);
    }
    return host === p || host.endsWith('.' + p);
  });
}

/**
 * 接続先URLの安全性・許可ポリシーを総合チェックする
 */
function validateTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, status: 400, reason: 'Bad Request: invalid url' };
  }

  if (parsed.protocol !== 'https:') {
    return { ok: false, status: 403, reason: 'Forbidden: only https is allowed (' + parsed.protocol + ')' };
  }

  if (parsed.port && parsed.port !== '443') {
    return { ok: false, status: 403, reason: 'Forbidden: non-standard port is not allowed (' + parsed.port + ')' };
  }

  if (isBlockedInternalHost(parsed.hostname)) {
    return { ok: false, status: 403, reason: 'Forbidden: internal or private host is blocked (' + parsed.hostname + ')' };
  }

  if (!ALLOW_ALL_PUBLIC_HOSTS && !isMatchedAllowList(parsed.hostname)) {
    return { ok: false, status: 403, reason: 'Forbidden: host not allowed (' + parsed.hostname + ')' };
  }

  return { ok: true, url: parsed };
}

/**
 * リダイレクト先も毎回SSRF検証しながら安全にfetchする
 */
async function safeFetchWithRedirects(initialUrl, method, headers) {
  let currentUrl = initialUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const res = await fetch(currentUrl.toString(), {
      method,
      headers,
      redirect: 'manual',
    });

    // 3xx リダイレクトの場合は Location を検証してから追跡する
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get('location');
      if (!location) {
        return { ok: false, response: textResponse('Upstream Error: empty redirect location', 502) };
      }

      let nextRaw;
      try {
        nextRaw = new URL(location, currentUrl).toString();
      } catch {
        return { ok: false, response: textResponse('Upstream Error: invalid redirect location', 502) };
      }

      const check = validateTargetUrl(nextRaw);
      if (!check.ok) {
        return { ok: false, response: textResponse('Redirect ' + check.reason, check.status) };
      }

      currentUrl = check.url;
      continue;
    }

    return { ok: true, response: res, finalUrl: currentUrl };
  }

  return { ok: false, response: textResponse('Upstream Error: too many redirects', 502) };
}

/**
 * Content-Type とパスから保存用拡張子を推定する
 */
function guessExtension(contentType, pathname) {
  const ct = (contentType || '').toLowerCase();
  if (ct.includes('video/mp4')) return '.mp4';
  if (ct.includes('video/webm')) return '.webm';
  if (ct.includes('image/jpeg')) return '.jpg';
  if (ct.includes('image/png')) return '.png';
  if (ct.includes('image/webp')) return '.webp';
  if (ct.includes('image/gif')) return '.gif';
  if (ct.includes('audio/mp4')) return '.m4a';
  if (ct.includes('audio/mpeg')) return '.mp3';

  const extMatch = (pathname || '').match(/\.(mp4|webm|jpg|jpeg|png|webp|gif|m4a|mp3)$/i);
  return extMatch ? '.' + extMatch[1].toLowerCase() : '.bin';
}

export default {
  async fetch(request, env) {
    try {
      // CORS プリフライト（Rangeヘッダ送信時の事前OPTIONS）を許可
      if (request.method === 'OPTIONS') {
        return new Response(null, {
          status: 204,
          headers: {
            ...buildCorsHeaders(),
            'Access-Control-Max-Age': '86400',
          },
        });
      }

      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return textResponse('Method Not Allowed', 405);
      }

      const reqUrl = new URL(request.url);
      const key = reqUrl.searchParams.get('key');
      const target = reqUrl.searchParams.get('url');
      const mode = reqUrl.searchParams.get('mode') || 'download';

      const secretKey = (env && env.SECRET_KEY) ? env.SECRET_KEY : DEFAULT_SECRET_KEY;

      if (key !== secretKey) {
        return textResponse('Forbidden: invalid key', 403);
      }

      if (!target) {
        return textResponse('Bad Request: missing url parameter', 400);
      }

      // 対象URLの安全性チェック
      const validation = validateTargetUrl(target);
      if (!validation.ok) {
        return textResponse(validation.reason, validation.status);
      }

      // 上流へのリクエストヘッダを組み立て（Range はそのまま引き継ぐ）
      const upstreamHeaders = new Headers({
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      });
      const range = request.headers.get('Range');
      if (range) {
        upstreamHeaders.set('Range', range);
      }

      // リダイレクト検証付きで上流メディアを取得
      const fetched = await safeFetchWithRedirects(validation.url, request.method, upstreamHeaders);
      if (!fetched.ok) {
        return fetched.response;
      }

      const upstreamRes = fetched.response;
      if (!upstreamRes.ok && upstreamRes.status !== 206) {
        return textResponse(
          'Upstream Error: ' + upstreamRes.status + ' ' + upstreamRes.statusText +
          ' | final=' + fetched.finalUrl.hostname,
          upstreamRes.status
        );
      }

      // 必要なレスポンスヘッダを引き継ぎ
      const resHeaders = new Headers(buildCorsHeaders());
      for (const h of ['content-type', 'content-length', 'content-range', 'accept-ranges']) {
        const val = upstreamRes.headers.get(h);
        if (val) resHeaders.set(h, val);
      }

      const contentType = upstreamRes.headers.get('content-type') || 'application/octet-stream';
      const ext = guessExtension(contentType, fetched.finalUrl.pathname);
      const filename = 'media_' + Date.now() + ext;

      if (mode === 'download') {
        resHeaders.set('Content-Disposition', 'attachment; filename="' + filename + '"');
      }
      resHeaders.set('Cache-Control', 'no-store');

      return new Response(request.method === 'HEAD' ? null : upstreamRes.body, {
        status: upstreamRes.status,
        headers: resHeaders,
      });
    } catch (err) {
      return textResponse('Worker Internal Error: ' + (err && err.message ? err.message : String(err)), 500);
    }
  },
};
