const DEFAULT_SECRET_KEY = 'pig';

// コード.gs の DOMAIN_CDN_MAP と同期した許可ホスト一覧
const ALLOWED_HOSTS = [
  // YouTube
  'googlevideo.com',
  'ytimg.com',
  // Instagram / Facebook / Threads
  'cdninstagram.com',
  'fbcdn.net',
  'fbsbx.com',
  // X (Twitter)
  'twimg.com',
  'twitter.com',
  'x.com',
  // TikTok
  'tiktokcdn.com',
  'tiktokcdn-us.com',
  'tiktokv.com',
  'byteoversea.com',
  'muscdn.com',
  // Vimeo / SoundCloud / Reddit / Pinterest
  'vimeocdn.com',
  'akamaized.net',
  'sndcdn.com',
  'redd.it',
  'redditmedia.com',
  'pinimg.com',
  // niconico / bilibili
  'dmc.nico',
  'nicovideo.jp',
  'bilivideo.com',
  'hdslb.com',
  'phncdn.com',
  'cdn-xvideos.com'
];

function isAllowedHost(hostname) {
  const host = hostname.toLowerCase();
  return ALLOWED_HOSTS.some((d) => host === d || host.endsWith('.' + d));
}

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

  const extMatch = pathname.match(/\.(mp4|webm|jpg|jpeg|png|webp|gif|m4a|mp3)$/i);
  return extMatch ? '.' + extMatch[1].toLowerCase() : '.bin';
}

export default {
  async fetch(request, env) {
    const reqUrl = new URL(request.url);
    const key = reqUrl.searchParams.get('key');
    const target = reqUrl.searchParams.get('url');
    const mode = reqUrl.searchParams.get('mode') || 'download';

    const secretKey = env.SECRET_KEY || DEFAULT_SECRET_KEY;

    if (key !== secretKey) {
      return new Response('Forbidden: invalid key', { status: 403 });
    }

    if (!target) {
      return new Response('Bad Request: missing url parameter', { status: 400 });
    }

    let targetUrl;
    try {
      targetUrl = new URL(target);
    } catch {
      return new Response('Bad Request: invalid url', { status: 400 });
    }

    if (targetUrl.protocol !== 'https:') {
      return new Response('Forbidden: only https is allowed (' + targetUrl.protocol + ')', { status: 403 });
    }

    if (!isAllowedHost(targetUrl.hostname)) {
      return new Response('Forbidden: host not allowed (' + targetUrl.hostname + ')', { status: 403 });
    }

    const upstreamHeaders = new Headers({
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    });
    const range = request.headers.get('Range');
    if (range) {
      upstreamHeaders.set('Range', range);
    }

    const upstreamRes = await fetch(targetUrl.toString(), {
      method: 'GET',
      headers: upstreamHeaders,
      redirect: 'follow',
    });

    if (!upstreamRes.ok && upstreamRes.status !== 206) {
      return new Response(
        'Upstream Error: ' + upstreamRes.status + ' ' + upstreamRes.statusText,
        { status: upstreamRes.status }
      );
    }

    const resHeaders = new Headers();
    for (const h of ['content-type', 'content-length', 'content-range', 'accept-ranges']) {
      const val = upstreamRes.headers.get(h);
      if (val) resHeaders.set(h, val);
    }

    const contentType = upstreamRes.headers.get('content-type') || 'application/octet-stream';
    const ext = guessExtension(contentType, targetUrl.pathname);
    const filename = 'media_' + Date.now() + ext;

    if (mode === 'download') {
      resHeaders.set('Content-Disposition', 'attachment; filename="' + filename + '"');
    }
    resHeaders.set('Cache-Control', 'no-store');
    resHeaders.set('Access-Control-Allow-Origin', '*');

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  },
};
