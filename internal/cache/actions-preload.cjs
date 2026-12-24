// The official runner injects cache endpoints after job hooks. Observe only the
// authorized CacheService responses that carry signed archive URLs: download
// lookups and, when the host stores uploads, cache creation. Metadata and all
// other HTTPS traffic remain untouched. No runtime token enters Bivouac.
'use strict';
const fs = require('node:fs');
const https = require('node:https');
let config;
try { config = JSON.parse(fs.readFileSync(process.env.BIVOUAC_CACHE_CONFIG, 'utf8')); }
catch { return; }
const endpoint = new URL(config.url);
const original = https.request;
const servicePath = '/twirp/github.actions.results.api.v1.CacheService/';
// Relayed upload IDs and their signed Azure URLs. Once a relay fails, the
// storage SDK's retries for that upload go straight to Azure.
// Every rewritten URL retains its public source for SDK retries, including
// responses cut off mid-body. At capacity, leave new URLs public instead of
// evicting a mapping that an in-flight reader could still need.
const relays = new Map(), downloads = new Map();
const maxMappings = 4096;
function remember(map, prefix, source, url) {
  let local;
  try { local = new URL(url); } catch { return false; }
  if (local.origin !== endpoint.origin || !local.pathname.startsWith(prefix) ||
      (!map.has(local.pathname) && map.size >= maxMappings)) return false;
  map.set(local.pathname, {source, direct: false});
  return true;
}

// A claim waits for the host's answer for the host-issued bound, which exceeds
// the host's own upstream check. The guest alone knows which restores went to
// GitHub, so it reports each fallback once: a claim without a usable answer, or
// a download whose local reads failed. The host only logs its side.
const claimTimeout = Number.isInteger(config.claim_timeout_ms) && config.claim_timeout_ms > 0 ? config.claim_timeout_ms : 10000;
// Reports are best effort: an absolute bound, and they never keep Node alive.
function report(kind, reason, detail) {
  const body = JSON.stringify({kind, reason, ...detail});
  const request = original.call(https, new URL('/fallback', endpoint), {
    method: 'POST', ca: config.ca, agent: false,
    headers: {'Authorization': `Bearer ${config.token}`, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body)}
  }, response => response.resume());
  const timer = setTimeout(() => request.destroy(), 2000);
  timer.unref();
  request.on('socket', socket => socket.unref());
  request.on('close', () => clearTimeout(timer));
  request.on('error', () => {});
  request.end(body);
}
// How far a local request got and why it ended, in the fixed values the host
// accepts. Error text can name URLs and paths, so it never leaves this process.
const codes = new Set(['ECONNREFUSED', 'ECONNRESET', 'EPIPE', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL', 'EMFILE']);
function track(request) {
  const started = Date.now();
  let stage = 'connect';
  request.prependOnceListener('socket', socket => {
    if (request.reusedSocket) { stage = 'request'; return; }
    if (!socket.connecting) stage = 'tls';
    socket.once('connect', () => { stage = 'tls'; });
    socket.once('secureConnect', () => { stage = 'request'; });
  });
  return {
    responded() { stage = 'body'; },
    failure(cause, status) {
      if (cause instanceof Error) {
        const code = String(cause.code);
        cause = codes.has(code) ? code : /^(CERT_|UNABLE_|DEPTH_|SELF_|ERR_TLS_)/.test(code) ? 'certificate' : 'other';
      }
      return {stage, cause, ...(status ? {status} : {}), elapsed_ms: Date.now() - started};
    }
  };
}
const claimKind = path => path === '/lease' ? 'lease' : 'upload';

function claim(path, source) {
  return new Promise(resolve => {
    let settled = false, timer, progress;
    const finish = (url, reason, detail) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (reason) report(claimKind(path), reason, detail);
      resolve(url);
    };
    const body = JSON.stringify({url: source});
    const request = original.call(https, new URL(path, endpoint), {
      method: 'POST', ca: config.ca, agent: false,
      headers: {'Authorization': `Bearer ${config.token}`, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body)}
    }, response => {
      progress.responded();
      let data = '';
      response.on('data', chunk => { if (data.length < 16384) data += chunk; });
      response.on('error', error => finish(source, 'transport', progress.failure(error)));
      response.on('aborted', () => finish(source, 'transport', progress.failure('aborted')));
      response.on('end', () => {
        const unusable = response.statusCode === 200 ? 'response' : 'refused';
        try { const parsed = JSON.parse(data); typeof parsed.url === 'string' && response.statusCode === 200 ? finish(parsed.url) : finish(source, unusable); }
        catch { finish(source, unusable); }
      });
    });
    progress = track(request);
    // One bound for the whole exchange: connect, TLS, the host's upstream
    // check and the answer. An idle-socket timer would restart on each byte.
    timer = setTimeout(() => { finish(source, 'timeout', progress.failure('timeout')); request.destroy(); }, claimTimeout);
    request.on('error', error => finish(source, 'transport', progress.failure(error)));
    request.end(body);
  });
}

// Swap the signed URL in a small successful JSON response for the host's.
function inspect(response, names, path, claimed) {
  if (response.statusCode !== 200) return;
  const emit = response.emit;
  let chunks = [], size = 0, pending = false, closed;
  response.emit = function(event, ...args) {
    if (event === 'data') {
      size += args[0].length;
      if (size > 1024 * 1024) {
        response.emit = emit;
        for (const chunk of chunks) emit.call(response, 'data', chunk);
        return emit.call(response, event, ...args);
      }
      chunks.push(Buffer.from(args[0])); return true;
    }
    if (event === 'end') {
      pending = true;
      const body = Buffer.concat(chunks);
      (async () => {
        let output = body;
        try {
          const parsed = JSON.parse(body.toString('utf8'));
          const field = names.find(name => typeof parsed[name] === 'string' && parsed[name]);
          if (field) {
            const local = await claim(path, parsed[field]);
            if (local !== parsed[field] && claimed && claimed(parsed[field], local) === false) {
              report(claimKind(path), 'unmapped');
            } else if (local !== parsed[field]) {
              parsed[field] = local;
              output = Buffer.from(JSON.stringify(parsed));
            }
          }
        } catch { /* Cache is optional; retain the exact upstream response. */ }
        if (output !== body) delete response.headers['content-length'];
        response.emit = emit;
        emit.call(response, 'data', output);
        emit.call(response, 'end');
        if (closed) emit.call(response, 'close', ...closed);
      })();
      return true;
    }
    if (event === 'close' && pending) { closed = args; return true; }
    return emit.call(response, event, ...args);
  };
}

// Send a relayed upload request to Azure with the same operation. With a proxy
// configured this connects directly: it is only the fallback path.
function toUpstream(opts, source) {
  const upstream = new URL(source);
  const query = (opts.path || '').split('?').slice(1).join('?');
  opts.protocol = 'https:';
  opts.hostname = opts.host = upstream.hostname;
  opts.port = upstream.port || 443;
  opts.path = upstream.pathname + upstream.search + (query ? '&' + query : '');
  delete opts.ca;
  delete opts.servername;
  delete opts.auth;
  const privateHeaders = new Set(['host', 'authorization', 'proxy-authorization']);
  if (Array.isArray(opts.headers)) {
    const pairs = [];
    for (let i = 0; i + 1 < opts.headers.length; i += 2) {
      if (!privateHeaders.has(String(opts.headers[i]).toLowerCase())) pairs.push(opts.headers[i], opts.headers[i + 1]);
    }
    opts.headers = pairs;
  } else {
    opts.headers = {...opts.headers};
    for (const name of Object.keys(opts.headers)) if (privateHeaders.has(name.toLowerCase())) delete opts.headers[name];
  }
}

https.request = function(input, options, callback) {
  let opts;
  if (typeof input === 'string' || input instanceof URL) {
    const u = new URL(input);
    opts = {protocol: u.protocol, hostname: u.hostname, port: u.port, path: u.pathname + u.search, ...(typeof options === 'object' ? options : {})};
  } else { opts = {...input}; }
  const cb = typeof options === 'function' ? options : callback;
  const host = opts.hostname || opts.host || '';
  const local = host === endpoint.hostname && String(opts.port || 443) === endpoint.port;
  if (local) opts.ca = config.ca;
  const path = (opts.path || '').split('?')[0];
  const relay = local && relays.get(path);
  const download = local && ['GET', 'HEAD'].includes(String(opts.method || 'GET').toUpperCase()) && downloads.get(path);
  const mapping = relay || download;
  if (mapping && mapping.direct) toUpstream(opts, mapping.source);
  // Report a download's fallback once, when its first direct request starts.
  if (download && download.direct && !download.reported) {
    download.reported = true;
    report('lease', 'read', {lease: path.slice('/object/'.length), ...download.failure});
  }
  const relayed = relay && !relay.direct;
  const cached = download && !download.direct;
  // The official action can log the relay ID in debug output, so the host also
  // requires this guest's token, which only the bootstrap settings hold.
  if (relayed) {
    const auth = `Bearer ${config.token}`;
    if (Array.isArray(opts.headers)) { // Node's raw [name, value, ...] form.
      const pairs = [];
      for (let i = 0; i + 1 < opts.headers.length; i += 2) {
        if (String(opts.headers[i]).toLowerCase() !== 'authorization') pairs.push(opts.headers[i], opts.headers[i + 1]);
      }
      opts.headers = [...pairs, 'Authorization', auth];
    } else {
      opts.headers = {...opts.headers};
      for (const name of Object.keys(opts.headers)) if (name.toLowerCase() === 'authorization') delete opts.headers[name];
      opts.headers.Authorization = auth;
    }
  }
  const cacheService = host.endsWith('.actions.githubusercontent.com');
  const cacheLookup = cacheService && path === servicePath + 'GetCacheEntryDownloadURL';
  const cacheCreate = cacheService && config.store_uploads === true && path === servicePath + 'CreateCacheEntry';
  let progress;
  // The first failure is the cause; the events after it only follow from it.
  const failed = (cause, status) => {
    mapping.direct = true;
    if (!mapping.failure) mapping.failure = progress.failure(cause, status);
  };
  const observe = response => {
    if (progress) progress.responded();
    if (cacheLookup) inspect(response, ['signed_download_url', 'signedDownloadUrl'], '/lease', (source, url) => remember(downloads, '/object/', source, url));
    if (cacheCreate) inspect(response, ['signed_upload_url', 'signedUploadUrl'], '/upload', (source, url) => remember(relays, '/upload/', source, url));
    if (relayed && response.statusCode === 503 && response.headers['x-bivouac-relay'] === 'unavailable') relay.direct = true;
    if (cached) {
      response.prependOnceListener('error', failed);
      response.prependOnceListener('aborted', () => failed('aborted'));
      response.prependOnceListener('close', () => { if (!response.complete) failed('closed'); });
      if (response.statusCode >= 400) {
        failed('status', response.statusCode);
        // A private lease rejection must remain retryable by the storage SDK.
        // The retry receives the public source's own status and normal trust.
        response.statusCode = 503;
      }
    }
  };
  const request = original.call(https, opts, cb ? response => { observe(response); cb(response); } : undefined);
  if (!cb && (cacheLookup || cacheCreate || relayed || cached)) request.prependOnceListener('response', observe);
  if (relayed || cached) {
    progress = track(request);
    request.prependListener('error', error => failed(error));
  }
  return request;
};
