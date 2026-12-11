// Apna AI — सुरक्षित AI प्रॉक्सी (Cloudflare Worker): Gemini + OpenAI
//
// असली API Keys सिर्फ़ Cloudflare Secrets में रहती हैं। ऐप सिर्फ़ APP_TOKEN भेजती है।
//
// ऐप में Base URL:
//   Gemini : https://<आपका-worker>.workers.dev/gemini/v1
//   OpenAI : https://<आपका-worker>.workers.dev/openai/v1
//
// Secrets  : APP_TOKEN (कम से कम 24 अक्षर), GEMINI_API_KEY, OPENAI_API_KEY, TAVILY_API_KEY (इंटरनेट खोज),
//            POLLINATIONS_API_KEY (चित्र), GROQ_API_KEY (Groq चैट)
//            (जिस प्रोवाइडर का इस्तेमाल नहीं करना, उसकी key न बनाएँ; वह रास्ता बंद रहेगा)
// Variables: ALLOWED_ORIGIN (ज़रूरी), और वैकल्पिक: ALLOWED_MODELS, MAX_BODY_BYTES,
//            MAX_OUTPUT_TOKENS, RATE_LIMIT_PER_MIN, PREAUTH_LIMIT_PER_MIN, UPSTREAM_TIMEOUT_MS
// वैकल्पिक Binding: RATE_LIMITER (wrangler.toml देखें)

const PROVIDERS = {
  gemini: {
    base: 'https://generativelanguage.googleapis.com/v1beta/openai',
    keyVar: 'GEMINI_API_KEY',
    chatModel: /^gemini-[A-Za-z0-9._-]{1,80}$/,
    imageModel: /^imagen-[A-Za-z0-9._-]{1,80}$/,
  },
  // Pollinations: OpenAI-जैसा API (चित्र बनाने के लिए); चाबी सिर्फ़ Cloudflare Secret POLLINATIONS_API_KEY में
  pollinations: {
    base: 'https://gen.pollinations.ai/v1',
    keyVar: 'POLLINATIONS_API_KEY',
    chatModel: /^[A-Za-z0-9][A-Za-z0-9._\/-]{1,100}$/,
    imageModel: /^[A-Za-z0-9][A-Za-z0-9._\/-]{1,100}$/,
  },
  // Groq: OpenAI-जैसा API (तेज़ चैट); चाबी सिर्फ़ Cloudflare Secret GROQ_API_KEY में
  groq: {
    base: 'https://api.groq.com/openai/v1',
    keyVar: 'GROQ_API_KEY',
    chatModel: /^[A-Za-z0-9][A-Za-z0-9._\/-]{1,100}$/,
    imageModel: /^(?!)/,
  },
  // Cerebras: OpenAI-जैसा API (बहुत तेज़ चैट); चाबी सिर्फ़ Cloudflare Secret CEREBRAS_API_KEY में
  cerebras: {
    base: 'https://api.cerebras.ai/v1',
    keyVar: 'CEREBRAS_API_KEY',
    chatModel: /^[A-Za-z0-9][A-Za-z0-9._\/-]{1,100}$/,
    imageModel: /^(?!)/,
  },
  // OpenRouter: OpenAI-जैसा API (कई मुफ़्त ":free" मॉडल); चाबी सिर्फ़ Cloudflare Secret OPENROUTER_API_KEY में
  openrouter: {
    base: 'https://openrouter.ai/api/v1',
    keyVar: 'OPENROUTER_API_KEY',
    chatModel: /^[A-Za-z0-9][A-Za-z0-9._:\/-]{1,120}$/,
    imageModel: /^(?!)/,
  },
  openai: {
    base: 'https://api.openai.com/v1',
    keyVar: 'OPENAI_API_KEY',
    chatModel: /^(gpt-|chatgpt-|o[0-9])[A-Za-z0-9._-]{0,80}$/,
    imageModel: /^(gpt-image-|dall-e-)[A-Za-z0-9._-]{1,80}$/,
  },
};

const ROUTE = /^\/(gemini|openai|pollinations|groq|cerebras|openrouter)\/v1\/(chat\/completions|images\/generations)\/?$/;

// request body में से सिर्फ़ ये फ़ील्ड आगे जाएँगे (tools, फ़ाइल, आदि नहीं)
const CHAT_FIELDS = ['model', 'messages', 'stream', 'temperature', 'top_p', 'max_tokens',
  'max_completion_tokens', 'stop', 'response_format', 'presence_penalty', 'frequency_penalty', 'seed'];
const IMAGE_FIELDS = ['model', 'prompt', 'size', 'response_format', 'quality'];
const IMAGE_SIZES = new Set(['256x256', '512x512', '1024x1024', '1024x1280', '1024x1536',
  '1536x1024', '1792x1024', '1024x1792', 'auto']);

const DEFAULTS = {
  MAX_BODY_BYTES: 1000000,       // 1 MB
  MAX_OUTPUT_TOKENS: 4096,
  RATE_LIMIT_PER_MIN: 20,        // प्रमाणित अनुरोध, प्रति प्रोवाइडर
  PREAUTH_LIMIT_PER_MIN: 60,     // प्रमाणीकरण से पहले, प्रति IP (brute-force रोकने के लिए)
  UPSTREAM_TIMEOUT_MS: 60000,    // upstream से जवाब की शुरुआत तक
};

// ---------- छोटे सहायक ----------
function num(env, name) {
  const v = Number(env[name]);
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : DEFAULTS[name];
}

function parseOrigins(env) {
  const out = [];
  for (const raw of String(env.ALLOWED_ORIGIN || '').split(',')) {
    const s = raw.trim();
    if (!s) continue;
    try {
      const u = new URL(s);
      // सिर्फ़ शुद्ध origin स्वीकार: कोई path/query/fragment/wildcard नहीं
      if ((u.protocol === 'https:' || u.protocol === 'http:') && u.origin === s.replace(/\/$/, '') && !s.includes('*')) {
        out.push(u.origin);
      }
    } catch (_) { /* अमान्य प्रविष्टि छोड़ दी जाती है */ }
  }
  return out;
}

function baseHeaders() {
  return {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  };
}

function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Expose-Headers': 'Retry-After',
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
  };
}

function errorResponse(status, code, message, extra) {
  return new Response(JSON.stringify({ error: { message, type: 'proxy_error', code } }), {
    status,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, baseHeaders(), extra || {}),
  });
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}

// दोनों का hash लेकर constant-time तुलना (लंबाई का भी पता नहीं चलता)
async function tokenMatches(given, expected) {
  const [a, b] = await Promise.all([sha256(given), sha256(expected)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// per-isolate fallback limiter (Cloudflare Rate Limiting binding न हो तब भी काम करे)
const memHits = new Map();
function memLimit(key, limit, windowMs) {
  const now = Date.now();
  if (memHits.size > 2000) {
    for (const [k, v] of memHits) if (v.reset <= now) memHits.delete(k);
    if (memHits.size > 2000) memHits.clear();
  }
  let e = memHits.get(key);
  if (!e || e.reset <= now) { e = { n: 0, reset: now + windowMs }; memHits.set(key, e); }
  e.n++;
  return { ok: e.n <= limit, retryAfter: Math.max(1, Math.ceil((e.reset - now) / 1000)) };
}

// body को सीमा के साथ पढ़ो; Content-Length झूठ बोले तब भी स्ट्रीम गिनकर रोक देता है
async function readLimited(req, max) {
  const cl = req.headers.get('Content-Length');
  if (cl && Number(cl) > max) return null;
  if (!req.body) return '';
  const reader = req.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) { try { await reader.cancel(); } catch (_) {} return null; }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { all.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(all);
}

function pick(obj, fields) {
  const o = {};
  for (const f of fields) if (obj[f] !== undefined) o[f] = obj[f];
  return o;
}

// Upstream के संदेश से key जैसे हिस्से हटाओ; सीमित लंबाई
function safeMessage(text) {
  let msg = '';
  try {
    const j = JSON.parse(text);
    const e = Array.isArray(j) ? j[0] : j;
    msg = (e && e.error && e.error.message) || (e && e.message) || '';
  } catch (_) { /* JSON नहीं */ }
  if (typeof msg !== 'string') msg = '';
  return msg
    .replace(/sk-[A-Za-z0-9_\-*.]{6,}/g, '[hidden]')
    .replace(/AIza[0-9A-Za-z_\-]{10,}/g, '[hidden]')
    .replace(/Bearer\s+\S+/gi, 'Bearer [hidden]')
    .replace(/[\u0000-\u001f]/g, ' ')
    .slice(0, 200);
}

async function mapUpstreamError(up) {
  let text = '';
  try { text = (await up.text()).slice(0, 4000); } catch (_) {}
  const s = up.status;
  if (s === 401 || s === 403) {
    // सर्वर की key की समस्या; उपयोगकर्ता को सिर्फ़ यह बताओ, कोई विवरण नहीं
    return errorResponse(502, 'upstream_auth', 'AI सेवा ने सर्वर की API key स्वीकार नहीं की। Cloudflare Secret जाँचें।');
  }
  if (s === 404) {
    return errorResponse(404, 'model_not_found', 'मॉडल नहीं मिला। मॉडल का नाम जाँचें।' + (safeMessage(text) ? ' (' + safeMessage(text) + ')' : ''));
  }
  if (s === 400 || s === 422) {
    return errorResponse(400, 'bad_request', 'AI सेवा ने अनुरोध अस्वीकार किया।' + (safeMessage(text) ? ' (' + safeMessage(text) + ')' : ''));
  }
  if (s === 429) {
    const ra = up.headers.get('Retry-After');
    return errorResponse(429, 'upstream_rate_limited', 'AI सेवा की सीमा/कोटा पूरा हो गया। थोड़ी देर बाद कोशिश करें।',
      ra && /^\d{1,5}$/.test(ra) ? { 'Retry-After': ra } : {});
  }
  return errorResponse(502, 'upstream_error', 'AI सेवा से जवाब नहीं मिला (' + s + ')। बाद में कोशिश करें।');
}

// ---------- इंटरनेट खोज: Gemini Interactions API + google_search ----------
async function doSearch(body, upstreamKey, cors) {
  if (!Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > 200) {
    return errorResponse(400, 'invalid_messages', 'messages सूची गलत है।', cors);
  }
  let sys = '';
  const turns = [];
  for (const msg of body.messages.slice(-9)) {
    if (!msg || typeof msg !== 'object' || typeof msg.role !== 'string') return errorResponse(400, 'invalid_messages', 'messages सूची गलत है।', cors);
    const c = typeof msg.content === 'string' ? msg.content
      : Array.isArray(msg.content) ? msg.content.filter(x => x && x.type === 'text' && typeof x.text === 'string').map(x => x.text).join('\n') : '';
    if (msg.role === 'system') sys = c.slice(0, 4000);
    else turns.push((msg.role === 'assistant' ? 'AI: ' : 'उपयोगकर्ता: ') + c.slice(0, 8000));
  }
  const input = (sys ? sys + '\n\n' : '') + 'अब तक की बातचीत:\n' + turns.join('\n\n')
    + '\n\nउपयोगकर्ता के आख़िरी सवाल का जवाब इंटरनेट पर खोजकर दो। उसी भाषा में जवाब दो जिसमें सवाल पूछा गया है।';

  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 55000);
  let up;
  try {
    up = await fetch('https://generativelanguage.googleapis.com/v1beta/interactions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': upstreamKey },
      body: JSON.stringify({ model: body.model, input, tools: [{ type: 'google_search' }] }),
      signal: ctl.signal,
    });
  } catch (e) {
    clearTimeout(timer);
    const timedOut = e && e.name === 'AbortError';
    return errorResponse(timedOut ? 504 : 502, timedOut ? 'upstream_timeout' : 'upstream_unreachable',
      timedOut ? 'खोज में बहुत समय लगा।' : 'AI सेवा तक पहुँच नहीं हो सकी।', cors);
  }
  clearTimeout(timer);
  if (!up.ok) {
    const er = await mapUpstreamError(up);
    for (const [k, v] of Object.entries(cors)) er.headers.set(k, v);
    return er;
  }
  let j;
  try { j = await up.json(); } catch (_) { return errorResponse(502, 'search_bad_json', 'खोज का जवाब पढ़ा नहीं जा सका।', cors); }

  // जवाब से text, स्रोत और खोजे गए वाक्य निकालो (रूप अलग-अलग हो सकता है, इसलिए सावधानी से)
  let text = '';
  const srcs = new Map();
  const queries = [];
  const steps = Array.isArray(j.steps) ? j.steps : [];
  for (const st of steps) {
    if (!st || typeof st !== 'object') continue;
    if (st.type === 'model_output') {
      const blocks = Array.isArray(st.content) ? st.content : (typeof st.content === 'string' ? [{ type: 'text', text: st.content }] : []);
      for (const c of blocks) {
        if (c && c.type === 'text' && typeof c.text === 'string') {
          text += c.text;
          for (const a of (Array.isArray(c.annotations) ? c.annotations : [])) {
            if (a && a.type === 'url_citation' && typeof a.url === 'string' && /^https?:\/\//.test(a.url)) srcs.set(a.url, String(a.title || a.url).slice(0, 120));
          }
        }
      }
    } else if (st.type === 'google_search_call' && st.arguments && Array.isArray(st.arguments.queries)) {
      for (const q of st.arguments.queries) if (typeof q === 'string') queries.push(q.slice(0, 120));
    }
  }
  if (!text && typeof j.output_text === 'string') text = j.output_text;
  if (!text.trim()) {
    return errorResponse(502, 'search_empty', 'खोज से जवाब नहीं मिला। (जवाब के हिस्से: ' + Object.keys(j).join(',').slice(0, 120) + ')', cors);
  }
  const sources = Array.from(srcs, ([url, title]) => ({ url, title })).slice(0, 8);
  return new Response(JSON.stringify({ text, sources, queries: queries.slice(0, 5) }), {
    status: 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, cors, baseHeaders()),
  });
}

// ---------- इंटरनेट खोज: Tavily + Wikipedia (दोनों की चाबी/पहुँच सिर्फ़ यहीं) ----------
const WEB_TIMEOUT_MS = 12000;
async function fetchJSON(u, init) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), WEB_TIMEOUT_MS);
  try {
    const r = await fetch(u, Object.assign({ signal: ac.signal }, init));
    if (!r.ok) { const e = new Error('http'); e.status = r.status; throw e; }
    return await r.json();
  } finally { clearTimeout(t); }
}
function webErr(e) {
  if (e && e.name === 'AbortError') return 'timeout';
  const s = e && e.status;
  if (s === 401 || s === 403) return 'bad_key';
  if (s === 429 || s === 432 || s === 433) return 'quota';
  return s ? 'http_' + s : 'network';
}
const BAD_DOMAINS = ['youtube.com', 'play.google.com', 'facebook.com', 'instagram.com', 'tiktok.com', 'pinterest.com', 'apps.apple.com'];
async function tavCall(reqBody, key) {
  reqBody.include_answer = 'basic';
  reqBody.exclude_domains = BAD_DOMAINS;
  const j = await fetchJSON('https://api.tavily.com/search', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key },
    body: JSON.stringify(reqBody),
  });
  const rs = (Array.isArray(j.results) ? j.results : [])
    .filter(x => x && typeof x.url === 'string' && /^https?:\/\//.test(x.url) && x.url.length <= 400 && !/base64|data%3A|javascript:/i.test(x.url));
  return { rs, answer: typeof j.answer === 'string' ? j.answer : '' };
}
async function searchTavily(q, topic, key, sc) {
  const news = sc || topic === 'news';
  const main = sc
    ? { query: q + ' live score scorecard', max_results: 7, search_depth: 'advanced', chunks_per_source: 3, topic: 'news', time_range: 'week' }
    : { query: q, max_results: 6, search_depth: news ? 'advanced' : 'basic', topic, ...(news ? { time_range: 'month' } : {}) };
  const jobs = [tavCall(main, key)];
  /* स्कोर: दूसरी खोज "नतीजा/हाइलाइट्स" के लिए — ताकि दोनों टीमों की पारी और अंतिम नतीजा मिले */
  if (sc) jobs.push(tavCall({ query: q + ' result highlights won by both innings', max_results: 5, search_depth: 'basic', topic: 'news', time_range: 'day' }, key).catch(() => ({ rs: [], answer: '' })));
  const got = await Promise.all(jobs);
  const seen = new Set();
  let rs = [];
  for (const g of got) for (const x of g.rs) if (!seen.has(x.url)) { seen.add(x.url); rs.push(x); }
  if (news) rs = rs.sort((x, y) => (Date.parse(y.published_date || '') || 0) - (Date.parse(x.published_date || '') || 0) || (y.score || 0) - (x.score || 0));
  rs = rs.slice(0, sc ? 9 : 6);
  const out = rs.map(x => {
    const d = x.published_date ? '[' + String(x.published_date).slice(0, 16) + '] ' : '';
    return { source: 'tavily', title: String(x.title || x.url).slice(0, 160), url: x.url, snippet: (d + String(x.content || '')).slice(0, sc ? 2200 : 1200) };
  });
  const ans = got.map(g => g.answer).filter(x => x.length > 20)[0];
  if (out.length && ans) out[0].snippet = ('खोज का सार: ' + ans.slice(0, 500) + '\n' + out[0].snippet).slice(0, sc ? 2800 : 1700);
  return out;
}
const WIKI_FILLER = /(क्या|कौन|कब|कहाँ|कहां|कैसे|किसने|कितना|कितनी|है|हैं|था|थी|थे|का|की|के|में|को|से|बताओ|बताइए|बताइये|बारे|about|what|who|when|where|how|is|are|was|were|the|of|tell|me)/gi;
async function searchWiki(q) {
  let core = q.replace(WIKI_FILLER, ' ').replace(/[?؟।.,!]/g, ' ').replace(/\s+/g, ' ').trim();
  if (core.length < 2) core = q;
  let lang = /[\u0900-\u097F]/.test(q) ? 'hi' : 'en';
  const H = { 'User-Agent': 'ApnaAI/1.0 (Cloudflare Worker proxy)', Accept: 'application/json' };
  let pages = [];
  for (const lg of lang === 'hi' ? ['hi', 'en'] : ['en']) {
    const j = await fetchJSON('https://' + lg + '.wikipedia.org/w/rest.php/v1/search/page?limit=3&q=' + encodeURIComponent(core), { headers: H });
    pages = Array.isArray(j.pages) ? j.pages : [];
    if (pages.length) { lang = lg; break; }
  }
  const out = [];
  for (const p of pages.slice(0, 2)) {
    if (!p || typeof p.key !== 'string') continue;
    try {
      const j = await fetchJSON('https://' + lang + '.wikipedia.org/api/rest_v1/page/summary/' + encodeURIComponent(p.key), { headers: H });
      const page = j.content_urls && j.content_urls.desktop && j.content_urls.desktop.page;
      const ext = String(j.extract || '').slice(0, 900);
      if (ext && page) out.push({ source: 'wikipedia', title: String(j.title || p.title || p.key).slice(0, 160), url: page, snippet: ext });
    } catch (_) { /* यह पन्ना छोड़ दो */ }
  }
  return out;
}
// ---------- लाइव फ़ुटबॉल स्कोर: ESPN का सार्वजनिक स्कोरबोर्ड (बिना key, अनौपचारिक) ----------
const ESPN_LEAGUES = [['eng.1', 'Premier League'], ['eng.2', 'Championship'], ['esp.1', 'La Liga'], ['ger.1', 'Bundesliga'], ['ita.1', 'Serie A'], ['fra.1', 'Ligue 1'], ['uefa.champions', 'Champions League'], ['uefa.europa', 'Europa League'], ['usa.1', 'MLS'], ['ind.1', 'ISL']];
const TEAM_STOP = /^(city|united|town|club|real|athletic|sporting|team|live|score|match|versus|today|vs|fc|afc|the|and|latest|news|full|time|result|results|fixtures|stats)$/;
function scoreWords(q) {
  return q.toLowerCase().replace(/[^a-z0-9\u00c0-\u024f ]+/g, ' ').split(/\s+/).filter(w => w.length >= 3 && !TEAM_STOP.test(w));
}
function espnEvents(j, league, words, sides) {
  const out = [];
  for (const ev of (j && Array.isArray(j.events) ? j.events : [])) {
    const comp = ev && Array.isArray(ev.competitions) ? ev.competitions[0] : null;
    const cs = comp && Array.isArray(comp.competitors) ? comp.competitors : [];
    if (cs.length < 2) continue;
    const names = cs.map(c => String((c.team && (c.team.displayName || c.team.name)) || '')).filter(Boolean);
    const hay = names.join(' ').toLowerCase() + ' ' + cs.map(c => String((c.team && (c.team.shortDisplayName || c.team.abbreviation)) || '').toLowerCase()).join(' ');
    if (sides && sides.length >= 2 ? !sides.slice(0, 2).every(ws => ws.some(w => hay.includes(w))) : !words.some(w => hay.includes(w))) continue;
    const home = cs.find(c => c.homeAway === 'home') || cs[0];
    const away = cs.find(c => c.homeAway === 'away') || cs[1];
    const nm = c => String((c.team && (c.team.displayName || c.team.name)) || '?');
    const st = (comp.status || ev.status || {}).type || {};
    const state = st.state; // pre | in | post
    const when = ev.date ? String(ev.date) : '';
    let status;
    if (state === 'in') status = 'लाइव: ' + (st.shortDetail || st.detail || (comp.status && comp.status.displayClock) || 'चल रहा है');
    else if (state === 'post') status = 'ख़त्म (' + (st.shortDetail || st.detail || 'FT') + ')';
    else status = 'अभी शुरू नहीं हुआ' + (when ? ' (शुरू: ' + when + ' UTC)' : '');
    const line = nm(home) + ' ' + (state === 'pre' ? 'vs' : String(home.score != null ? home.score : '0') + '–' + String(away.score != null ? away.score : '0')) + ' ' + nm(away);
    const link = (Array.isArray(ev.links) && ev.links[0] && ev.links[0].href) || 'https://www.espn.com/soccer/scoreboard/_/league/' + league[0];
    const card = { title: league[1], sub: when ? String(when).slice(0, 10) : '', status: status.slice(0, 120), live: state === 'in', teams: [home, away].map(c => ({ name: nm(c).slice(0, 30), short: String((c.team && (c.team.abbreviation || c.team.shortDisplayName)) || nm(c)).slice(0, 5), img: /^https:\/\//.test((c.team && c.team.logo) || '') ? c.team.logo : '', line: state === 'pre' ? '' : String(c.score != null ? c.score : '0') })) };
    out.push({ source: 'espn', card, title: (line + ' — ' + status).slice(0, 160), url: /^https?:\/\//.test(link) ? link : 'https://www.espn.com/soccer/', snippet: (league[1] + ': ' + line + '. स्थिति: ' + status + '.').slice(0, 400) });
  }
  return out;
}
async function searchScores(q) {
  const words = scoreWords(q);
  if (!words.length) return [];
  const sides = q.split(/\bvs\.?\b|\bversus\b|बनाम|\bv\b/i).map(x => scoreWords(x)).filter(x => x.length);
  const H = { 'User-Agent': 'ApnaAI/1.0', Accept: 'application/json' };
  const got = await Promise.allSettled(ESPN_LEAGUES.map(async lg => {
    const j = await fetchJSON('https://site.api.espn.com/apis/site/v2/sports/soccer/' + lg[0] + '/scoreboard', { headers: H });
    return espnEvents(j, lg, words, sides);
  }));
  let out = [];
  for (const r of got) if (r.status === 'fulfilled') out = out.concat(r.value);
  return out.slice(0, 3);
}
// ---------- लाइव क्रिकेट स्कोर: CricAPI (cricketdata.org) — मुफ़्त key, Cloudflare Secret CRICKET_API_KEY ----------
let CRICKET_CACHE = { t: 0, data: null };
async function searchCricket(q, env) {
  const key = env.CRICKET_API_KEY;
  if (typeof key !== 'string' || key.length < 8) return [];
  const words = scoreWords(q);
  const cricketish = /(cricket|क्रिकेट|ipl|आईपीएल|t20|odi|test|ranji|bbl|psl|asia cup|world cup|विश्व कप|wicket|विकेट|over|ओवर|\bvs\b|versus|बनाम|match|मैच|score|स्कोर|live|लाइव)/i.test(q);
  if (!words.length || !cricketish) return [];
  if (!CRICKET_CACHE.data || Date.now() - CRICKET_CACHE.t > 90000) {
    const j = await fetchJSON('https://api.cricapi.com/v1/currentMatches?apikey=' + encodeURIComponent(key) + '&offset=0', {});
    if (!j || j.status !== 'success' || !Array.isArray(j.data)) return [];
    CRICKET_CACHE = { t: Date.now(), data: j.data };
  }
  const sides = q.split(/\bvs\.?\b|\bversus\b|बनाम|\bv\b/i).map(x => scoreWords(x)).filter(x => x.length);
  const out = [];
  for (const m of CRICKET_CACHE.data) {
    if (!m || typeof m.name !== 'string') continue;
    const hay = (m.name + ' ' + (Array.isArray(m.teams) ? m.teams.join(' ') : '') + ' ' + (m.matchType || '')).toLowerCase();
    if (sides.length >= 2 ? !sides.slice(0, 2).every(ws => ws.some(w => hay.includes(w))) : !words.some(w => hay.includes(w))) continue;
    const sc = Array.isArray(m.score) ? m.score.map(x => String(x.inning || '').replace(/ Inning \d+$/i, '') + ' ' + x.r + '/' + x.w + ' (' + x.o + ' ओवर)').join(' | ') : '';
    const status = m.matchEnded ? 'ख़त्म' : (m.matchStarted ? 'लाइव' : 'अभी शुरू नहीं हुआ');
    const line = m.name + (sc ? ' — ' + sc : '') + ' — ' + status + (m.status ? ': ' + m.status : '');
    const info = Array.isArray(m.teamInfo) ? m.teamInfo : [];
    const names = Array.isArray(m.teams) && m.teams.length ? m.teams : info.map(t => t.name);
    const card = { title: String(m.name || '').slice(0, 90), sub: (String(m.matchType || '').toUpperCase() + (m.venue ? ' · ' + m.venue : '')).slice(0, 90), status: String(m.status || status).slice(0, 120), live: !!(m.matchStarted && !m.matchEnded), teams: names.slice(0, 2).map(n => {
      const ti = info.find(t => t.name === n) || {};
      const inn = (Array.isArray(m.score) ? m.score : []).filter(x => String(x.inning || '').toLowerCase().startsWith(String(n).toLowerCase()));
      return { name: String(n).slice(0, 30), short: String(ti.shortname || String(n).slice(0, 3).toUpperCase()).slice(0, 5), img: /^https:\/\//.test(ti.img || '') ? ti.img : '', line: inn.map(x => x.r + '/' + x.w + ' (' + x.o + ')').join(' & ') };
    }) };
    out.push({ source: 'cricket', card, title: line.slice(0, 160), url: 'https://www.cricbuzz.com/cricket-match/live-scores', snippet: ('क्रिकेट (' + (m.matchType || '').toUpperCase() + '): ' + line + (m.venue ? '. स्थान: ' + m.venue : '')).slice(0, 450) });
  }
  return out.slice(0, 3);
}
// ---------- OpenCricket API (मुफ़्त Starter): /v1/live + /v1/matches/{id}/scorecard — बल्लेबाज़/गेंदबाज़ भी; न चले तो CricAPI ----------
async function ocGet(path, key) {
  const j = await fetchJSON('https://opencricketapi.com' + path, { headers: { 'X-API-Key': key, Authorization: 'Bearer ' + key, 'User-Agent': 'Mozilla/5.0 (compatible; ApnaAI/1.0)', Accept: 'application/json' } });
  return j && (j.data !== undefined && typeof j.data === 'object' ? j.data : j);
}
let DBG = '';
let OC_DEAD = 0;
async function searchOpenCricket(q, env) {
  const key = env.OPENCRICKET_API_KEY;
  if (typeof key !== 'string' || key.length < 8) return [];
  if (OC_DEAD > Date.now()) { DBG += 'OC:paused '; return []; }
  const sides = q.split(/\bvs\.?\b|\bversus\b|बनाम|\bv\b/i).map(x => scoreWords(x)).filter(x => x.length);
  const words = scoreWords(q);
  if (!words.length) return [];
  let live = null, lastE = null;
  for (const path of ['/v1/live', '/v1/live?state=all', '/v1/live']) {
    try { live = await ocGet(path, key); lastE = null; break; } catch (e) { lastE = e; }
  }
  if (lastE) { if (lastE.status === 401 || lastE.status === 403 || lastE.status === 404) OC_DEAD = Date.now() + 600000; throw lastE; }
  const list = Array.isArray(live) ? live : (live && (live.matches || live.items || live.results || live.live)) || [];
  DBG += 'OC:' + (Array.isArray(list) ? list.length : 'x') + (live && !Array.isArray(live) ? '[' + Object.keys(live).slice(0, 5).join(',') + ']' : '') + ' ';
  const out = [];
  for (const m of Array.isArray(list) ? list : []) {
    if (!m || typeof m !== 'object') continue;
    const hay = JSON.stringify([m.name, m.title, m.teams, m.competition, m.series]).toLowerCase();
    if (sides.length >= 2 ? !sides.slice(0, 2).every(ws => ws.some(w => hay.includes(w))) : !words.some(w => hay.includes(w))) continue;
    const tn = (Array.isArray(m.teams) ? m.teams : []).map(t => (t && (t.name || t.short_name || t.abbreviation)) || (typeof t === 'string' ? t : '')).filter(Boolean);
    const inn = Array.isArray(m.innings) ? m.innings : (Array.isArray(m.scores) ? m.scores : []);
    const lineOf = n => inn.filter(x => x && String(x.team || x.team_name || '').toLowerCase() === String(n).toLowerCase()).map(x => (x.runs != null ? x.runs : x.r) + '/' + (x.wickets != null ? x.wickets : x.w) + ' (' + (x.overs != null ? x.overs : x.o) + ')').join(' & ');
    const state = String(m.state || m.status_state || '').toLowerCase();
    const status = String(m.status || m.result || m.status_text || m.summary || '').slice(0, 140);
    const id = m.id || m.match_id;
    let bat = [], bowl = [];
    if (id && /^[A-Za-z0-9_-]{3,60}$/.test(String(id))) {
      try {
        const sc = await ocGet('/v1/matches/' + encodeURIComponent(id) + '/scorecard', key);
        const ins = Array.isArray(sc) ? sc : (sc && (sc.innings || sc.scorecard)) || [];
        const last = Array.isArray(ins) && ins.length ? ins[ins.length - 1] : (sc || {});
        bat = (Array.isArray(last.batting) ? last.batting : []).filter(x => x && x.not_out !== false && !x.dismissal).slice(0, 2).map(x => String(x.name).slice(0, 24) + ' ' + x.runs + '(' + x.balls + ')');
        bowl = (Array.isArray(last.bowling) ? last.bowling : []).slice(-2).map(x => String(x.name).slice(0, 24) + ' ' + x.wickets + '/' + x.runs + ' (' + x.overs + ')');
      } catch (e) { /* स्कोरकार्ड नहीं मिला — चलेगा */ }
    }
    const card = { title: String(m.name || m.title || tn.join(' vs ')).slice(0, 90), sub: String(m.competition || m.series || m.format || '').slice(0, 90), status: status || '—', live: state === 'in', bat, bowl,
      teams: tn.slice(0, 2).map(n => ({ name: String(n).slice(0, 30), short: (String(n).split(' ').length > 1 ? String(n).split(' ').map(x => x[0]).join('') : String(n).slice(0, 3)).toUpperCase().slice(0, 4), img: '', line: lineOf(n) })) };
    if (card.teams.length < 2) continue;
    const snippet = card.title + ' — ' + card.teams.map(t => t.name + ' ' + (t.line || '—')).join(' | ') + ' — ' + card.status + (bat.length ? ' | बल्लेबाज़: ' + bat.join(', ') : '') + (bowl.length ? ' | गेंदबाज़: ' + bowl.join(', ') : '');
    out.push({ source: 'cricket', card, title: snippet.slice(0, 160), url: 'https://www.cricbuzz.com/cricket-match/live-scores', snippet: snippet.slice(0, 600) });
    if (out.length >= 3) break;
  }
  return out;
}
async function searchCricketAny(q, env) {
  DBG = '';
  try { const r = await searchOpenCricket(q, env); if (r.length) return r; } catch (e) { DBG += 'OCerr:' + ((e && e.status) || String(e && e.message || e).slice(0, 30)) + ' '; }
  try { const r = await searchCricket(q, env); DBG += 'CA:' + (CRICKET_CACHE.data ? CRICKET_CACHE.data.length : 0) + ' ' + (CRICKET_CACHE.data || []).filter(m => m && /zealand|india/i.test(m.name || '')).slice(0, 3).map(m => String(m.name).slice(0, 40)).join(' ; '); return r; } catch (e) { DBG += 'CAerr'; return []; }
}
// Cloudflare Web Search (AI binding; AI Gateway credits लगते हैं) — सिर्फ़ तब जब variable USE_CF_SEARCH=1 हो
async function searchCF(q, env) {
  const ai = env.AI || env['Apna AI '] || env['Apna AI'];
  if (!ai || typeof ai.websearch !== 'function') return [];
  const r = await ai.websearch({ gatewayId: 'default', query: q, provider: 'exa', limit: 4 });
  const j = await r.json();
  return (Array.isArray(j && j.items) ? j.items : []).filter(x => x && /^https?:\/\//.test(x.url))
    .map(x => ({ source: 'cfsearch', title: String(x.title || x.url).slice(0, 160), url: x.url, snippet: String(x.description || '').slice(0, 600) }));
}
async function doWebSearch(body, env, cors) {
  const q = typeof body.query === 'string' ? body.query.replace(/\s+/g, ' ').trim().slice(0, 300) : '';
  if (!q) return errorResponse(400, 'invalid_query', 'खोज का सवाल चाहिए।', cors);
  const topic = body.topic === 'news' ? 'news' : 'general';
  const notes = [];
  const jobs = [];
  if (body.tavily !== false) {
    const k = env.TAVILY_API_KEY;
    if (typeof k === 'string' && k.length >= 8) jobs.push(['tavily', searchTavily(q, topic, k, body.scores === true)]);
    else notes.push({ source: 'tavily', error: 'not_configured' });
  }
  if (body.wikipedia !== false) jobs.push(['wikipedia', searchWiki(q)]);
  if (env.USE_CF_SEARCH === '1' && body.tavily !== false) jobs.push(['cfsearch', searchCF(q, env).catch(() => [])]);
  if (body.scores === true) { jobs.push(['espn', searchScores(q).catch(() => [])]); jobs.push(['cricket', searchCricketAny(q, env).then(r => { if (!r.length) notes.push({ source: 'cricket', error: 'no_match', dbg: DBG }); return r; })]); }
  if (!jobs.length && !notes.length) return errorResponse(400, 'no_source', 'कोई खोज-स्रोत चालू नहीं है।', cors);
  const settled = await Promise.allSettled(jobs.map(j => j[1]));
  let results = [];
  settled.forEach((r, i) => {
    if (r.status === 'fulfilled') results = results.concat(r.value);
    else notes.push({ source: jobs[i][0], error: webErr(r.reason) });
  });
  results = results.filter(r => r && typeof r.url === 'string' && r.url.length <= 400 && !/base64|data%3A|data:|javascript:/i.test(r.url));
  results.sort((a, b) => ((b.source === 'espn' || b.source === 'cricket') ? 1 : 0) - ((a.source === 'espn' || a.source === 'cricket') ? 1 : 0));
  return new Response(JSON.stringify({ results, notes, query: q }), {
    status: 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, cors, baseHeaders()),
  });
}

// ---------- इमेज: Gemini की अपनी इमेज-जनरेशन (लिखावट अच्छी बनती है) ----------
const GIMG_MODELS = ['gemini-2.5-flash-image', 'gemini-3-pro-image-preview'];
async function doGImg(body, env, cors) {
  const key = env.GEMINI_API_KEY;
  if (typeof key !== 'string' || key.length < 8) return errorResponse(503, 'provider_not_configured', 'Gemini इस सर्वर पर चालू नहीं है।', cors);
  const prompt = typeof body.prompt === 'string' ? body.prompt.replace(/\s+/g, ' ').trim().slice(0, 1500) : '';
  if (!prompt) return errorResponse(400, 'invalid_prompt', 'इमेज के लिए विवरण चाहिए।', cors);
  const ratio = ['1:1', '16:9', '9:16', '4:5', '3:4', '4:3'].includes(body.ratio) ? body.ratio : '1:1';
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 55000);
  let lastErr = null;
  try {
    for (const model of GIMG_MODELS) {
      for (const withCfg of [true, false]) {
        const gc = { responseModalities: ['TEXT', 'IMAGE'] };
        if (withCfg) gc.imageConfig = { aspectRatio: ratio };
        const up = await fetch('https://generativelanguage.googleapis.com/v1beta/models/' + model + ':generateContent', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
          body: JSON.stringify({ contents: [{ parts: [{ text: prompt + (withCfg ? '' : ' (aspect ratio ' + ratio + ')') }] }], generationConfig: gc }),
          signal: ctl.signal,
        });
        if (up.ok) {
          let j;
          try { j = await up.json(); } catch (_) { lastErr = errorResponse(502, 'bad_upstream', 'इमेज सेवा का जवाब समझ नहीं आया।'); continue; }
          for (const c of Array.isArray(j.candidates) ? j.candidates : []) {
            for (const pt of (c && c.content && Array.isArray(c.content.parts)) ? c.content.parts : []) {
              const d = pt && (pt.inlineData || pt.inline_data);
              if (d && typeof d.data === 'string' && d.data.length > 100) {
                clearTimeout(timer);
                return new Response(JSON.stringify({ image: d.data, mime: d.mimeType || d.mime_type || 'image/png', model }), {
                  status: 200,
                  headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, cors, baseHeaders()),
                });
              }
            }
          }
          lastErr = errorResponse(502, 'image_empty', 'Gemini ने इमेज नहीं लौटाई (शायद सुरक्षा-नियम या मुफ़्त सीमा)।');
          break;
        }
        lastErr = await mapUpstreamError(up);
        if (up.status === 400 && withCfg) continue; // imageConfig न समझे तो बिना उसके दोबारा
        break; // 401/404/429 आदि: अगला मॉडल
      }
    }
  } catch (e) {
    clearTimeout(timer);
    const to = e && e.name === 'AbortError';
    return errorResponse(to ? 504 : 502, to ? 'upstream_timeout' : 'upstream_unreachable', to ? 'इमेज सेवा ने समय पर जवाब नहीं दिया।' : 'इमेज सेवा तक पहुँच नहीं हो सकी।', cors);
  }
  clearTimeout(timer);
  const er = lastErr || errorResponse(502, 'image_failed', 'इमेज नहीं बन सकी।');
  for (const [k, v] of Object.entries(cors)) er.headers.set(k, v);
  return er;
}

// ---------- आवाज़: Gemini TTS (बोलना) और Groq Whisper (सुनना) ----------
function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function doTTS(body, env, cors) {
  const key = env.GEMINI_API_KEY;
  if (typeof key !== 'string' || key.length < 8) return errorResponse(503, 'provider_not_configured', 'Gemini इस सर्वर पर चालू नहीं है।', cors);
  const text = typeof body.text === 'string' ? body.text.replace(/\s+/g, ' ').trim().slice(0, 700) : '';
  if (!text) return errorResponse(400, 'invalid_text', 'बोलने के लिए टेक्स्ट चाहिए।', cors);
  const voice = typeof body.voice === 'string' && /^[A-Za-z]{3,24}$/.test(body.voice) ? body.voice : 'Kore';
  // हर मॉडल की मुफ़्त सीमा अलग गिनी जाती है: एक की सीमा पूरी हो (429) तो दूसरा आज़माओ
  const models = body.model === 'flash' ? ['gemini-3.8-flash-tts', 'gemini-3.8-flash-lite-tts'] : ['gemini-3.8-flash-lite-tts', 'gemini-3.8-flash-tts'];
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 30000);
  let up;
  try {
    for (const model of models) {
      up = await fetch('https://generativelanguage.googleapis.com/v1beta/interactions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
        body: JSON.stringify({
          model,
          input: [{ type: 'user_input', content: [{ type: 'text', text }] }],
          response_format: { type: 'audio', mime_type: 'audio/wav', sample_rate: 24000 },
          generation_config: { speech_config: [{ voice }] },
        }),
        signal: ctl.signal,
      });
      if (up.status !== 429) break;
    }
  } catch (e) {
    clearTimeout(timer);
    const to = e && e.name === 'AbortError';
    return errorResponse(to ? 504 : 502, to ? 'upstream_timeout' : 'upstream_unreachable', to ? 'आवाज़ सेवा ने समय पर जवाब नहीं दिया।' : 'आवाज़ सेवा तक पहुँच नहीं हो सकी।', cors);
  }
  clearTimeout(timer);
  if (!up.ok) {
    const er = await mapUpstreamError(up);
    for (const [k, v] of Object.entries(cors)) er.headers.set(k, v);
    return er;
  }
  let j;
  try { j = await up.json(); } catch (_) { return errorResponse(502, 'bad_upstream', 'आवाज़ सेवा का जवाब समझ नहीं आया।', cors); }
  let data = '';
  for (const st of Array.isArray(j.steps) ? j.steps : []) {
    if (st && st.type === 'model_output' && Array.isArray(st.content)) {
      for (const c of st.content) if (c && c.type === 'audio' && typeof c.data === 'string') data = c.data;
    }
  }
  if (!data) return errorResponse(502, 'tts_empty', 'आवाज़ सेवा से आवाज़ नहीं मिली।', cors);
  return new Response(JSON.stringify({ audio: data, mime: 'audio/wav' }), {
    status: 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, cors, baseHeaders()),
  });
}
async function doSTT(body, env, cors) {
  const key = env.GROQ_API_KEY;
  if (typeof key !== 'string' || key.length < 8) return errorResponse(503, 'provider_not_configured', 'Groq इस सर्वर पर चालू नहीं है।', cors);
  if (typeof body.audio !== 'string' || body.audio.length < 100 || body.audio.length > 2800000) return errorResponse(400, 'invalid_audio', 'आवाज़ की रिकॉर्डिंग गलत या बहुत बड़ी है।', cors);
  const mime = typeof body.mime === 'string' && /^audio\/(webm|ogg|mp4|mpeg|wav|x-wav|m4a|aac)/.test(body.mime) ? body.mime.split(';')[0] : 'audio/webm';
  const ext = { 'audio/webm': 'webm', 'audio/ogg': 'ogg', 'audio/mp4': 'mp4', 'audio/mpeg': 'mp3', 'audio/wav': 'wav', 'audio/x-wav': 'wav', 'audio/m4a': 'm4a', 'audio/aac': 'aac' }[mime] || 'webm';
  let bytes;
  try { bytes = b64ToBytes(body.audio); } catch (_) { return errorResponse(400, 'invalid_audio', 'आवाज़ की रिकॉर्डिंग गलत है।', cors); }
  const form = new FormData();
  form.append('file', new Blob([bytes], { type: mime }), 'speech.' + ext);
  form.append('model', 'whisper-large-v3');
  form.append('response_format', 'json');
  form.append('temperature', '0');
  if (typeof body.lang === 'string' && /^[a-z]{2}$/.test(body.lang)) form.append('language', body.lang);
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 30000);
  let up;
  try {
    up = await fetch('https://api.groq.com/openai/v1/audio/transcriptions', {
      method: 'POST', headers: { Authorization: 'Bearer ' + key }, body: form, signal: ctl.signal,
    });
  } catch (e) {
    clearTimeout(timer);
    const to = e && e.name === 'AbortError';
    return errorResponse(to ? 504 : 502, to ? 'upstream_timeout' : 'upstream_unreachable', to ? 'आवाज़ पहचानने में बहुत देर लगी।' : 'आवाज़ पहचान सेवा तक पहुँच नहीं हो सकी।', cors);
  }
  clearTimeout(timer);
  if (!up.ok) {
    const er = await mapUpstreamError(up);
    for (const [k, v] of Object.entries(cors)) er.headers.set(k, v);
    return er;
  }
  let j;
  try { j = await up.json(); } catch (_) { return errorResponse(502, 'bad_upstream', 'आवाज़ पहचान का जवाब समझ नहीं आया।', cors); }
  return new Response(JSON.stringify({ text: String(j.text || '').slice(0, 4000) }), {
    status: 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, cors, baseHeaders()),
  });
}

// ---------- मुख्य हैंडलर ----------
export default {
  async fetch(req, env) {
    try {
      return await handle(req, env);
    } catch (e) {
      // सिर्फ़ त्रुटि का नाम लॉग होता है; कोई header/body/key नहीं
      console.error('proxy_internal_error', e && e.name ? e.name : 'Error');
      return errorResponse(500, 'internal', 'सर्वर में आंतरिक त्रुटि।');
    }
  },
};

async function handle(req, env) {
  const url = new URL(req.url);

  if (url.pathname === '/health' && req.method === 'GET') {
    return new Response('{"ok":true}', { status: 200, headers: Object.assign({ 'Content-Type': 'application/json' }, baseHeaders()) });
  }

  // सुरक्षा-विन्यास अधूरा हो तो काम बंद (fail closed)
  const origins = parseOrigins(env);
  if (typeof env.APP_TOKEN !== 'string' || env.APP_TOKEN.length < 24 || origins.length === 0) {
    console.error('proxy_misconfigured');
    return errorResponse(500, 'misconfigured', 'सर्वर का विन्यास अधूरा है।');
  }

  const isWeb = /^\/search\/?$/.test(url.pathname);
  const isSearch = /^\/gemini\/search\/?$/.test(url.pathname);
  const isTTS = /^\/tts\/?$/.test(url.pathname);
  const isSTT = /^\/stt\/?$/.test(url.pathname);
  const isGImg = /^\/imagegen\/?$/.test(url.pathname);
  const m = isGImg ? ['', 'gimg', 'gimg'] : isTTS ? ['', 'tts', 'tts'] : isSTT ? ['', 'stt', 'stt'] : isWeb ? ['', 'search', 'web'] : isSearch ? ['', 'gemini', 'search'] : ROUTE.exec(url.pathname);
  if (!m) return errorResponse(404, 'not_found', 'रास्ता नहीं मिला।');
  const providerName = m[1];
  const kind = m[2] === 'chat/completions' ? 'chat' : m[2] === 'search' ? 'search' : m[2] === 'web' ? 'web' : m[2] === 'tts' ? 'tts' : m[2] === 'stt' ? 'stt' : m[2] === 'gimg' ? 'gimg' : 'image';
  const provider = PROVIDERS[providerName];

  // --- Origin की सख्त जाँच (preflight और असली अनुरोध दोनों) ---
  const origin = req.headers.get('Origin');
  if (!origin || !origins.includes(origin)) {
    return errorResponse(403, 'origin_not_allowed', 'यह Origin अनुमत नहीं है।');
  }
  const cors = corsHeaders(origin);

  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: Object.assign({}, cors, baseHeaders()) });
  }
  if (req.method !== 'POST') return errorResponse(405, 'method_not_allowed', 'सिर्फ़ POST अनुमत है।', cors);

  // --- प्रमाणीकरण से पहले: IP के हिसाब से मोटी सीमा ---
  const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
  const pre = memLimit('pre:' + ip, num(env, 'PREAUTH_LIMIT_PER_MIN'), 60000);
  if (!pre.ok) return errorResponse(429, 'rate_limited', 'बहुत ज़्यादा अनुरोध। थोड़ी देर रुकें।', Object.assign({ 'Retry-After': String(pre.retryAfter) }, cors));

  // --- APP_TOKEN की जाँच (सर्वर पर) ---
  const auth = req.headers.get('Authorization') || '';
  const given = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!given || !(await tokenMatches(given, env.APP_TOKEN))) {
    return errorResponse(401, 'invalid_app_token', 'ऐप का Key (APP_TOKEN) गलत है।', cors);
  }

  // --- प्रमाणित अनुरोधों की सीमा: प्रति प्रोवाइडर ---
  const perMin = num(env, 'RATE_LIMIT_PER_MIN') * (kind === 'tts' ? 4 : 1);
  if (env.RATE_LIMITER && typeof env.RATE_LIMITER.limit === 'function') {
    let r;
    try { r = await env.RATE_LIMITER.limit({ key: 'auth:' + providerName }); } catch (_) { r = { success: true }; }
    if (!r.success) return errorResponse(429, 'rate_limited', 'अनुरोध सीमा पूरी हुई। थोड़ी देर रुकें।', Object.assign({ 'Retry-After': '10' }, cors));
  }
  const post = memLimit('auth:' + providerName, perMin, 60000);
  if (!post.ok) return errorResponse(429, 'rate_limited', 'अनुरोध सीमा पूरी हुई। थोड़ी देर रुकें।', Object.assign({ 'Retry-After': String(post.retryAfter) }, cors));

  // --- upstream key मौजूद है? ---
  const upstreamKey = provider ? env[provider.keyVar] : '';
  if (kind !== 'web' && kind !== 'tts' && kind !== 'stt' && kind !== 'gimg' && (typeof upstreamKey !== 'string' || upstreamKey.length < 8)) {
    return errorResponse(503, 'provider_not_configured', providerName + ' इस सर्वर पर चालू नहीं है।', cors);
  }

  // --- body: प्रकार, आकार, JSON ---
  const ctype = (req.headers.get('Content-Type') || '').toLowerCase();
  if (!ctype.startsWith('application/json')) return errorResponse(415, 'unsupported_media_type', 'Content-Type application/json होना चाहिए।', cors);

  const text = await readLimited(req, kind === 'stt' ? 3000000 : num(env, 'MAX_BODY_BYTES'));
  if (text === null) return errorResponse(413, 'payload_too_large', 'अनुरोध बहुत बड़ा है।', cors);

  let body;
  try { body = JSON.parse(text); } catch (_) { return errorResponse(400, 'invalid_json', 'अनुरोध मान्य JSON नहीं है।', cors); }
  if (!body || typeof body !== 'object' || Array.isArray(body)) return errorResponse(400, 'invalid_body', 'अनुरोध का रूप गलत है।', cors);

  // --- इंटरनेट खोज (Tavily + Wikipedia): मॉडल की ज़रूरत नहीं ---
  if (kind === 'web') return await doWebSearch(body, env, cors);
  if (kind === 'tts') return await doTTS(body, env, cors);
  if (kind === 'gimg') return await doGImg(body, env, cors);
  if (kind === 'stt') return await doSTT(body, env, cors);

  // --- मॉडल की जाँच ---
  const model = body.model;
  if (typeof model !== 'string' || model.length > 100) return errorResponse(400, 'invalid_model', 'मॉडल का नाम चाहिए।', cors);
  const allowList = String(env.ALLOWED_MODELS || '').split(',').map(s => s.trim()).filter(Boolean);
  const shapeOk = (kind === 'image' ? provider.imageModel : provider.chatModel).test(model);
  if (!shapeOk || (allowList.length && !allowList.includes(model))) {
    return errorResponse(400, 'model_not_allowed', 'यह मॉडल इस सर्वर पर अनुमत नहीं है।', cors);
  }

  // --- इंटरनेट खोज वाला जवाब (Gemini + Google Search) ---
  if (kind === 'search') return await doSearch(body, upstreamKey, cors);

  // --- अनुरोध साफ़ करके बनाओ ---
  let out;
  if (kind === 'chat') {
    if (!Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > 200) {
      return errorResponse(400, 'invalid_messages', 'messages सूची गलत है।', cors);
    }
    for (const msg of body.messages) {
      if (!msg || typeof msg !== 'object' || typeof msg.role !== 'string') return errorResponse(400, 'invalid_messages', 'messages सूची गलत है।', cors);
    }
    out = pick(body, CHAT_FIELDS);
    const cap = num(env, 'MAX_OUTPUT_TOKENS');
    const want = Number(out.max_tokens ?? out.max_completion_tokens);
    const lim = Number.isFinite(want) && want > 0 ? Math.min(Math.floor(want), cap) : cap;
    delete out.max_tokens; delete out.max_completion_tokens;
    // OpenAI के नए मॉडल max_completion_tokens माँगते हैं; Gemini-compat max_tokens समझता है
    if (providerName === 'openai') out.max_completion_tokens = lim; else out.max_tokens = lim;
    out.stream = out.stream === true;
  } else {
    if (typeof body.prompt !== 'string' || !body.prompt || body.prompt.length > 4000) return errorResponse(400, 'invalid_prompt', 'prompt गलत या बहुत लंबा है।', cors);
    out = pick(body, IMAGE_FIELDS);
    out.n = 1;
    if (out.size !== undefined && !IMAGE_SIZES.has(out.size)) delete out.size;
    // gpt-image-* मॉडल response_format स्वीकार नहीं करते (हमेशा b64 देते हैं)
    if (providerName === 'openai' && /^gpt-image-/.test(model)) delete out.response_format;
  }

  // --- upstream को भेजो (key सिर्फ़ यहीं जुड़ती है) ---
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), num(env, 'UPSTREAM_TIMEOUT_MS'));
  let up;
  try {
    up = await fetch(provider.base + (kind === 'chat' ? '/chat/completions' : '/images/generations'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + upstreamKey },
      body: JSON.stringify(out),
      signal: ctl.signal,
    });
  } catch (e) {
    clearTimeout(timer);
    const timedOut = e && e.name === 'AbortError';
    return errorResponse(timedOut ? 504 : 502, timedOut ? 'upstream_timeout' : 'upstream_unreachable',
      timedOut ? 'AI सेवा ने समय पर जवाब नहीं दिया।' : 'AI सेवा तक पहुँच नहीं हो सकी।', cors);
  }
  clearTimeout(timer);

  if (!up.ok) {
    const er = await mapUpstreamError(up);
    for (const [k, v] of Object.entries(cors)) er.headers.set(k, v);
    return er;
  }

  // सफल जवाब: सिर्फ़ ज़रूरी headers; स्ट्रीम सीधे आगे
  const h = Object.assign({}, cors, baseHeaders());
  h['Content-Type'] = up.headers.get('Content-Type') || 'application/json';
  return new Response(up.body, { status: 200, headers: h });
}
