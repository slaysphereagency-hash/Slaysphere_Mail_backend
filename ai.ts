import dns from 'node:dns/promises';
import net from 'node:net';
import { GoogleGenAI } from '@google/genai';
import { decryptSecret } from './crypto.ts';
import { buildSignatureText, getSetting } from './db.ts';

export type AiProviderId = 'gemini' | 'cursor_grok' | 'grok' | 'claude';

export interface AiTurnInput {
  systemInstruction: string;
  prompt: string;
  history?: Array<{ role: 'user' | 'assistant'; content: string }>;
  jsonMode?: boolean;
}

export interface AiTurnResult {
  text: string;
  provider: AiProviderId;
  model: string;
  fallbackUsed: boolean;
  triedErrors: string[];
}

function getGeminiKey(): string {
  const raw = (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || '')
    .trim()
    .replace(/^["']|["']$/g, '');
  if (!raw || raw === 'MY_GEMINI_API_KEY') return '';
  return raw;
}

// Valid Gemini API model IDs (ai.google.dev/gemini-api/docs/models). Older made-up IDs from AI Studio
// (gemini-4-hydrogen / gemini-4-neon) are mapped to the default automatically.
export const DEFAULT_GEMINI_MODEL = (process.env.GEMINI_MODEL || '').trim() || 'gemini-3.8-flash';
const GEMINI_FALLBACK_MODELS = ['gemini-3.8-flash', 'gemini-3.6-flash', 'gemini-3.5-flash-lite'];
const LEGACY_GEMINI_MODELS = new Set(['gemini-4-hydrogen', 'gemini-4-neon', '']);

export function getGeminiModel(): string {
  const saved = getSetting('gemini_model_override', '').trim();
  return LEGACY_GEMINI_MODELS.has(saved) ? DEFAULT_GEMINI_MODEL : saved;
}

function getCursorGrokKey(): string {
  const enc = getSetting('cursor_grok_key_enc', '');
  const saved = enc ? decryptSecret(enc) : '';
  if (saved) return saved;
  return (process.env.CURSOR_GROK_API_KEY || '').trim();
}

function getCursorGrokBaseUrl(): string {
  const saved = getSetting('cursor_grok_base_url', '').trim();
  if (saved) return saved;
  return (process.env.CURSOR_GROK_BASE_URL || '').trim() || 'https://api.x.ai/v1';
}

function getCursorGrokModel(): string {
  const saved = getSetting('cursor_grok_model', '').trim();
  if (saved) return saved;
  return (process.env.CURSOR_GROK_MODEL || '').trim() || 'grok-3-mini';
}

function getGrokKey(): string {
  const enc = getSetting('grok_key_enc', '');
  return enc ? decryptSecret(enc) : '';
}

function getClaudeKey(): string {
  const enc = getSetting('claude_key_enc', '');
  return enc ? decryptSecret(enc) : '';
}

function isDisallowedIpAddress(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (net.isIPv4(normalized)) {
    const parts = normalized.split('.').map((n) => Number(n));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(normalized)) {
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('fe80:') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
      return true; // fe80::/10 link-local
    }
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) {
      return true; // fc00::/7 unique local
    }
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice('::ffff:'.length);
      if (net.isIPv4(mapped)) return isDisallowedIpAddress(mapped);
    }
    return false;
  }
  return true;
}

export async function validateCursorGrokBaseUrl(rawUrl: string): Promise<string> {
  const trimmed = rawUrl.trim();
  if (!trimmed) return 'https://api.x.ai/v1';

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Cursor / Grok base URL must be a valid HTTPS URL (e.g., https://api.x.ai/v1).');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Cursor / Grok base URL must use HTTPS.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Cursor / Grok base URL must not include embedded credentials.');
  }

  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    throw new Error('Local or internal hostnames are not permitted for Cursor / Grok endpoints.');
  }

  if (net.isIP(host)) {
    if (isDisallowedIpAddress(host)) {
      throw new Error('Private or loopback IP addresses are not permitted for Cursor / Grok endpoints.');
    }
  } else {
    try {
      const records = await dns.lookup(host, { all: true });
      if (records.length === 0) {
        throw new Error('Could not resolve Cursor / Grok endpoint hostname.');
      }
      for (const rec of records) {
        if (isDisallowedIpAddress(rec.address)) {
          throw new Error('Cursor / Grok endpoint resolves to a private or reserved network address.');
        }
      }
    } catch (err) {
      if (err instanceof Error && /private|reserved|resolve/i.test(err.message)) {
        throw err;
      }
      throw new Error(`Unable to verify Cursor / Grok host "${host}".`);
    }
  }

  return parsed.toString().replace(/\/+$/, '');
}

function buildChatCompletionsUrl(validatedBaseUrl: string): string {
  const clean = validatedBaseUrl.replace(/\/+$/, '');
  if (clean.endsWith('/chat/completions')) return clean;
  return `${clean}/chat/completions`;
}

export function getAiStatus() {
  const geminiKey = getGeminiKey();
  const cursorGrokKey = getCursorGrokKey();
  const grokKey = getGrokKey();
  const claudeKey = getClaudeKey();
  const savedPrimary = getSetting('ai_primary_provider', 'gemini') as AiProviderId;
  const primaryProvider: AiProviderId = ['gemini', 'cursor_grok', 'grok', 'claude'].includes(savedPrimary)
    ? savedPrimary
    : 'gemini';

  return {
    primaryProvider,
    providers: {
      gemini: {
        configured: Boolean(geminiKey),
        model: getGeminiModel(),
      },
      cursor_grok: {
        configured: Boolean(cursorGrokKey),
        baseUrl: getCursorGrokBaseUrl(),
        model: getCursorGrokModel(),
      },
      grok: {
        configured: Boolean(grokKey),
        model: getSetting('grok_model_override', 'grok-3-mini') || 'grok-3-mini',
      },
      claude: {
        configured: Boolean(claudeKey),
        model: getSetting('claude_model_override', 'claude-3-5-sonnet-latest') || 'claude-3-5-sonnet-latest',
      },
    },
  };
}

function formatGeminiError(err: unknown, model: string): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (/API_KEY_INVALID|API key not valid/i.test(msg)) {
    return 'Gemini API key is invalid (400 API_KEY_INVALID). Check GEMINI_API_KEY in the .env file.';
  }
  if (/PERMISSION_DENIED|403|has not been used in project|API is not enabled/i.test(msg)) {
    return 'Gemini API access denied or Generative Language API not enabled in Google Cloud (403). Check GEMINI_API_KEY in the .env file.';
  }
  if (/NOT_FOUND|404|is not found/i.test(msg)) {
    return `Gemini model "${model}" was not found (404). Try "gemini-3.8-flash" in Settings.`;
  }
  if (/RESOURCE_EXHAUSTED|429|quota/i.test(msg)) {
    return 'Gemini quota exceeded (429 RESOURCE_EXHAUSTED). Check billing/quota or use a different API key.';
  }
  return msg;
}

async function callGemini(input: AiTurnInput, modelOverride?: string): Promise<{ text: string; model: string }> {
  const apiKey = getGeminiKey();
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is empty. Put your Gemini key in the .env file (GEMINI_API_KEY=...) and restart the app.');
  }
  const model = modelOverride || getGeminiModel();

  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });

  const historyText = (input.history || [])
    .slice(-8)
    .map((m) => `${m.role === 'user' ? 'User' : 'Assistant'}: ${m.content}`)
    .join('\n\n');

  const fullPrompt = historyText ? `${historyText}\n\nUser: ${input.prompt}` : input.prompt;

  const candidates = [model, ...GEMINI_FALLBACK_MODELS.filter((m) => m !== model)];
  let lastErr: unknown;
  for (const candidate of candidates) {
    try {
      const response = await ai.models.generateContent({
        model: candidate,
        contents: fullPrompt,
        config: {
          systemInstruction: input.systemInstruction,
          ...(input.jsonMode ? { responseMimeType: 'application/json' } : {}),
        },
      });
      const text = (response.text || '').trim();
      if (!text) throw new Error('Gemini returned an empty response.');
      return { text, model: candidate };
    } catch (err) {
      lastErr = err;
      const msg = err instanceof Error ? err.message : String(err);
      // Only try the next model when the model itself is missing/unavailable; other errors will repeat.
      if (!/NOT_FOUND|404|is not found|no longer available|UNAVAILABLE|503/i.test(msg)) break;
    }
  }
  throw new Error(formatGeminiError(lastErr, model));
}

async function callCursorGrok(input: AiTurnInput, modelOverride?: string): Promise<{ text: string; model: string }> {
  const apiKey = getCursorGrokKey();
  if (!apiKey) {
    throw new Error('Cursor / Grok API key is not configured in Settings or CURSOR_GROK_API_KEY.');
  }
  const validatedBase = await validateCursorGrokBaseUrl(getCursorGrokBaseUrl());
  const endpoint = buildChatCompletionsUrl(validatedBase);
  const model = modelOverride?.trim() || getCursorGrokModel();

  const messages = [
    { role: 'system', content: input.systemInstruction },
    ...(input.history || []).slice(-8).map((m) => ({ role: m.role, content: m.content })),
    { role: 'user', content: input.prompt },
  ];

  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      messages,
      ...(input.jsonMode ? { response_format: { type: 'json_object' } } : {}),
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Cursor Grok HTTP ${res.status}: ${errText.slice(0, 180)}`);
  }

  const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = (data.choices?.[0]?.message?.content || '').trim();
  if (!text) throw new Error('Cursor Grok returned an empty response.');
  return { text, model };
}

async function callGrok(input: AiTurnInput, modelOverride?: string): Promise<{ text: string; model: string }> {
  const apiKey = getGrokKey();
  if (!apiKey) throw new Error('xAI Grok API key is not configured in Settings.');
  const model = modelOverride || getSetting('grok_model_override', 'grok-3-mini') || 'grok-3-mini';

  const messages = [
    { role: 'system', content: input.systemInstruction },
    ...(input.history || []).slice(-8).map((m) => ({ role: m.role, content: m.content })),
    { role: 'user', content: input.prompt },
  ];

  const res = await fetch('https://api.x.ai/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      messages,
      ...(input.jsonMode ? { response_format: { type: 'json_object' } } : {}),
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Grok HTTP ${res.status}: ${errText.slice(0, 180)}`);
  }

  const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = (data.choices?.[0]?.message?.content || '').trim();
  if (!text) throw new Error('Grok returned an empty response.');
  return { text, model };
}

async function callClaude(input: AiTurnInput, modelOverride?: string): Promise<{ text: string; model: string }> {
  const apiKey = getClaudeKey();
  if (!apiKey) throw new Error('Anthropic Claude API key is not configured in Settings.');
  const model = modelOverride || getSetting('claude_model_override', 'claude-3-5-sonnet-latest') || 'claude-3-5-sonnet-latest';

  const messages = [
    ...(input.history || []).slice(-8).map((m) => ({ role: m.role, content: m.content })),
    { role: 'user', content: input.prompt },
  ];

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model,
      max_tokens: 1400,
      system: input.systemInstruction,
      messages,
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Claude HTTP ${res.status}: ${errText.slice(0, 180)}`);
  }

  const data = (await res.json()) as { content?: Array<{ type: string; text?: string }> };
  const text = (data.content?.find((c) => c.type === 'text')?.text || '').trim();
  if (!text) throw new Error('Claude returned an empty response.');
  return { text, model };
}

export async function testAiProvider(
  provider: AiProviderId = 'gemini',
  modelOverride?: string
): Promise<{
  ok: boolean;
  provider: AiProviderId;
  model: string;
  reply?: string;
  error?: string;
}> {
  const status = getAiStatus();
  const fallbackModel = status.providers[provider]?.model || DEFAULT_GEMINI_MODEL;
  const model = modelOverride?.trim() || fallbackModel;
  const testPrompt: AiTurnInput = {
    systemInstruction: 'Respond strictly with the word OK.',
    prompt: 'Reply with OK.',
  };

  try {
    let res: { text: string; model: string };
    if (provider === 'cursor_grok') {
      res = await callCursorGrok(testPrompt, model);
    } else if (provider === 'grok') {
      res = await callGrok(testPrompt, model);
    } else if (provider === 'claude') {
      res = await callClaude(testPrompt, model);
    } else {
      res = await callGemini(testPrompt, model);
    }
    return { ok: true, provider, model: res.model, reply: res.text };
  } catch (err) {
    return {
      ok: false,
      provider,
      model,
      error: err instanceof Error ? err.message : `${provider} test failed`,
    };
  }
}

export async function testGeminiConnection(modelOverride?: string) {
  return testAiProvider('gemini', modelOverride);
}

export async function generateAiWithFallback(input: AiTurnInput): Promise<AiTurnResult> {
  const status = getAiStatus();
  const primary = status.primaryProvider;
  const configuredMap: Record<AiProviderId, boolean> = {
    gemini: status.providers.gemini.configured,
    cursor_grok: status.providers.cursor_grok.configured,
    grok: status.providers.grok.configured,
    claude: status.providers.claude.configured,
  };
  const allOrder: AiProviderId[] = ['gemini', 'cursor_grok', 'grok', 'claude'];
  const order = [primary, ...allOrder.filter((p) => p !== primary && configuredMap[p])];
  const triedErrors: string[] = [];

  for (let i = 0; i < order.length; i++) {
    const provider = order[i];
    try {
      let result: { text: string; model: string };
      if (provider === 'gemini') {
        result = await callGemini(input);
      } else if (provider === 'cursor_grok') {
        result = await callCursorGrok(input);
      } else if (provider === 'grok') {
        result = await callGrok(input);
      } else {
        result = await callClaude(input);
      }
      return {
        text: result.text,
        provider,
        model: result.model,
        fallbackUsed: i > 0,
        triedErrors,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      triedErrors.push(`${provider}: ${msg}`);
    }
  }

  throw new Error(triedErrors.length === 1 ? triedErrors[0] : `AI failed: ${triedErrors.join(' | ')}`);
}

export function buildSlaySphereSystemPrompt(): string {
  const sig = buildSignatureText();
  const istTime = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
  return [
    'You are the private executive email assistant for Pratik, Brand Manager at SlaySphere (an influencer-marketing agency in India, timezone IST UTC+5:30).',
    `Current IST time: ${istTime}.`,
    'Rules you must strictly follow:',
    '- Never invent pricing, commercials, creator names, campaign metrics, deals, or promises that are not in the user context.',
    '- Keep replies concise, polite, human, and ready to send.',
    `- When writing or drafting an email, always end with Pratik's exact signature:\n${sig}`,
  ].join('\n');
}
