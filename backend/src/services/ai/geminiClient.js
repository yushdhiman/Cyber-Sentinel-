/**
 * geminiClient.js
 * Centralized, resilient Google Gemini API client for Cyber Sentinel.
 * 
 * Features:
 * - Dynamic multi-model failover cascade (gemini-3.5-flash -> gemini-3.5-flash-lite -> gemini-3.6-flash -> gemini-flash-latest -> gemini-3.8-flash)
 * - Automatic recovery from free-tier HTTP 503 (high demand) and HTTP 429 (quota rate limits)
 * - Strict per-request timeout via AbortSignal to avoid connection stalls
 * - Used across AI Assistant, Log Analyzer, Protection Center, and Attack Sandbox
 */

'use strict';

let preferredModel = 'gemini-flash-lite-latest';
let lastAuthFailureTime = 0;

const GEMINI_CANDIDATE_MODELS = [
  'gemini-flash-lite-latest',
  'gemini-3.5-flash-lite',
  'gemini-3.8-flash',
  'gemini-flash-latest',
  process.env.GEMINI_MODEL,
].filter(Boolean);

function getCandidateModels() {
  const models = [preferredModel, ...GEMINI_CANDIDATE_MODELS];
  return [...new Set(models)];
}

function getApiKey(customKey = null) {
  return customKey || process.env.GEMINI_API_KEY || null;
}

function isGeminiAvailable() {
  return Boolean(process.env.GEMINI_API_KEY);
}

/**
 * Execute a multi-turn contents request with failover cascade
 */
async function executeGeminiContents(contents, options = {}) {
  const apiKey = getApiKey(options.apiKey);
  if (!apiKey) return null;

  // If auth failed in the last 60 seconds, don't stall the request with repeated failing network calls
  if (Date.now() - lastAuthFailureTime < 60000 && !options.apiKey) {
    return null;
  }

  const models = getCandidateModels();
  const timeoutMs = options.timeoutMs || 20000;
  const temperature = options.temperature ?? 0.25;
  const maxOutputTokens = options.maxOutputTokens || 4000;
  const stopSequences = options.stopSequences || [];

  let lastError = null;

  for (const model of models) {
    try {
      const payload = {
        contents,
        generationConfig: {
          temperature,
          maxOutputTokens,
        },
      };

      if (stopSequences.length > 0) {
        payload.generationConfig.stopSequences = stopSequences;
      }

      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${apiKey}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(timeoutMs),
        }
      );

      if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        lastError = `${model} HTTP ${response.status}: ${errData?.error?.message || response.statusText}`;

        // Fast-fail: if API key is invalid or permissions denied, abort loop immediately
        if (response.status === 400 || response.status === 401 || response.status === 403) {
          lastAuthFailureTime = Date.now();
          console.warn(`[GeminiClient] Authentication error (${response.status}) — aborting external calls.`);
          break;
        }

        console.warn(`[GeminiClient] ${lastError} — cascading...`);
        continue;
      }

      const data = await response.json();
      const parts = data.candidates?.[0]?.content?.parts || [];
      const text = (parts.find(p => p.text)?.text || '').trim();
      if (text) {
        preferredModel = model; // Cache the verified working model
        return { text, model, raw: data };
      }
    } catch (err) {
      lastError = `${model} network/timeout error: ${err.message}`;
      console.warn(`[GeminiClient] ${lastError} — cascading...`);
    }
  }

  return null;
}

/**
 * Execute a single prompt string request
 */
async function executeGeminiPrompt(promptText, options = {}) {
  const contents = [
    {
      role: 'user',
      parts: [{ text: promptText }],
    },
  ];

  const result = await executeGeminiContents(contents, options);
  return result?.text || null;
}

module.exports = {
  executeGeminiContents,
  executeGeminiPrompt,
  isGeminiAvailable,
  getCandidateModels,
};
