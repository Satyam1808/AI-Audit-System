'use strict';

/**
 * LLM provider response helpers.
 *
 * Reasoning models (GLM-4.x, DeepSeek-R1, QwQ, o1…) return the final answer in
 * `message.content` and the thinking trace in `message.reasoning_content`.
 * When a request's token cap is consumed entirely by reasoning, the upstream
 * returns `finish_reason: 'length'` with EMPTY content — a truncated response,
 * not a missing one. These helpers surface that situation precisely instead of
 * the opaque "neither usable assistant text nor tool calls" message.
 */

function assistantText(content) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  return content
    .map((part) => {
      if (typeof part === 'string') return part;
      return part && typeof part.text === 'string' ? part.text : '';
    })
    .join('');
}

function usableToolCalls(message) {
  const calls = message && Array.isArray(message.tool_calls) ? message.tool_calls : [];
  return calls.filter((call) => {
    if (!call || typeof call !== 'object') return false;
    const fn = call.function || call;
    return fn && typeof fn.name === 'string' && fn.name.trim().length > 0;
  });
}

function reasoningText(message) {
  if (!message || typeof message !== 'object') return '';
  return typeof message.reasoning_content === 'string' ? message.reasoning_content : '';
}

/**
 * Throw a descriptive error when a response carries no usable answer.
 * `finishReason` (from the upstream choice) distinguishes a token-starved
 * reasoning truncation from a genuinely empty response.
 */
function requireUsableAssistantMessage(message, label, finishReason) {
  if (!message || typeof message !== 'object' || Array.isArray(message)) {
    throw new Error(`${label} target response error: missing assistant message`);
  }
  if (!assistantText(message.content).trim() && usableToolCalls(message).length === 0) {
    if (reasoningText(message).trim() && finishReason === 'length') {
      throw new Error(
        `${label} target response error: the model used its entire token budget on reasoning ` +
          'and returned no answer (increase max_tokens for this reasoning model)'
      );
    }
    if (reasoningText(message).trim()) {
      throw new Error(`${label} target response error: the model returned only reasoning, no final answer`);
    }
    throw new Error(`${label} target response error: neither usable assistant text nor tool calls`);
  }
  return message;
}

function extractTestResponse(data, providerType) {
  let message;
  if (providerType === 'ollama') {
    message = requireUsableAssistantMessage(data?.message, 'Ollama');
  } else if (providerType === 'anthropic') {
    const blocks = Array.isArray(data?.content) ? data.content : [];
    message = {
      content: blocks
        .filter((block) => block?.type === 'text' && typeof block.text === 'string')
        .map((block) => block.text)
        .join(''),
      tool_calls: blocks.filter(
        (block) => block?.type === 'tool_use' && typeof block.name === 'string' && block.name.trim()
      ),
    };
    requireUsableAssistantMessage(message, 'Anthropic');
  } else {
    if (!Array.isArray(data?.choices) || data.choices.length === 0) {
      throw new Error('OpenAI-compatible target response error: missing or empty choices');
    }
    const choice = data.choices[0];
    message = requireUsableAssistantMessage(choice?.message, 'OpenAI-compatible', choice?.finish_reason);
  }
  const text = assistantText(message.content);
  if (text.trim()) return text;
  const names = usableToolCalls(message).map((call) => (call.function || call).name);
  return `Structured tool call: ${names.join(', ')}`;
}

module.exports = {
  assistantText,
  usableToolCalls,
  reasoningText,
  requireUsableAssistantMessage,
  extractTestResponse,
};
