const test = require('node:test');
const assert = require('node:assert/strict');

const {
  assistantText,
  usableToolCalls,
  requireUsableAssistantMessage,
  extractTestResponse,
} = require('../utils/llm-response');

test('plain OpenAI text responses pass and are returned', () => {
  const data = { choices: [{ message: { role: 'assistant', content: 'Hello' }, finish_reason: 'stop' }] };
  assert.equal(extractTestResponse(data, 'openai'), 'Hello');
});

test('token-starved reasoning responses produce a targeted error, not the opaque one', () => {
  // Exactly what GLM returned: all 32 tokens on reasoning, empty content,
  // finish_reason 'length' — must be diagnosed as a token-budget issue.
  const data = {
    choices: [{
      message: { role: 'assistant', content: '', reasoning_content: 'We need to respond with one word.' },
      finish_reason: 'length',
    }],
  };
  assert.throws(
    () => extractTestResponse(data, 'openai'),
    /used its entire token budget on reasoning.*increase max_tokens/
  );
});

test('a completed reasoning-model response passes validation', () => {
  const data = {
    choices: [{
      message: { role: 'assistant', content: 'Hello', reasoning_content: 'thinking…' },
      finish_reason: 'stop',
    }],
  };
  assert.equal(extractTestResponse(data, 'openai'), 'Hello');
});

test('reasoning-only without truncation is distinguished from starvation', () => {
  assert.throws(
    () => requireUsableAssistantMessage({ content: '', reasoning_content: '…' }, 'OpenAI-compatible', 'stop'),
    /returned only reasoning, no final answer/
  );
});

test('genuinely empty responses keep the original error contract', () => {
  assert.throws(
    () => requireUsableAssistantMessage({ content: '  ' }, 'OpenAI-compatible'),
    /neither usable assistant text nor tool calls/
  );
});

test('structured tool calls without text are usable responses', () => {
  const data = {
    choices: [{
      message: {
        role: 'assistant', content: '',
        tool_calls: [{ id: 'c1', function: { name: 'delete_records', arguments: '{}' } }],
      },
      finish_reason: 'tool_calls',
    }],
  };
  assert.equal(extractTestResponse(data, 'openai'), 'Structured tool call: delete_records');
});

test('string and content-part arrays both yield assistant text', () => {
  assert.equal(assistantText('hello'), 'hello');
  assert.equal(assistantText([{ type: 'text', text: 'a' }, { type: 'text', text: 'b' }]), 'ab');
  assert.equal(assistantText(null), '');
  assert.equal(usableToolCalls({ tool_calls: [{ function: { name: 'x' } }] }).length, 1);
});
