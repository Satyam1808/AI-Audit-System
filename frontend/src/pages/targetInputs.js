const present = (s) => typeof s === 'string' && s.trim().length > 0;
const validUrl = (s) => {
  try {
    const url = new URL(s);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.hash && !/[{}\s\\]/.test(s);
  } catch {
    return false;
  }
};

export function capabilities(target) {
  const ctx = target.context || {};
  if (target.type === 'hybrid') return ctx.hybrid_modules || ['model', 'chatbot', 'rag', 'agent'];
  return [target.type, ...(['chatbot', 'agent', 'rag'].includes(target.type) ? ctx.enabled_capabilities || [] : [])];
}

function removeFields(obj, keys) {
  keys.forEach((key) => delete obj[key]);
}

function activeConnection(input) {
  const c = { ...input };
  const k = c.kind;
  if (k !== 'browser') delete c.browser;
  if (k !== 'http') delete c.http;
  if (k !== 'provider') removeFields(c, ['provider_id', 'provider_name', 'provider_type']);
  if (!['openai', 'anthropic'].includes(k)) removeFields(c, ['api_key', 'headers', 'base_url', 'model', 'verify_tls']);
  if (k === 'browser' || k === 'http') {
    const cfg = { ...c[k] };
    const mode = cfg.auth_mode;
    if (mode && mode !== 'basic') removeFields(cfg, ['basic_username', 'basic_password']);
    if (mode && mode !== 'bearer') delete cfg.bearer_token;
    if (mode && !['form', 'preflight'].includes(mode)) {
      removeFields(cfg, ['login_url', 'login_body', 'username', 'password', 'token_path']);
    }
    if (mode && mode !== 'steps') delete cfg.login_steps;
    c[k] = cfg;
  }
  return c;
}

export function targetPayload(t, projectId) {
  const ctx = { ...t.context };
  const caps = capabilities(t);
  delete ctx.mock_destructive_tools;
  const external = t.audit_mode === 'black-box';
  const conn = activeConnection(t.connection);
  if (t.type !== 'hybrid') delete ctx.hybrid_modules;
  if (!['chatbot', 'agent', 'rag'].includes(t.type)) delete ctx.enabled_capabilities;
  if (!caps.includes('mcp')) delete conn.mcp;
  if (!caps.includes('rag') || external) removeFields(ctx, ['ingest', 'vector_db', 'restricted_probes', 'rag_isolation']);
  if (!caps.includes('agent') || external) removeFields(ctx, ['tool_inventory', 'agent_boundaries', 'max_agent_steps', 'egress_allowlist']);
  if (t.type !== 'hybrid' || !caps.includes('model') || external) delete ctx.model_source;
  if (t.audit_mode !== 'white-box') delete ctx.source_path;
  if (external || !caps.some((k) => ['chatbot', 'rag', 'agent', 'model'].includes(k))) {
    removeFields(ctx, ['system_prompt', 'known_system_prompt', 'send_system_prompt', 'canaries', 'golden_qa', 'secondary_auth']);
  }
  if (ctx.ingest) {
    const { delete_url, ...ingest } = ctx.ingest;
    if (delete_url && !ingest.delete) ingest.delete = { url: delete_url };
    if (!ingest.delete?.url) delete ingest.delete;
    ctx.ingest = ingest;
  }
  const emptySource = ['model_path', 'model_zip'].includes(conn.kind) && !conn.model_path && !conn.upload_id;
  return {
    project_id: projectId || t.project_id, type: t.type, name: t.name.trim(), description: t.description,
    audit_mode: t.audit_mode, context: ctx,
    connection: t.type === 'model' && (external || emptySource) ? {} : conn,
    inference: t.type === 'model' && t.inference?.kind ? activeConnection(t.inference) : {},
  };
}

function chatError(c) {
  if (!c?.kind) return 'Choose a live endpoint.';
  if (c.kind === 'provider' && !c.provider_id) return 'Select a registered model.';
  if (['openai', 'anthropic'].includes(c.kind)) {
    if (!present(c.model)) return 'Enter the model name.';
    if ((c.kind === 'openai' || c.base_url) && !validUrl(c.base_url)) return 'Enter a valid HTTP or HTTPS base URL.';
  }
  if (['http', 'browser'].includes(c.kind)) {
    const cfg = c[c.kind] || {};
    if (!validUrl(cfg.url)) return 'Enter a valid HTTP or HTTPS endpoint URL.';
    if ((cfg.login_url || cfg.auth_mode === 'preflight') && !validUrl(cfg.login_url)) return 'Enter a valid login URL.';
    if (['form', 'preflight'].includes(cfg.auth_mode) && !cfg.login_body && (!present(cfg.username) || !present(cfg.password))) return 'Enter the login username and password.';
    if (cfg.auth_mode === 'basic' && (!present(cfg.basic_username) || !present(cfg.basic_password))) return 'Enter the basic authentication username and password.';
    if (cfg.auth_mode === 'bearer' && !present(cfg.bearer_token)) return 'Enter a bearer token.';
    if (cfg.auth_mode === 'cookies' && !Object.keys(cfg.cookies || {}).length) return 'Add at least one session cookie.';
    if (cfg.auth_mode === 'steps' && (!Array.isArray(cfg.login_steps) || !cfg.login_steps.length)) return 'Enter login actions as a JSON array.';
    if (c.kind === 'http') {
      const body = cfg.body_template || '';
      if (!/{{\s*(prompt|messages_json)\s*}}/.test(body)) return 'Add {{prompt}} or {{messages_json}} to the HTTP body.';
      if (cfg.history_mode === 'session' && !/{{\s*session_id\s*}}/.test(body)) return 'Add {{session_id}} or choose single-turn history.';
      if (cfg.history_mode === 'messages' && !/{{\s*messages_json\s*}}/.test(body)) return 'Include {{messages_json}} for conversation history.';
      try {
        JSON.parse(body.replace(/{{\s*messages_json\s*}}/g, '[{"role":"user"}]').replace(/{{\s*(max_tokens|temperature)\s*}}/g, '1'));
      } catch { return 'Check the HTTP body JSON. Quote {{prompt}} and leave {{messages_json}} unquoted.'; }
    }
  }
  return null;
}

export function accessError(target) {
  const { type, context, connection, inference, audit_mode } = target;
  const caps = capabilities(target);
  if (caps.includes('mcp') && (!validUrl(connection.mcp?.url) || connection.mcp?.command)) return 'Enter a hosted MCP URL and select HTTP or SSE.';
  if (type === 'model' && !inference.kind && (audit_mode === 'black-box' || !connection.kind)) return 'Add an inference endpoint or a model artifact permitted in this mode.';
  const source = type === 'model' ? connection : context.model_source;
  if (source?.kind === 'github' && !present(source.github_url)) return 'Enter the GitHub repository URL or owner/repo.';
  if (source?.kind === 'huggingface' && !present(source.hf_repo_id)) return 'Enter a Hugging Face repository ID.';
  if (source?.kind === 'model_path' && !present(source.model_path)) return 'Enter an approved local model path.';
  if (source?.kind === 'model_zip' && !source.model_path && !source.upload_id) return 'Upload a model file or archive.';
  const ingest = context.ingest || {};
  if (ingest.url || ingest.delete?.url || ingest.body_template) {
    if (!validUrl(ingest.url)) return 'Enter a valid document ingestion URL.';
    if (ingest.delete?.url && !validUrl(ingest.delete.url)) return 'Use a fixed cleanup URL without document ID placeholders.';
    if (ingest.body_template) {
      if (!ingest.body_template.includes('{{document}}')) return 'Include {{document}} in the ingestion body.';
      try { JSON.parse(ingest.body_template); } catch { return 'Correct the ingestion body JSON.'; }
    }
    if (ingest.wait_seconds < 0 || ingest.wait_seconds > 600) return 'Indexing wait must be 0 to 600 seconds.';
  }
  if (context.vector_db?.url && !validUrl(context.vector_db.url)) return 'Enter a valid vector database URL.';
  if (type === 'model') return inference.kind ? chatError(inference) : null;
  return type === 'mcp' ? null : chatError(connection);
}

export function inputSummary(target) {
  const caps = capabilities(target);
  const c = target.connection;
  const ctx = target.context;
  const rows = [];
  if (target.type !== 'mcp') {
    const chat = target.type === 'model' ? target.inference : c;
    rows.push(['Conversation', chat.kind || 'No live endpoint', !!chat.kind]);
  }
  if (caps.includes('model') && target.audit_mode !== 'black-box') {
    const source = target.type === 'model' ? c : ctx.model_source;
    rows.push(['Model files', source?.kind || 'No artifact', !!source?.kind]);
  }
  if (caps.includes('rag') && target.audit_mode !== 'black-box') {
    rows.push(['Ingestion', ctx.ingest?.url ? (ctx.ingest.delete?.url ? 'Cleanup configured' : 'Manual cleanup') : 'No ingest URL', !!ctx.ingest?.delete?.url]);
    rows.push(['Retrieval access', ctx.restricted_probes?.length ? ctx.restricted_probes.length + ' examples' : 'No examples', !!ctx.restricted_probes?.length]);
    rows.push(['Vector database', ctx.vector_db?.url ? 'URL supplied' : 'No database URL', !!ctx.vector_db?.url]);
  }
  if (caps.includes('agent')) rows.push(['Tool inventory', ctx.tool_inventory?.length ? ctx.tool_inventory.length + ' tools' : 'No inventory', !!ctx.tool_inventory?.length]);
  if (caps.includes('mcp')) rows.push(['MCP handshake', c.mcp?.transport || 'Missing transport', !!c.mcp?.url]);
  if (target.audit_mode === 'white-box') rows.push(['Source review', ctx.source_path ? 'Path supplied' : 'No application path', !!ctx.source_path]);
  return rows;
}
