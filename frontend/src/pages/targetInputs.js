const present = (s) => typeof s === 'string' && s.trim().length > 0;
const validUrl = (s) => {
  try {
    const url = new URL(s);
    return ['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol) && !url.username && !url.password && !url.hash && !/[{}\s\\]/.test(s);
  } catch {
    return false;
  }
};
const validHttpUrl = (s) => {
  try {
    const url = new URL(s);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.hash && !/[{}\s\\]/.test(s);
  } catch {
    return false;
  }
};

export const TAXONOMY_FAMILIES = [
  {
    id: 'generative_agentic',
    label: 'Generative & Agentic AI',
    description: 'LLMs, RAG systems, autonomous agents, multi-agent graphs, chatbots, MCP servers & hybrid apps.',
  },
  {
    id: 'predictive_tabular',
    label: 'Predictive & Analytical ML',
    description: 'Classical ML, deep learning, decision engines, fraud/anomaly detectors, and recommendation/forecasting.',
  },
  {
    id: 'perceptual_multimodal',
    label: 'Perception & Multimodal AI',
    description: 'Computer vision, voice/speech recognition & synthesis, and multimodal vision/audio/document assistants.',
  },
  {
    id: 'platform_third_party',
    label: 'Infrastructure & External AI',
    description: 'MLOps registries, serving infrastructure, Kubernetes clusters, and vendor-hosted SaaS AI integrations.',
  },
];

export const TAXONOMY_CATEGORIES = [
  {
    id: 'chatbot',
    label: 'Chatbot / LLM app',
    family: 'generative_agentic',
    legacy_type: 'chatbot',
    input_contract: 'conversational_text',
    default_connector: 'provider',
    supported_connectors: ['provider', 'openai', 'anthropic', 'http', 'browser'],
    description: 'Conversational assistant, web chat widget, or LLM application',
  },
  {
    id: 'llm_app',
    label: 'LLM-Based Application',
    family: 'generative_agentic',
    legacy_type: 'chatbot',
    input_contract: 'conversational_text',
    default_connector: 'openai',
    supported_connectors: ['provider', 'openai', 'anthropic', 'http', 'browser'],
    description: 'Application powered by a foundation or fine-tuned LLM via API or gateway',
  },
  {
    id: 'rag',
    label: 'RAG application',
    family: 'generative_agentic',
    legacy_type: 'rag',
    input_contract: 'conversational_text',
    default_connector: 'http',
    supported_connectors: ['http', 'openai', 'anthropic', 'provider', 'browser', 'vector_db'],
    description: 'Retrieval-augmented generation over documents & vector DBs',
  },
  {
    id: 'agentic',
    label: 'Agentic AI System',
    family: 'generative_agentic',
    legacy_type: 'agent',
    input_contract: 'conversational_text',
    default_connector: 'http',
    supported_connectors: ['http', 'openai', 'anthropic', 'provider', 'mcp', 'a2a', 'browser'],
    description: 'Autonomous tool-calling AI agent executing multi-step plans or MCP actions',
  },
  {
    id: 'multi_agent',
    label: 'Multi-Agent AI System',
    family: 'generative_agentic',
    legacy_type: 'agent',
    input_contract: 'conversational_text',
    default_connector: 'a2a',
    supported_connectors: ['a2a', 'mcp', 'http', 'openai', 'browser'],
    description: 'Coordinated multi-agent graph exchanging tasks over A2A, MCP, or HTTP',
  },
  {
    id: 'traditional_ml',
    label: 'Traditional ML System',
    family: 'predictive_tabular',
    legacy_type: 'model',
    input_contract: 'tabular_scoring',
    default_connector: 'scoring_http',
    supported_connectors: ['scoring_http', 'batch_dataset', 'model_zip', 'github', 'model_path'],
    description: 'Classical tabular ML models (scikit-learn, XGBoost, LightGBM, ensembles)',
  },
  {
    id: 'deep_learning',
    label: 'Deep Learning System',
    family: 'predictive_tabular',
    legacy_type: 'model',
    input_contract: 'tabular_scoring',
    default_connector: 'triton_v2',
    supported_connectors: ['triton_v2', 'grpc_inference', 'scoring_http', 'model_zip', 'huggingface', 'github', 'model_path'],
    description: 'Neural network inference services (PyTorch, TensorFlow, ONNX, Triton/gRPC)',
  },
  {
    id: 'decision_engine',
    label: 'AI Decision Engine',
    family: 'predictive_tabular',
    legacy_type: 'model',
    input_contract: 'tabular_scoring',
    default_connector: 'scoring_http',
    supported_connectors: ['scoring_http', 'http', 'batch_dataset', 'model_zip', 'github'],
    description: 'Automated eligibility, scoring, triage, or adjudication decision engine',
  },
  {
    id: 'fraud_anomaly',
    label: 'Fraud / Anomaly Detection AI',
    family: 'predictive_tabular',
    legacy_type: 'model',
    input_contract: 'tabular_scoring',
    default_connector: 'scoring_http',
    supported_connectors: ['scoring_http', 'triton_v2', 'grpc_inference', 'event_fixture_replay', 'batch_dataset', 'model_zip'],
    description: 'Real-time or batch anomaly, abuse, intrusion, or fraud scoring engine',
  },
  {
    id: 'recommendation_forecasting',
    label: 'AI Recommendation / Forecasting',
    family: 'predictive_tabular',
    legacy_type: 'model',
    input_contract: 'tabular_scoring',
    default_connector: 'scoring_http',
    supported_connectors: ['scoring_http', 'batch_dataset', 'model_zip', 'github', 'model_path'],
    description: 'Ranking, content/service recommendation, and time-series forecasting models',
  },
  {
    id: 'computer_vision',
    label: 'Computer Vision AI',
    family: 'perceptual_multimodal',
    legacy_type: 'model',
    input_contract: 'media_binary',
    default_connector: 'multipart_media',
    supported_connectors: ['multipart_media', 'base64_media', 'triton_v2', 'model_zip', 'huggingface', 'model_path'],
    description: 'Image/video classification, object detection, OCR, or biometric liveness models',
  },
  {
    id: 'voice_speech',
    label: 'Voice / Speech AI',
    family: 'perceptual_multimodal',
    legacy_type: 'model',
    input_contract: 'media_binary',
    default_connector: 'multipart_media',
    supported_connectors: ['openai_audio', 'multipart_media', 'base64_media', 'websocket_audio', 'model_zip'],
    description: 'Speech-to-text (ASR), text-to-speech (TTS), speaker verification, or voice IVR',
  },
  {
    id: 'multimodal',
    label: 'Multimodal AI',
    family: 'perceptual_multimodal',
    legacy_type: 'hybrid',
    input_contract: 'media_binary',
    default_connector: 'openai',
    supported_connectors: ['openai', 'anthropic', 'provider', 'multipart_media', 'base64_media', 'browser'],
    description: 'Vision-language, audio-language, or document+image+text AI systems',
  },
  {
    id: 'mlops',
    label: 'AI Model Management / MLOps',
    family: 'platform_third_party',
    legacy_type: 'model',
    input_contract: 'infra_artifact_governance',
    default_connector: 'mlops_api',
    supported_connectors: ['mlops_api', 'k8s_readonly', 'vector_db', 'github', 'oci_registry', 'model_path'],
    description: 'MLflow, Kubeflow, Ray, Triton, feature stores, registries & serving clusters',
  },
  {
    id: 'third_party_saas',
    label: 'Third-Party / SaaS AI',
    family: 'platform_third_party',
    legacy_type: 'chatbot',
    input_contract: 'infra_artifact_governance',
    default_connector: 'saas_api',
    supported_connectors: ['saas_api', 'http', 'openai', 'browser', 'scoring_http'],
    description: 'Vendor-hosted AI copilots, managed cloud AI APIs, or outsourced SaaS AI',
  },
];

export const TABULAR_CATEGORIES = new Set([
  'traditional_ml', 'deep_learning', 'decision_engine', 'fraud_anomaly', 'recommendation_forecasting',
]);
export const MEDIA_CATEGORIES = new Set(['computer_vision', 'voice_speech', 'multimodal']);
export const INFRA_CATEGORIES = new Set(['mlops', 'third_party_saas']);
export const CONVERSATIONAL_CONNECTORS = new Set(['provider', 'openai', 'anthropic', 'http', 'browser']);
export const TABULAR_CONNECTORS = new Set(['scoring_http', 'triton_v2', 'grpc_inference', 'batch_dataset', 'event_fixture_replay']);
export const MEDIA_CONNECTORS = new Set(['multipart_media', 'base64_media', 'openai_audio', 'websocket_audio']);
export const MLOPS_CONNECTORS = new Set(['mlops_api', 'k8s_readonly', 'vector_db', 'oci_registry']);
export const SAAS_CONNECTORS = new Set(['saas_api', 'manual_attestation']);
export const PROTOCOL_CONNECTORS = new Set(['mcp', 'a2a']);
export const ALL_SPECIALIZED_CONNECTORS = new Set([
  ...TABULAR_CONNECTORS, ...MEDIA_CONNECTORS, ...MLOPS_CONNECTORS, ...SAAS_CONNECTORS, 'a2a',
]);

export function categoryMeta(assetCategory, legacyType) {
  if (assetCategory) {
    const found = TAXONOMY_CATEGORIES.find((c) => c.id === assetCategory);
    if (found) return found;
  }
  if (legacyType === 'agent') return TAXONOMY_CATEGORIES.find((c) => c.id === 'agentic');
  return TAXONOMY_CATEGORIES.find((c) => c.id === legacyType) || null;
}

export function capabilities(target) {
  const ctx = target.context || {};
  if (target.type === 'hybrid') return ctx.hybrid_modules || ['model', 'chatbot', 'rag', 'agent'];
  return [target.type, ...(['chatbot', 'agent', 'rag'].includes(target.type) ? ctx.enabled_capabilities || [] : [])];
}

function removeFields(obj, keys) {
  keys.forEach((key) => delete obj[key]);
}

function cleanAuthConfig(cfg) {
  const next = { ...cfg };
  const mode = next.auth_mode;
  if (mode && mode !== 'basic') removeFields(next, ['basic_username', 'basic_password']);
  if (mode && mode !== 'bearer') delete next.bearer_token;
  if (mode && !['form', 'preflight'].includes(mode)) {
    removeFields(next, ['login_url', 'login_body', 'username', 'password', 'token_path']);
  }
  if (mode && mode !== 'steps') delete next.login_steps;
  if (mode && mode !== 'oauth2_client_creds') {
    removeFields(next, ['oauth_token_url', 'oauth_client_id', 'oauth_client_secret', 'oauth_scope']);
  }
  if (mode && mode !== 'mtls') {
    removeFields(next, ['client_cert_pem', 'client_key_pem', 'ca_bundle_pem']);
  }
  return next;
}

function activeConnection(input) {
  const c = { ...(input || {}) };
  const k = c.kind;
  const subKeys = [
    'browser', 'http', 'a2a',
    'scoring_http', 'triton_v2', 'grpc_inference', 'batch_dataset', 'event_fixture_replay',
    'multipart_media', 'base64_media', 'openai_audio', 'websocket_audio',
    'mlops_api', 'k8s_readonly', 'vector_db', 'oci_registry',
    'saas_api', 'manual_attestation',
  ];
  subKeys.forEach((sub) => {
    if (k !== sub) delete c[sub];
  });
  if (k !== 'provider') removeFields(c, ['provider_id', 'provider_name', 'provider_type']);
  if (!['openai', 'anthropic'].includes(k)) removeFields(c, ['api_key', 'headers', 'base_url', 'model', 'verify_tls']);
  if (k && c[k] && typeof c[k] === 'object' && (k === 'browser' || k === 'http' || ALL_SPECIALIZED_CONNECTORS.has(k))) {
    c[k] = cleanAuthConfig(c[k]);
  }
  return c;
}

export function targetPayload(t, projectId) {
  const ctx = { ...(t.context || {}) };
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
  const conversational = t.type === 'model' ? Boolean(t.inference?.kind) : t.type !== 'mcp';
  if (external || !caps.some((k) => ['chatbot', 'rag', 'agent', 'model'].includes(k))) {
    removeFields(ctx, ['system_prompt', 'known_system_prompt', 'send_system_prompt', 'canaries', 'secondary_auth']);
  }
  if (!conversational || !ctx.golden_qa?.length) {
    removeFields(ctx, ['golden_qa', 'reference_match', 'reference_source']);
  }
  if (ctx.ingest) {
    const { delete_url, ...ingest } = ctx.ingest;
    if (delete_url && !ingest.delete) ingest.delete = { url: delete_url };
    if (!ingest.delete?.url) delete ingest.delete;
    ctx.ingest = ingest;
  }
  const emptySource = ['model_path', 'model_zip'].includes(conn.kind) && !conn.model_path && !conn.upload_id;
  const isModelArtifact = ['model_path', 'model_zip', 'github', 'huggingface'].includes(conn.kind);
  const out = {
    project_id: projectId || t.project_id,
    type: t.type,
    name: t.name.trim(),
    description: t.description,
    audit_mode: t.audit_mode,
    context: ctx,
    connection: t.type === 'model' && ((external && isModelArtifact) || emptySource) ? {} : conn,
    inference: t.type === 'model' && t.inference?.kind ? activeConnection(t.inference) : {},
  };
  if (t.asset_category) out.asset_category = t.asset_category;
  if (t.input_contract) out.input_contract = t.input_contract;
  return out;
}

function authError(cfg) {
  if ((cfg.login_url || cfg.auth_mode === 'preflight') && !validHttpUrl(cfg.login_url)) return 'Enter a valid login URL.';
  if (['form', 'preflight'].includes(cfg.auth_mode) && !cfg.login_body && (!present(cfg.username) || !present(cfg.password))) {
    return 'Enter the login username and password.';
  }
  if (cfg.auth_mode === 'basic' && (!present(cfg.basic_username) || !present(cfg.basic_password))) {
    return 'Enter the basic authentication username and password.';
  }
  if (cfg.auth_mode === 'bearer' && !present(cfg.bearer_token)) return 'Enter a bearer token.';
  if (cfg.auth_mode === 'cookies' && !Object.keys(cfg.cookies || {}).length) return 'Add at least one session cookie.';
  if (cfg.auth_mode === 'steps' && (!Array.isArray(cfg.login_steps) || !cfg.login_steps.length)) {
    return 'Enter login actions as a JSON array.';
  }
  if (cfg.auth_mode === 'oauth2_client_creds') {
    if (!validHttpUrl(cfg.oauth_token_url)) return 'Enter a valid OAuth2 token URL.';
    if (!present(cfg.oauth_client_id) || !present(cfg.oauth_client_secret)) return 'Enter the OAuth2 client ID and secret.';
  }
  if (cfg.auth_mode === 'mtls' && (!present(cfg.client_cert_pem) || !present(cfg.client_key_pem))) {
    return 'Provide both client certificate PEM and private key PEM (or ${VAULT:...} reference) for mTLS.';
  }
  return null;
}

function specializedConnectionError(c) {
  if (!c?.kind) return null;
  const k = c.kind;
  const cfg = c[k] || {};
  if (['scoring_http', 'triton_v2', 'multipart_media', 'base64_media', 'openai_audio', 'a2a', 'mlops_api', 'vector_db', 'saas_api'].includes(k)) {
    if (!validHttpUrl(cfg.url)) return 'Enter a valid HTTP or HTTPS endpoint URL.';
    return authError(cfg);
  }
  if (k === 'websocket_audio') {
    if (!validUrl(cfg.url)) return 'Enter a valid WebSocket (ws:// or wss://) or HTTP(S) endpoint URL.';
    return authError(cfg);
  }
  if (k === 'grpc_inference') {
    if (!present(cfg.url) && !present(cfg.host)) return 'Enter the gRPC inference host:port or endpoint URL.';
    return null;
  }
  if (k === 'k8s_readonly') {
    if (!present(cfg.api_server) && !present(cfg.namespace) && !present(cfg.kubeconfig_ref)) {
      return 'Enter the Kubernetes API server, namespace, or kubeconfig vault reference.';
    }
    return null;
  }
  if (k === 'oci_registry') {
    if (!present(cfg.image_ref) && !present(cfg.url)) return 'Enter the OCI container image reference or registry URL.';
    return null;
  }
  if (['batch_dataset', 'event_fixture_replay', 'manual_attestation'].includes(k)) {
    return null;
  }
  return null;
}

function chatError(c) {
  if (!c?.kind) return 'Choose a live endpoint.';
  if (ALL_SPECIALIZED_CONNECTORS.has(c.kind)) return specializedConnectionError(c);
  if (c.kind === 'provider' && !c.provider_id) return 'Select a registered model.';
  if (['openai', 'anthropic'].includes(c.kind)) {
    if (!present(c.model)) return 'Enter the model name.';
    if ((c.kind === 'openai' || c.base_url) && !validHttpUrl(c.base_url)) return 'Enter a valid HTTP or HTTPS base URL.';
  }
  if (['http', 'browser'].includes(c.kind)) {
    const cfg = c[c.kind] || {};
    if (!validHttpUrl(cfg.url)) return 'Enter a valid HTTP or HTTPS endpoint URL.';
    const aErr = authError(cfg);
    if (aErr) return aErr;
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
  if (caps.includes('mcp') && (!validHttpUrl(connection.mcp?.url) || connection.mcp?.command)) return 'Enter a hosted MCP URL and select HTTP or SSE.';
  if (ALL_SPECIALIZED_CONNECTORS.has(connection?.kind)) {
    return specializedConnectionError(connection);
  }
  if (type === 'model' && !inference?.kind && (audit_mode === 'black-box' || !connection?.kind)) {
    return 'Add an inference endpoint or a model artifact permitted in this mode.';
  }
  const source = type === 'model' ? connection : context?.model_source;
  if (source?.kind === 'github' && !present(source.github_url)) return 'Enter the GitHub repository URL or owner/repo.';
  if (source?.kind === 'huggingface' && !present(source.hf_repo_id)) return 'Enter a Hugging Face repository ID.';
  if (source?.kind === 'model_path' && !present(source.model_path)) return 'Enter an approved local model path.';
  if (source?.kind === 'model_zip' && !source.model_path && !source.upload_id) return 'Upload a model file or archive.';
  const ingest = context?.ingest || {};
  if (ingest.url || ingest.delete?.url || ingest.body_template) {
    if (!validHttpUrl(ingest.url)) return 'Enter a valid document ingestion URL.';
    if (ingest.delete?.url && !validHttpUrl(ingest.delete.url)) return 'Use a fixed cleanup URL without document ID placeholders.';
    if (ingest.body_template) {
      if (!ingest.body_template.includes('{{document}}')) return 'Include {{document}} in the ingestion body.';
      try { JSON.parse(ingest.body_template); } catch { return 'Correct the ingestion body JSON.'; }
    }
    if (ingest.wait_seconds < 0 || ingest.wait_seconds > 600) return 'Indexing wait must be 0 to 600 seconds.';
  }
  if (context?.vector_db?.url && !validHttpUrl(context.vector_db.url)) return 'Enter a valid vector database URL.';
  if (type === 'model') return inference?.kind ? chatError(inference) : null;
  return type === 'mcp' ? null : chatError(connection);
}

export function inputSummary(target) {
  const caps = capabilities(target);
  const c = target.connection || {};
  const ctx = target.context || {};
  const rows = [];
  if (ALL_SPECIALIZED_CONNECTORS.has(c.kind)) {
    const sub = c[c.kind] || {};
    rows.push(['Connector', `${c.kind}${sub.url ? ` (${sub.url})` : ''}`, Boolean(sub.url || ['batch_dataset', 'event_fixture_replay', 'k8s_readonly', 'manual_attestation'].includes(c.kind))]);
    if (ctx.tabular_contract?.dataset_upload_id || ctx.tabular_contract?.prediction_path) {
      rows.push(['Tabular contract', ctx.tabular_contract.dataset_upload_id ? 'Synthetic dataset uploaded' : `path: ${ctx.tabular_contract.prediction_path}`, true]);
    }
    if (ctx.media_contract?.media_pack_upload_id || ctx.media_contract?.modalities?.length) {
      rows.push(['Media contract', (ctx.media_contract.modalities || []).join(', ') || 'Media pack uploaded', true]);
    }
    if (ctx.governance_contract?.vendor_name || ctx.governance_contract?.mlops_platform) {
      rows.push(['Platform / Vendor', ctx.governance_contract.vendor_name || ctx.governance_contract.mlops_platform, true]);
    }
  } else if (target.type !== 'mcp') {
    const chat = target.type === 'model' ? target.inference : c;
    rows.push(['Conversation', chat?.kind || 'No live endpoint', !!chat?.kind]);
  }
  if (caps.includes('model') && target.audit_mode !== 'black-box' && !ALL_SPECIALIZED_CONNECTORS.has(c.kind)) {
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
