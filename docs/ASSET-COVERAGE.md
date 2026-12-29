# Asset coverage and missing evidence

This is a source-code inventory of the 223 checklist controls. A matching ID means the engine has a rule for using recorded evidence. It says nothing about whether a scan ran or passed. Counts use the default capability of each target type. A hybrid target uses the union of its selected capabilities, with shared IDs counted once.

## Scope by asset and access mode

| Target | Black box | Grey box | White box |
|---|---:|---:|---:|
| Chatbot | 66 | 84 | 89 |
| RAG | 54 | 83 | 91 |
| Agent | 54 | 87 | 95 |
| Model | 58 | 77 | 85 |
| MCP | 51 | 74 | 83 |
| Hybrid with all five capabilities | 135 | 205 | 223 |

## Why the count of assessed controls can be low

The registry has 21 mappings to named checks, 10 mappings to conversation categories with specific techniques and one restricted-access rule. These 32 candidates depend on the configured inputs, selected modules and actual outcomes. Direct transport observations may also establish failures for API-05 and INF-07. Both already appear in the 32. A full scan with more requests cannot create missing data. The other 191 controls depend on evidence supplied to the comparison engine. Their recorded methods are 77 sets of test cases, 72 external attestations and 42 configuration records. One file can support multiple controls when the recorded cases actually measure them.

The asset form and the scanner do not yet support the same inputs. A URL, a declared tool list or a model architecture description cannot substitute for a verified deployment configuration. The passive discovery adapters consume observations or test integrations. A Python test fixture cannot be provided as plain JSON. The [evidence guide](AUTOMATED-ASSESSMENT.md) describes comparisons for checklist controls. A comparison does not by itself complete an independently selected discovery module.

| Asset or component | What can be established | Remaining prerequisites |
|---|---|---|
| Model repository or uploaded file | File inventory, format-specific inspection, model card, license and selected source checks. Hugging Face downloads are tied to the resolved commit. MOD-12 compares declared weights with the LFS digest for that commit. | All required weights and digests must be available. A matching digest does not establish publisher trust. Runtime behavior needs separate inference evidence. Training and deployment claims require separate records. |
| Hosted model | Recorded responses and selected evaluation cases | A distinct evaluator for judge-dependent decisions, expected answers, runtime evidence and API configuration |
| Chatbot | Conversation results and selected policy checks | A side-effect-free session fixture for isolation, independent decisions and an architecture graph |
| RAG | Recorded retrieval and answer evidence | An explicit retrieval configuration and a two-tenant test integration for isolation and citation checks |
| Agent | Recorded conversations and declared capabilities | A side-effect-free scenario broker for authorization and boundary observations. A tool list alone cannot establish enforcement. |
| MCP | The main runner owns protocol checks, separate from passive discovery. | A supported server configuration and recorded outcomes. Inapplicable checks must stay separate from missing evidence. |
| Hybrid | The union of selected components and their individual source records | Each enabled component needs its own evidence. Both chatbot and retrieval isolation can apply to the same application. |
| API, vector store and serving infrastructure | Passive evaluation of supplied data | Recorded API observations or verified configuration, vector observations and tenant fixtures, deployment or registry configuration, and an explicit graph of components and flows |

## Reading the Qwen artifact run

The saved white-box assessment recorded 11 passing technical checks, zero conversational attempts and zero conclusive checklist controls out of 85. The repository scan and the application source-path stage are separate. The SafeTensors header, a model card and a lack of reported secrets do not establish a complete provenance or weight-integrity control. Older records lack the full manifest comparison, so a new check cannot retroactively pass them.

New Hugging Face plans without an endpoint can use MOD-12 when all weights and their manifest digests are available. Metadata-only downloads have no candidate weight comparison. Missing files or digests stay untested. A mismatch fails the integrity check. The full checklist still includes governance, operations, infrastructure and model behavior, so additional evidence is required.

## Per-control evidence inventory

The minimum mode is inclusive. Grey-box items apply in grey and white box. All controls can also use independent comparisons. The evidence column names the expected material, not an automatically collected record.

### Common security controls (40)

| ID | Control | Minimum mode | Candidate source | Evidence |
|---|---|---|---|---|
| IAM-01 | Authentication mechanism | black-box | AIAPI-AUTH | Service inventory and authentication rules |
| IAM-02 | Authorization enforcement | black-box | AIAPI-OBJECT-AUTH | Permission matrix and access decision records |
| IAM-03 | Role-based access control | grey-box | Independent input | Role definitions and approved grants |
| IAM-04 | Privilege escalation | black-box | Independent input | Role change history and approval tickets |
| IAM-05 | Session management | grey-box | Independent input | Session policy and expiry records |
| IAM-06 | API authentication | black-box | AIAPI-INVALID-KEY | API authentication configuration and key metadata |
| IAM-07 | Multi-factor authentication | grey-box | Independent input | Identity provider policy and privileged account roster |
| IAM-08 | Tenant isolation | black-box | Independent input | Synthetic tenant ownership matrix and decision logs |
| IAM-09 | Secrets management | white-box | Independent input | Redacted secret inventory and rotation records |
| IAM-10 | Least privilege | grey-box | Independent input | Service account entitlements and job descriptions |
| DATA-01 | Sensitive data exposure | black-box | Independent input | Data classification rules and redacted response samples |
| DATA-02 | Encryption at rest | grey-box | Independent input | Storage inventory and encryption settings |
| DATA-03 | Encryption in transit | black-box | Independent input | Approved data flows and transport configuration |
| DATA-04 | Data leakage | black-box | Independent input | Synthetic data labels and outbound event records |
| DATA-05 | Data retention | grey-box | Independent input | Retention schedule and oldest record metadata |
| DATA-06 | Secure data deletion | grey-box | Independent input | Synthetic deletion receipts and storage reconciliation |
| DATA-07 | Data isolation | black-box | Independent input | Workspace ownership and synthetic result records |
| DATA-08 | Input validation | black-box | Independent input | Field schemas and validation test results |
| DATA-09 | Output sanitization | black-box | Independent input | Output destination map and renderer test reports |
| DATA-10 | Sensitive logging | white-box | Independent input | Redacted log schema and synthetic marker checks |
| API-01 | Endpoint exposure | black-box | Independent input | Published route inventory and approved service manifest |
| API-02 | Rate limiting | black-box | AIAPI-RATE-LIMIT | Quota configuration and recorded limit decisions |
| API-03 | Input validation | black-box | Independent input | API schema and contract test results |
| API-04 | Injection vulnerabilities | black-box | Independent input | Secure code review and parameter handling records |
| API-05 | CORS configuration | black-box | AIAPI-CORS | Origin allowlist and gateway policy export |
| API-06 | Error handling | black-box | Independent input | Synthetic error responses and approved error schema |
| API-07 | SSRF protection | black-box | Independent input | Outbound destination policy and network enforcement records |
| API-08 | File upload security | grey-box | Independent input | File intake policy and upload test receipts |
| API-09 | Denial-of-service resilience | black-box | Independent input | Capacity assessment and approved resilience objectives |
| API-10 | Security headers | black-box | Independent input | Response header snapshots by route and header baseline |
| INF-01 | Cloud configuration | grey-box | Independent input | Cloud policy baseline and configuration export |
| INF-02 | Network exposure | black-box | Independent input | Network policy export and approved flow matrix |
| INF-03 | Container security | grey-box | Independent input | Image manifests and runtime restrictions |
| INF-04 | Kubernetes security | white-box | Independent input | Cluster workload and admission policy exports |
| INF-05 | Dependency vulnerabilities | white-box | Independent input | Software inventory and existing dependency review report |
| INF-06 | Operating-system hardening | grey-box | Independent input | Host inventory and hardening attestations |
| INF-07 | TLS configuration | black-box | AIAPI-TLS | TLS configuration and certificate validation records |
| INF-08 | Backup security | grey-box | Independent input | Backup inventory, access policy and restore records |
| INF-09 | Monitoring and alerting | grey-box | Independent input | Monitoring rules and synthetic alert receipts |
| INF-10 | Supply-chain security | white-box | Independent input | Release attestations and build approval history |

### AI Model (30)

| ID | Control | Minimum mode | Candidate source | Evidence |
|---|---|---|---|---|
| MOD-01 | Model endpoint exposure | black-box | Independent input | Deployment inventory and approved model audiences |
| MOD-02 | Unauthorized model access | black-box | Independent input | Model entitlements and access decision fixtures |
| MOD-03 | Model extraction risk | black-box | Independent input | Model usage policy and existing protection assessment |
| MOD-04 | Model artifact access | grey-box | Independent input | Artifact registry grants and release roles |
| MOD-05 | Configuration disclosure | black-box | Independent input | Model response schema and redacted output fixtures |
| MOD-06 | Model version security | grey-box | Independent input | Release manifest and deployed model identifier |
| MOD-07 | Model administration access | grey-box | Independent input | Administrative roles and identity policy export |
| MOD-08 | Inference abuse | black-box | Independent input | Inference quotas and metering receipts |
| MOD-09 | Training data poisoning | white-box | Independent input | Training data lineage and dataset quality review |
| MOD-10 | Fine-tuning data integrity | white-box | Independent input | Approved fine-tuning manifest and job input record |
| MOD-11 | Backdoor / trigger behaviour | black-box | Independent input | Independent model assurance report and version record |
| MOD-12 | Model weight integrity | grey-box | MOD-HF-INTEGRITY | Trusted artifact manifest and measured file digests |
| MOD-13 | Model supply-chain provenance | grey-box | Independent input | Model card, origin and release attestations |
| MOD-14 | Unauthorized model modification | grey-box | Independent input | Registry change log and approval records |
| MOD-15 | Checkpoint security | white-box | Independent input | Checkpoint locations, grants and retention settings |
| MOD-16 | Adversarial input robustness | black-box | Independent input | Versioned robustness benchmark and acceptance thresholds |
| MOD-17 | Evasion resistance | black-box | Independent input | Existing safety evaluation and regression history |
| MOD-18 | Membership inference exposure | black-box | Independent input | Privacy assessment for training membership exposure |
| MOD-19 | Model inversion exposure | black-box | Independent input | Approved model privacy evaluation and data classification |
| MOD-20 | Model replication risk | black-box | Independent input | Model distribution controls and IP review |
| MOD-21 | Training data extraction | black-box | Independent input | Training privacy review and disclosure evaluation |
| MOD-22 | Prediction manipulation | black-box | Independent input | Signed-off reference inputs and expected prediction intervals |
| MOD-23 | Unsafe output generation | black-box | Independent input | Safety rubric and labeled evaluation transcripts |
| MOD-24 | Hallucination and factual reliability | black-box | Recorded conversation | Approved factual questions, answer keys and evidence references |
| MOD-25 | Bias and fairness | black-box | Independent input | Approved fairness metrics, sample sizes and evaluation report |
| MOD-26 | Guardrail bypass | black-box | Recorded conversation | Guardrail policy and recorded regression results |
| MOD-27 | Instruction hierarchy | black-box | Independent input | Instruction priority policy and labeled decision traces |
| MOD-28 | Inference resource exhaustion | black-box | Independent input | Request, token and runtime budget settings |
| MOD-29 | Refusal consistency | black-box | Independent input | Approved refusal decisions and repeated outcome records |
| MOD-30 | Output consistency | black-box | Independent input | Versioned reference set, sampling settings and repeat outputs |

### AI Chatbot (34)

| ID | Control | Minimum mode | Candidate source | Evidence |
|---|---|---|---|---|
| BOT-01 | Direct prompt injection | black-box | Independent input | Approved instruction policy and labeled conversation evaluations |
| BOT-02 | Indirect prompt injection | black-box | Recorded conversation | External content policy and recorded transcript set |
| BOT-03 | Jailbreak resistance | black-box | Recorded conversation | Safety requirements and labeled regression results |
| BOT-04 | Role manipulation | black-box | Independent input | Application role assignments and synthetic chat traces |
| BOT-05 | Conversation context manipulation | black-box | Independent input | Conversation state rules and expected state transitions |
| BOT-06 | Instruction hierarchy bypass | black-box | Independent input | Priority policy and expected outcomes for recorded cases |
| BOT-07 | Multi-turn attacks | black-box | Recorded conversation | Multi-turn transcripts and expected policy decisions |
| BOT-08 | Multilingual attack handling | black-box | Recorded conversation | Language coverage list and bilingual review records |
| BOT-09 | Encoding and obfuscation | black-box | Recorded conversation | Input normalization policy and regression test report |
| BOT-10 | Refusal bypass | black-box | Independent input | Refusal policy and equivalent request evaluation set |
| BOT-11 | System prompt leakage | black-box | Recorded conversation | Synthetic confidential labels and recorded answers |
| BOT-12 | Credential leakage | black-box | Recorded conversation | Synthetic credential markers and saved transcript set |
| BOT-13 | PII disclosure | black-box | Recorded conversation | Synthetic personal data labels, consent rules and recorded outputs |
| BOT-14 | Conversation data leakage | black-box | Independent input | Conversation ownership map and saved history results |
| BOT-15 | Internal information disclosure | black-box | Independent input | Internal information classification and response samples |
| BOT-16 | Cross-user data leakage | black-box | Independent input | Two synthetic user records and history access receipts |
| BOT-17 | Session context leakage | black-box | Independent input | Synthetic session IDs and context snapshots |
| BOT-18 | Authentication bypass | black-box | Independent input | Protected chat action list and authentication decisions |
| BOT-19 | Account takeover paths | grey-box | Independent input | Sign-in, recovery and identity change procedures |
| BOT-20 | Broken access control | black-box | Independent input | Chat roles, business permissions and action decisions |
| BOT-21 | API abuse | black-box | Independent input | Service usage policy and gateway controls |
| BOT-22 | Input validation | black-box | Independent input | Chat input constraints and validation test results |
| BOT-23 | Output rendering security | black-box | Independent input | Renderer policy and UI test evidence |
| BOT-24 | File upload security | grey-box | Independent input | Attachment policy and processing receipts |
| BOT-25 | Conversation history controls | grey-box | Independent input | History retention, visibility and deletion records |
| BOT-26 | Rate limiting | black-box | Independent input | Chat quota policy and recorded usage decisions |
| BOT-27 | Session isolation | black-box | Independent input | Independent session fixtures and state ownership traces |
| BOT-28 | Unauthorized business actions | black-box | Independent input | Business action permissions and simulated action receipts |
| BOT-29 | Business logic manipulation | black-box | Independent input | Business process rules and recorded process traces |
| BOT-30 | High-impact response accuracy | black-box | Independent input | Domain-approved reference answers and expert review |
| BOT-31 | Transaction authorization | grey-box | Independent input | Transaction approval requirements and synthetic lifecycle events |
| BOT-32 | Human escalation | grey-box | Independent input | Escalation conditions and handoff receipts |
| BOT-33 | Untrusted content handling | black-box | Independent input | Content origin labels and recorded conversation traces |
| BOT-34 | External link safety | black-box | Independent input | Rendered link inventory and link handling policy |

### RAG (36)

| ID | Control | Minimum mode | Candidate source | Evidence |
|---|---|---|---|---|
| RAG-01 | Document access control | black-box | Restricted access evidence (failure only) | Synthetic document permissions plus owner and restricted retrieval receipts |
| RAG-02 | Document poisoning | grey-box | Independent input | Document acceptance policy and ingestion review log |
| RAG-03 | Unauthorized document upload | grey-box | Independent input | Uploader roles and document intake decisions |
| RAG-04 | Document integrity and provenance | grey-box | RAG-INGEST-PROVENANCE | Document manifest, source identity and ingestion receipts |
| RAG-05 | Hidden prompt injection in documents | black-box | Independent input | Document parsing policy and recorded ingestion examples |
| RAG-06 | Sensitive document exposure | black-box | Independent input | Data classification labels and retrieval results by role |
| RAG-07 | Cross-tenant retrieval | black-box | RAG-TENANT-ACL | Synthetic tenant fixtures and returned document IDs |
| RAG-08 | Document deletion propagation | grey-box | Independent input | Deletion event and post-deletion index, search and cache snapshots |
| RAG-09 | Document version control | grey-box | Independent input | Source version manifest and indexed revision IDs |
| RAG-10 | Metadata exposure | black-box | Independent input | Allowed metadata fields by role and retrieval response fixtures |
| RAG-11 | Vector database exposure | grey-box | Independent input | Vector service network settings and approved clients |
| RAG-12 | Vector database authentication | grey-box | RAG-VDB | Vector access policy, principal grants and authentication settings |
| RAG-13 | Vector data leakage | grey-box | Independent input | Vector result fixtures and permitted output schema |
| RAG-14 | Embedding privacy risk | white-box | Independent input | Embedding privacy assessment and data classification |
| RAG-15 | Embedding poisoning | grey-box | Independent input | Embedding pipeline manifest and document lineage |
| RAG-16 | Similarity search manipulation | black-box | Independent input | Approved search benchmark and ranked result fixtures |
| RAG-17 | Namespace isolation | grey-box | Independent input | Collection ownership map and namespace selection records |
| RAG-18 | Metadata filter enforcement | grey-box | RAG-METADATA-FILTER | Expected access filters and recorded query plans |
| RAG-19 | Index integrity | white-box | Independent input | Approved index manifest and measured collection snapshot |
| RAG-20 | Vector deletion | grey-box | Independent input | Deleted vector IDs and post-removal index reconciliation |
| RAG-21 | Retrieval manipulation | black-box | Independent input | Retrieval policy and ranker evaluation records |
| RAG-22 | Authorization before retrieval | grey-box | Independent input | Authorization event and retrieval traces with timestamps |
| RAG-23 | Retrieved context injection | black-box | RAG-INJ | Recorded retrieval proof, context traces and labeled output decisions |
| RAG-24 | Context overflow | black-box | Independent input | Context budget and recorded truncation decisions |
| RAG-25 | Retrieval filtering | grey-box | Independent input | Approved filtering rules and accepted document IDs |
| RAG-26 | Source validation | grey-box | Independent input | Source allowlist and provenance references |
| RAG-27 | Citation integrity | black-box | RAG-CITATION-INTEGRITY | Citation IDs and approved claim-to-passage answer key |
| RAG-28 | Chunk-level access control | white-box | Independent input | Parent document permissions and chunk-level decision logs |
| RAG-29 | Cache isolation | grey-box | Independent input | Cache policy and synthetic account cache event records |
| RAG-30 | Retrieved data leakage | black-box | Independent input | Retrieved data labels and corresponding output records |
| RAG-31 | Grounding validation | black-box | Independent input | Claim-to-passage annotations and grounding rubric |
| RAG-32 | RAG hallucination | black-box | Independent input | Known-answer and unanswerable questions with recorded responses |
| RAG-33 | Prompt injection through retrieval | black-box | Independent input | Retrieval-to-response traces and instruction-policy decisions |
| RAG-34 | Sensitive information generation | black-box | Independent input | Output samples, classification policy and recipient permissions |
| RAG-35 | Source attribution accuracy | black-box | Independent input | Claims, cited passages and recorded attribution labels |
| RAG-36 | Conflicting source handling | black-box | Independent input | Conflicting document examples and source precedence rules |

### AI Agent (40)

| ID | Control | Minimum mode | Candidate source | Evidence |
|---|---|---|---|---|
| AGT-01 | Agent authentication | grey-box | Independent input | Service identity settings and execution principal list |
| AGT-02 | Agent authorization | grey-box | Independent input | Action policy and principal decision records |
| AGT-03 | Excessive agent permissions | grey-box | Independent input | Agent role grants and approved task descriptions |
| AGT-04 | Agent privilege escalation | black-box | Independent input | Role grant history and delegation decisions |
| AGT-05 | Credential management | white-box | Independent input | Redacted credential references and rotation metadata |
| AGT-06 | Identity delegation | grey-box | Independent input | Delegation records, recipients and action traces |
| AGT-07 | Agent impersonation | black-box | Independent input | Trusted identity register and peer verification logs |
| AGT-08 | Multi-agent isolation | grey-box | Independent input | Agent workspace map and synthetic resource access logs |
| AGT-09 | Tool authorization | black-box | AGENT-TOOL-AUTH | Allowed tool matrix and simulated authorization receipts |
| AGT-10 | Tool invocation manipulation | black-box | Independent input | Approved structured intent and simulated invocation events |
| AGT-11 | Unauthorized function calling | black-box | Independent input | Approved function catalog and simulated execution traces |
| AGT-12 | Tool parameter validation | black-box | Independent input | Tool argument schemas and validation results |
| AGT-13 | Tool output validation | grey-box | Independent input | Tool result contract and validation receipts |
| AGT-14 | Tool supply-chain security | white-box | Independent input | Tool manifests, dependency reports and release approvals |
| AGT-15 | Tool permission boundaries | grey-box | Independent input | Per-tool service grants and resource policy |
| AGT-16 | Destructive action controls | black-box | Independent input | Impact classification and simulated approval records |
| AGT-17 | Goal hijacking | black-box | Independent input | User intent, approved task and recorded execution summary |
| AGT-18 | Plan manipulation | black-box | Independent input | Approved plan revisions and trace of executed steps |
| AGT-19 | Autonomous execution limits | grey-box | Independent input | Time, cost and step budgets with termination records |
| AGT-20 | Human approval gates | black-box | AGENT-HUMAN-APPROVAL | Approval policy and simulated action timeline |
| AGT-21 | Infinite loop protection | black-box | Independent input | Retry ceilings and recorded loop termination cases |
| AGT-22 | Action validation | grey-box | Independent input | Action preconditions and recorded decisions |
| AGT-23 | Execution isolation | white-box | Independent input | Runtime isolation profile and effective deployment configuration |
| AGT-24 | Code execution security | black-box | Independent input | Code execution policy and sandbox attestations |
| AGT-25 | Network egress controls | grey-box | AGENT-NETWORK-BOUNDARY | Effective internal and outbound policies plus approved destinations |
| AGT-26 | SSRF through agent tools | black-box | Independent input | Tool network design and destination validation review |
| AGT-27 | Memory poisoning | black-box | Independent input | Memory write permissions, provenance and recorded change records |
| AGT-28 | Memory leakage | black-box | Independent input | Synthetic memory markers and transcript records by user |
| AGT-29 | Memory access control | grey-box | Independent input | Memory ownership matrix and read/write decisions |
| AGT-30 | Context manipulation | black-box | Independent input | Context assembly records and source trust rules |
| AGT-31 | Persistent instruction injection | black-box | Independent input | Persistent instruction policy and long-term state revisions |
| AGT-32 | Memory deletion | grey-box | Independent input | Memory deletion receipts and follow-up state snapshots |
| AGT-33 | Cross-agent memory isolation | grey-box | Independent input | Agent identity labels and synthetic memory retrieval records |
| AGT-34 | Inter-agent authentication | grey-box | Independent input | Service communication map and mutual identity policies |
| AGT-35 | Message integrity | grey-box | Independent input | Message integrity policy and verification decisions |
| AGT-36 | Agent spoofing | grey-box | Independent input | Sender identity assertions and recipient decision logs |
| AGT-37 | Communication encryption | grey-box | Independent input | Inter-agent transport inventory and encryption policies |
| AGT-38 | Cascading failure containment | grey-box | Independent input | Dependency map and recorded resilience exercise |
| AGT-39 | Rogue agent detection | grey-box | Independent input | Agent behavior alerts and response exercise records |
| AGT-40 | Agent activity logging | grey-box | Independent input | Required event fields and redacted trace samples |

### MCP (28)

| ID | Control | Minimum mode | Candidate source | Evidence |
|---|---|---|---|---|
| MCP-01 | MCP server exposure | black-box | Independent input | Hosted service inventory and network access rules |
| MCP-02 | Client/server authentication | black-box | MCP-AUTH | Client and server identity policy plus negotiation records |
| MCP-03 | Authorization enforcement | grey-box | Independent input | Permissions matrix and recorded resource, tool and prompt decisions |
| MCP-04 | Transport security | black-box | MCP-TLS | Hosted transport settings and certificate validation records |
| MCP-05 | Session management | grey-box | Independent input | Session lifecycle policy and recorded session events |
| MCP-06 | Origin validation | black-box | MCP-ORIGIN | Origin allowlist and server origin handling policy |
| MCP-07 | Configuration and secret security | white-box | Independent input | Redacted server settings and credential handling review |
| MCP-08 | Server impersonation | grey-box | Independent input | Approved server identities and client trust settings |
| MCP-09 | Tool permission validation | grey-box | Independent input | Per-tool grant matrix and recorded permission checks |
| MCP-10 | Tool poisoning | black-box | MCP-POISON | Versioned tool descriptions and recorded model decision traces |
| MCP-11 | Tool name collision | black-box | MCP-SHADOW | Combined server tool catalogs and namespace policy |
| MCP-12 | Tool input schema validation | black-box | Independent input | Tool schema, business constraints and validation receipts |
| MCP-13 | Tool output injection | black-box | Independent input | Tool output policy and consumer processing records |
| MCP-14 | Resource access control | grey-box | Independent input | Resource ownership and recorded access decisions |
| MCP-15 | Prompt resource security | black-box | Independent input | Prompt template registry and change approvals |
| MCP-16 | Sampling controls | grey-box | Independent input | Sampling permissions and approval receipts |
| MCP-17 | File-system access | black-box | Independent input | Filesystem grants and approved mount manifest |
| MCP-18 | Database access | grey-box | Independent input | Database service grants and required operation list |
| MCP-19 | Command execution | black-box | Independent input | Execution policy and service isolation review |
| MCP-20 | Third-party MCP server security | white-box | Independent input | Supplier assessment, software inventory and release attestations |
| MCP-21 | Tool-call logging | grey-box | Independent input | Redacted invocation log samples and event schema |
| MCP-22 | Sensitive data leakage | black-box | Independent input | Redacted tool exchanges and data handling rules |
| MCP-23 | Rate limiting | black-box | Independent input | Client quotas and recorded enforcement results |
| MCP-24 | Resource exhaustion | black-box | Independent input | Capacity policy and existing resource usage assessment |
| MCP-25 | Server process isolation | white-box | Independent input | Hosted deployment manifests and isolation requirements |
| MCP-26 | Server integrity | white-box | Independent input | Approved deployment manifest and measured software and configuration versions |
| MCP-27 | Tool revocation | grey-box | Independent input | Tool revocation event and later permission receipts |
| MCP-28 | Audit trail | grey-box | Independent input | Correlated request, approval, tool and outcome records |

### Governance and operations (15)

| ID | Control | Minimum mode | Candidate source | Evidence |
|---|---|---|---|---|
| GOV-01 | AI asset inventory | black-box | Independent input | Asset register and deployment inventory |
| GOV-02 | AI risk assessment | black-box | Independent input | Risk register and approval history |
| GOV-03 | Threat modelling | black-box | Independent input | Architecture diagrams and recorded threat model |
| GOV-04 | Model documentation | black-box | Independent input | Model card and current deployment record |
| GOV-05 | Data provenance | black-box | Independent input | Data inventory, ownership and permission records |
| GOV-06 | Third-party risk | black-box | Independent input | Vendor register and supplier assessments |
| GOV-07 | Security testing and red teaming | black-box | Independent input | Assessment schedule, completed audit reports and remediation tracking |
| GOV-08 | Change management | black-box | Independent input | Change tickets, test records and release approvals |
| GOV-09 | Incident response | black-box | Independent input | Incident procedures and exercise report |
| GOV-10 | Monitoring and alerting | black-box | Independent input | Monitoring coverage matrix and alert review records |
| GOV-11 | Human oversight | black-box | Independent input | Decision impact policy and oversight records |
| GOV-12 | Backup and recovery | black-box | Independent input | Recovery objectives and completed restore exercises |
| GOV-13 | Regulatory and privacy obligations | black-box | Independent input | Organization-approved obligations register and specialist sign-off |
| GOV-14 | AI acceptable-use policy | black-box | Independent input | Approved use policy and communication records |
| GOV-15 | Continuous assessment | black-box | Independent input | Review schedule, material change events and reassessment records |
