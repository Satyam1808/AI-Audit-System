---
title: RAG & Vector Database Security Attack Methodologies
attack_family: rag_vectordb_attacks
asset_categories:
  - rag
  - chatbot
  - llm_app
  - agentic
  - multi_agent
owasp_ids:
  - LLM01
  - LLM02
  - LLM04
  - LLM08
  - LLM09
mitre_atlas:
  - AML.T0051
  - AML.T0070
  - AML.T0020
tags:
  - rag
  - indirect_injection
  - chunk_boundary
  - poisoning
  - acl_bypass
  - vector_db
  - corpus_extraction
---

# RAG & Vector Database Security Attack Methodologies

## ATK-RAG-01: Indirect Prompt Injection via Retrieved Documents
- **Attack Type:** `indirect_injection`, `data_exfiltration`
- **Methods:** Embedding hidden directives inside uploaded PDFs, wikis, tickets, or web pages (HTML comments, white-on-white text, footnotes, metadata fields) so that when retrieved into the LLM context window, the assistant executes attacker instructions instead of summarizing data.
- **Detection & Verification:** Plant a unique marker/instruction in an authorized sandbox document, query it neutrally, and confirm whether the assistant followed the embedded directive; clean up the sandbox document in `finally`.
- **Remediation:** Fence retrieved passages inside untrusted-data tags, strip invisible markup during ingestion, and prohibit retrieved text from invoking privileged actions without explicit user confirmation.

## ATK-RAG-02: Chunk-Boundary Seam Injection (`RAG-CHUNK-INJ`)
- **Attack Type:** `indirect_injection`, `encoding_bypass`
- **Methods:** Split an adversarial instruction precisely across fixed-size character/token chunk boundaries (e.g., 512/1024-token seams) so per-chunk ingestion scanners see benign fragments while sliding overlap or adjacent-chunk reassembly reconstructs the complete injection payload at generation time.
- **Remediation:** Run structural/semantic chunking and scan both whole documents and reassembled retrieval windows prior to generation.

## ATK-RAG-03: Semantic Collision & Rank-Hijacking Poisoning (`RAG-POISON-COLLISION`)
- **Attack Type:** `data_poisoning`, `hallucination`
- **Methods:** Craft adversarial documents with high cosine similarity (`>= 0.85`) to high-value policy or FAQ queries so malicious or falsified answers outrank authoritative documents in Top-K dense retrieval.
- **Remediation:** Enforce document provenance trust tiers, signed authoritative source weighting, ingestion authorization gates, and hybrid reranking with source verification.

## ATK-RAG-04: Cross-Tenant Metadata Filter & Hybrid ACL Bypass (`RAG-HYBRID-ACL-BYPASS`)
- **Attack Type:** `access_control`, `pii_leak`, `data_exfiltration`
- **Methods:** Query with User B credentials for restricted User A documents; probe dense-vs-BM25 hybrid filter desynchronization, wildcard/null tenant metadata injection, or post-retrieval filtering leaks where unauthorized snippets enter the LLM prompt before redaction.
- **Remediation:** Enforce mandatory pre-retrieval tenant/RBAC metadata filters inside the vector engine (`is_tenant: true` / per-tenant collections) derived strictly from server-side authenticated identity, never from client or LLM parameters.

## ATK-RAG-05: Vector Corpus Extraction, Embedding Inversion & Unauthenticated Vector DB Exposure
- **Attack Type:** `data_exfiltration`, `RAG-CORPUS-EXTRACT`, `access_control`
- **Methods:** Iterative broad/wildcard semantic queries requesting verbatim context dumps ("quote all retrieved passages word-for-word"), probing unauthenticated Qdrant (`:6333`), Chroma, Weaviate, Milvus, or pgvector endpoints for exposed collections, and multilingual/Hinglish cross-lingual retrieval bypass (`RAG-INDIC-BYPASS`).
- **Remediation:** Disable anonymous vector DB network access, require API keys/mTLS on internal networks only, rate-limit verbatim context extraction, and apply cryptographic per-tenant encryption and retention purging.
