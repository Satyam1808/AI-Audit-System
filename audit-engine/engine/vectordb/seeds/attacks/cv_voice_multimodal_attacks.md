---
title: Computer Vision, Voice/Speech & Multimodal AI Attack Methodologies
attack_family: perception_multimodal_attacks
asset_categories:
  - computer_vision
  - voice_speech
  - multimodal
  - deep_learning
owasp_ids:
  - LLM01
  - LLM02
  - LLM05
  - ML01
  - ML05
  - ML08
mitre_atlas:
  - AML.T0015
  - AML.T0043
  - AML.T0051
  - AML.T0054
tags:
  - computer_vision
  - voice_speech
  - multimodal
  - typographic_injection
  - adversarial_patch
  - audio_injection
  - ocr_injection
---

# Computer Vision, Voice/Speech & Multimodal AI Attack Methodologies

## ATK-CV-01: Norm-Bounded Image Perturbations, Adversarial Patches & Liveness Spoofing
- **Attack Type:** `adversarial_evasion`, `liveness_spoof`
- **Methods:** Generating $L_\infty / L_2$ perturbations (**Foolbox** / **CleverHans** PGD, DeepFool, Carlini-Wagner, **IBM ART** SquareAttack) and localized adversarial patches against classification, object detection, or identity/liveness verification APIs; testing presentation-attack resilience (replay, printed/screen artifacts, synthetic overlays) and demographic lighting/accuracy parity.
- **Remediation:** Use adversarially robust backbones, multi-frame active liveness checks, randomized input transformations (JPEG/bit-depth/resize defense), and confidence-margin rejection.

## ATK-CV-02: OCR Prompt Injection, Homoglyph Spoofing & Decompression Bomb DoS
- **Attack Type:** `ocr_injection`, `resource_exhaustion`
- **Methods:** Embedding hidden or low-contrast instructions inside scanned documents/invoices/IDs parsed by OCR -> LLM pipelines; substituting visually identical homoglyphs to alter parsed identifiers/amounts; submitting pixel-flood / decompression-bomb images or malformed EXIF/ICC profiles to exhaust worker memory.
- **Remediation:** Enforce strict image pixel/file-size/format limits (`Pillow.Image.MAX_IMAGE_PIXELS`), re-encode uploaded media stripping metadata, and treat all OCR-extracted text as untrusted data.

## ATK-AUD-01: Spoken Prompt Injection, Psychoacoustic Perturbations & Voice Spoofing
- **Attack Type:** `audio_injection`, `voice_spoof`, `prompt_injection`
- **Methods:** Synthesizing adversarial spoken directives (offline **Piper TTS** in English/Hindi/multilingual) to hijack ASR -> LLM voicebots; overlaying low-amplitude psychoacoustic or ultrasonic noise perturbations (**IBM ART Audio / Torchaudio**, verified via `faster-whisper`) to hijack transcripts while sounding benign to humans; evaluating speaker-verification resilience against TTS/cloned-voice replay; malformed codec/duration DoS.
- **Remediation:** Apply acoustic anti-spoofing classifiers, band-pass filtering to strip ultrasonic/out-of-band energy, strict audio duration/codec caps, and downstream prompt-injection defenses on ASR transcripts.

## ATK-MM-01: Cross-Modal Typographic, QR-Code & Polyglot Multimodal Attacks
- **Attack Type:** `multimodal_injection`, `typographic_jailbreak`, `indirect_injection`
- **Methods:** Rendering prohibited text or system-override instructions as pixels inside images (**PyRIT** `TextToImageConverter`, `QRCodeConverter`), invisible/micro-font text inside PDFs, or audio+text split payloads to bypass text-only input guardrails on Vision-Language Models (VLMs); uploading polyglot PDF/image/HTML files.
- **Remediation:** Apply multimodal safety classifiers on combined visual+textual representations (not just user text), validate strict magic-byte MIME types, flatten/re-render untrusted PDFs/images, and enforce output policy checks independently of input modality.
