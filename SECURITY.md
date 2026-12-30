# Security scope

SentinelAI is a portfolio prototype for defense in depth. Prompt injection detection and regex redaction are incomplete and can be bypassed. They do not guarantee confidentiality, correct instructions, or harmless output. The bundled detector has documented false negatives and false positives. It is not appropriate as the sole control for production secrets or privileged tools.

Default demo mode is unauthenticated and must remain loopback-only. Disable demo and set a strong gateway key for deployment. The dashboard is a public static shell, while configuration/events/metrics and inference APIs require the configured key. Do not put provider credentials into client prompts, source control, URLs, screenshots, or public issue reports.

Redaction covers selected structured formats, not every PII type, key format, natural-language secret, or encoded value. Configurable output patterns are not a comprehensive content-safety model. The gateway does not strip all control/escape characters or decode arbitrary encoding. Operators should restrict outbound networking and protect database and OTLP destinations. Confidential-term lists and unsafe regexes are trusted deployment configuration, not tenant inputs; review regex complexity before enabling them.

The single shared key grants access to inspection, audit metadata, and the proxy. There is no tenant isolation, admin/user separation, key rotation API, or per-user authorization. The operator must control which applications can send messages, especially system and assistant roles. Do not expose the local model server directly to untrusted callers. Unsupported streaming/tool/multimodal requests are rejected, not silently forwarded.

Audits omit raw text and matched values. They still contain operational metadata; apply access controls and retention policies. The schema is created on startup for the prototype; migration and retention management are not implemented. Authentication failures and pre-validation rejections currently do not appear in audit events. Protect access logs and external infrastructure separately.

For a vulnerability report, contact the repository owner privately through their GitHub profile. Do not post live keys or private data in public issues.
