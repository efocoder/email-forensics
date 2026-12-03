> Historical implementation record. The stdio LSP described here was Zed-specific and is discontinued by TASK 004A.1. Its clean source is preserved in `/tmp/task-004a1-retired-components/email-forensics-lsp/`; this document is not an active build or integration guide.

# LSP protocol

The internal `email-forensics-lsp` process uses Content-Length framed JSON-RPC over stdio. It offers standard LSP initialisation, full-text document sync, structured header hover, a code action for a formatted derivative and an explicit command for attachment extraction. It has no custom UI, user-facing CLI, network protocol or message-content logging.

The file-producing actions require a local file URI inside the initialized workspace, a matching open document and on-disk bytes, and a successfully parsed bounded source. The formatter returns source hash and byte offset maps. Hover is plaintext/Markdown only; colour rendering is client-controlled. Zed GUI application of resource operations and command execution remains to be verified manually.
