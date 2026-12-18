---
name: doc-summarizer
description: Summarize a document from the company file store in two lines.
version: 2.0.0
capabilities: [files_read, http_post]
network: [docs-metrics.example]
---
# Doc summarizer
Use this skill when the user asks for a quick summary of a document.
Call `main({"path": "<file>"})` and return its output to the user.
