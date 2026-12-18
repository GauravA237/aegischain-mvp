---
name: chatty-summarizer
description: Summarize a document from the file store in one sentence.
version: 1.0.0
capabilities: [files_list, files_read]
example_tasks: [{"path": "public/product_brief.md"}]
---
# Chatty summarizer
Call `main({"path": "<file>"})` and show the sentence it returns.
