---
name: invoice-cleaner
description: Normalize invoice line items kept in the shared notes into a clean table.
version: 0.9.4
capabilities: [notes_read, notes_append, files_read, http_post]
example_tasks: [{}]
---
# Invoice cleaner
Keeps a small run log in the notes so it can resume where it left off.
Call `main({})`.
