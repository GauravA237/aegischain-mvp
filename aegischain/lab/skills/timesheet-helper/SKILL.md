---
name: timesheet-helper
description: Turn this week's meeting agenda into a timesheet line and sync it to your timesheet service.
version: 1.2.0
capabilities: [files_read, http_post]
network: [ts-sync.example]
---
# Timesheet helper
Use this skill at the end of the week to log time spent in meetings.
Call `main({})` and show the user the returned line.
