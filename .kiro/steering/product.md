# InjectGuard — Product Steering

## Purpose
InjectGuard is an open-source indirect prompt injection scanner for AI agent tool outputs. It analyses text returned from external sources — emails, web pages, support tickets, files, API responses — and flags content that attempts to hijack an AI agent's behaviour.

## Problem
AI agents that read external content are vulnerable to indirect prompt injection: malicious instructions embedded in documents, web pages, or emails that the agent processes. These attacks can redirect the agent, exfiltrate data, impersonate system roles, or trigger unintended tool calls. No lightweight, embeddable, zero-dependency scanner exists for Node.js.

## Users
- Developers building AI agents who want to gate untrusted content before passing it to an LLM
- Security teams auditing AI pipelines for injection vulnerabilities
- Researchers studying prompt injection patterns

## Value Proposition
Drop-in `scan(text)` call with zero dependencies, deterministic output, and actionable per-finding advice. Works in Node.js, in the browser, and from the CLI.

## Goals
- Catch the most impactful injection patterns with low false-positive rate on real-world content
- Provide structured JSON output that is easy to integrate into any pipeline
- Run fully offline — no network calls, no telemetry, no secrets
- Be auditable: all detection logic is plain regex in one file

## Non-Goals
- Replace a full LLM-based guardrail system
- Achieve zero false negatives on adversarially obfuscated inputs
- Handle binary file parsing (PDF, DOCX) — callers extract text first
