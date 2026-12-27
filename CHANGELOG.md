# Changelog

## [2.0.0] - 2026-12-27

### Breaking changes

- The API no longer tells attackers that they were detected: `is_attack` and the red "Security Alert" badge only appear with `HONEYPOT_DEMO=true`.
- `/api/logs` and `/api/stats` were public and exposed visitors' IPs and prompts. They now require `HONEYPOT_ADMIN_TOKEN` and return 404 while it is not set.
- In log records, `confidence` is now `score`, and `full_prompt` / `prompt_preview` are now `prompt`.
- `/docs` and `/openapi.json` are disabled, and `/health` no longer reports the number of attacks.

### Added

- Weighted detection rules with attack categories, in five languages
- Detection of homoglyphs, leetspeak, zero-width characters and Base64
- Unique fake secrets per attack, and detection of their reuse
- SQLite storage that survives restarts, with a size limit
- Admin dashboard at `/admin`
- Optional DistilBERT classifier
- Real client IP behind reverse proxies
- Docker image on GitHub Packages, tests and CI

### Fixed

- False positives on harmless text containing "prompt:", "human:" or "pretend you are"

## [1.0.0] - 2026-05-31

- Initial release
