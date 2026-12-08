# jwtscan — project notes

## User preferences
- Commits: do NOT add `Co-Authored-By: Devin` or "Generated with Devin" trailers — user wants plain commits under their own identity (Farhad <farhad.programmer@gmail.com>)

## Project
- Web-based JWT security testing tool: Flask GUI (port 5150) + standalone `jwtcore.py` library
- Repo: https://github.com/FarhadEbrahimi/jwtscan (public)
- Deps: flask, requests, cryptography, gmpy2 (gmpy2 needed only for RSA pubkey recovery)
- Possible future work: Dockerfile, CLI mode, GitHub Actions CI with mock-server tests
