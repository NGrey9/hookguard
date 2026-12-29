# Contributing to HookGuard

Thank you for contributing to HookGuard!

## Requirements
- Node.js `>= 24.0.0` (native TypeScript strip-types, zero `npm install` needed!)
- Python `>= 3.11` with Playwright Chromium (for browser subpath audit)

## Local Verification
```bash
npm test
python tests/playwright-subpath-audit.py
```

## Guidelines
- Keep `"dependencies": {}` and `"devDependencies": {}` strictly empty.
- Never introduce `innerHTML`, `outerHTML`, `document.write`, or external network calls in `docs/`.
- Keep all GitHub Actions pinned to full 40-hex commit SHAs.
