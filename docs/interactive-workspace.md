# Investigate sign-in evidence and export Wazuh case handoffs

Open [case.html](../site/case.html) with a local web server.

This React and TypeScript case desk uses the existing sign-in fixture. Pin a failure and the successful sign-in, record an independent verification step, then export a decision with cited evidence. Sanitized Wazuh JSONL imports use only timestamp, rule ID, description and agent name. No manager credentials or live connection are needed.

## Rebuild the browser bundle

From the repository root in a clean checkout, run the following shell commands. The committed bundle runs without a build step.

```sh
cd site
npm install --no-save --no-package-lock esbuild@0.28.2 react@19.3.1 react-dom@19.3.1
npx esbuild case.tsx --bundle --minify --define:process.env.NODE_ENV='"production"' --outfile=case.js
```
