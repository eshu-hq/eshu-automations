# Contributing to eshu-automations

Contributions to `eshu-automations` are welcome. This repository is a TypeScript and Node.js project with zero runtime dependencies.

## Prerequisites

- **Node.js 22+** (`engines.node >=22.0.0` in [`package.json`](package.json))
- **npm** (uses `package-lock.json` for reproducible installs)

## Local Setup and Checks

Install dependencies and run the same checks as [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
npm ci
npm run typecheck
npm test
npm run build
```

To remove build output:

```bash
npm run clean
```

If you modify [`Dockerfile`](Dockerfile) or packaging configuration, also verify the container image build and CLI entrypoint:

```bash
docker build -t eshu-automations:ci-test .
docker run --rm eshu-automations:ci-test --help
```

## Project Conventions

- **Zero runtime dependencies:** keep `dependencies` empty in [`package.json`](package.json) and rely on Node.js 22 built-ins (`fetch`, `node:http`, `node:crypto`, `node:test`, `node:assert/strict`).
- **Strict TypeScript:** all source and test files must pass `npm run typecheck` under [`tsconfig.json`](tsconfig.json) (`strict: true`).
- **License headers:** include the SPDX header at the top of TypeScript files:
  ```ts
  // SPDX-License-Identifier: MIT
  // Copyright (c) 2026 eshu-hq
  ```
- **Module boundaries:**
  - Add new automations under `src/automations/<domain>/` using `EshuClient` and returning typed, sink-agnostic JSON.
  - Add new delivery sinks under `src/sinks/<tool>.ts` and wire CLI options in [`src/cli.ts`](src/cli.ts).
- **Tests:** add or update unit tests in [`test/automations.test.ts`](test/automations.test.ts) (or another `test/*.test.ts` file) using `node:test` with mocked `fetch` or local `node:http` servers so tests run offline without a live Eshu instance.

## Pull Requests

1. Open an issue first for substantial features or architectural changes.
2. Keep pull requests focused and include tests for new behavior or bug fixes.
3. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages (for example, `feat(security): ...`, `fix: ...`, `docs: ...`).
4. Ensure `npm run typecheck`, `npm test`, and `npm run build` pass before requesting review.

## Security

Do not report security vulnerabilities in public GitHub issues. Report them privately through [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new) and follow the organization policy in [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md).

## License

By contributing to this repository, you agree that your contributions will be licensed under the [MIT License](LICENSE).
