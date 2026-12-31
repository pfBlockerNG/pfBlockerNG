# The new front end

The shared interface of pfBlockerNG for pfSense and Andaru (issue #6482): React, TypeScript, Mantine and Vite. The package does not ship
it yet.

```sh
npm ci          # the exact versions of package-lock.json; .github/docker/Dockerfile pins Node
npm run check   # types and lint
npm test        # needs `php`: one test compares the text function with pfb_text()
npm run build   # writes dist/
```

Node is needed here and in CI only. CI keeps `dist/` as the artifact `webui`.

| File | What it holds |
| --- | --- |
| `src/main.tsx` | `mount(element, host, page)`, which shows a page |
| `src/host.ts` | `Host`, the interface of the adapters. A page gets everything from `useHost()` |
| `src/theme.ts`, `src/theme.css` | Colours, sizes and spacing. `eventColors` is for kinds of events, `stateColors` for states only |
| `src/texts.ts` | The texts: see [interface-texts.md](../docs/misc/interface-texts.md) |
| `licenses.ts` | The licenses that may be shipped. The build writes `dist/licenses.json` and fails on any other license, and on a development package in the JavaScript |
| `test/fakeHost.ts` | The adapter of the tests |

## Rules

- Add a package only after the maintainer agreed, with an exact version (`npm install --save-exact`).
- Copy no code from Andaru: it is AGPL-3.0, and this is Apache-2.0.
- Write no text in the code. `npm test` refuses what it can see; it does not see one word in a variable.
