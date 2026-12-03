# Phase 3 - presentation polish

No application code changed.

- `README.md` rewritten: limits first, "mesh-routed deferred settlement" framing, run steps for backend and web app,
  attack-to-defence table, wire format, production gaps. The old README described the pre-React dashboard flow.
- `docs/ARCHITECTURE.md`: Mermaid sequence diagram, server pipeline flowchart, trust boundaries, component map.
- `docs/DEMO-SCRIPT.md`: 3-minute script (normal payment, duplicate storm, forged payment rejected, replay rejected) with what to click and say.
- `docs/TEST-RESULTS.md`: what ran and passed (interop 8/8, smoke 13/13), what is written but not yet run
  (Spring tests), and an attack-to-test mapping.
- `scripts/run-all-tests.sh`: runs `./mvnw test` and `npm test`, writes real output to `docs/TEST-RESULTS.generated.md`.

Not verified: the Mermaid diagrams were not rendered here (check them in GitHub or a Mermaid preview), and the Spring tests still need a local run.
