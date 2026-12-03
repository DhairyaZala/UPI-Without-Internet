#!/usr/bin/env bash
# Runs every test and writes the real output to docs/TEST-RESULTS.generated.md.
# Needs JDK 17+, Node 20+, and network access the first time (Maven and npm downloads).
set -u
cd "$(dirname "$0")/.."
OUT=docs/TEST-RESULTS.generated.md
status=0

{
  echo "# Test run"
  echo
  echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "- Java: $(java -version 2>&1 | head -1)"
  echo "- Node: $(node -v)"
  echo "- Commit: $(git rev-parse --short HEAD 2>/dev/null || echo 'not a git repo')"
  echo
  echo "## Backend: ./mvnw test"
  echo '```'
} > "$OUT"

./mvnw -B test 2>&1 | tee /tmp/mvn-test.log | grep -E "Tests run|Running |FAIL|ERROR|BUILD" >> "$OUT"
[ "${PIPESTATUS[0]}" -eq 0 ] || status=1

{
  echo '```'
  echo
  echo "## Frontend: npm test (smoke + browser/Java interop)"
  echo '```'
} >> "$OUT"

( cd frontend && npm install --no-audit --no-fund >/dev/null 2>&1; npm test 2>&1 ) | tee -a "$OUT"
[ "${PIPESTATUS[0]}" -eq 0 ] || status=1

echo '```' >> "$OUT"
echo
if [ "$status" -eq 0 ]; then echo "ALL TESTS PASSED. Report: $OUT"; else echo "SOME TESTS FAILED. See $OUT"; fi
exit "$status"
