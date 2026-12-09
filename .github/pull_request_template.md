## Summary

- What changed and why:

## Verification Checklist

- [ ] `npm run typecheck` passed cleanly
- [ ] `npm run lint:boundaries` passed cleanly (no cycles or layer violations)
- [ ] `npm run lint:readability` passed cleanly
- [ ] `npm run build:schemas` passed with 0 drift
- [ ] `npm test` passed cleanly with zero external network calls in unit tests
- [ ] Error messages follow the 3-part contract (`What`, `Why`, `Fix`) and use `src/errors/codes.ts`
