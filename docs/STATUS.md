# Status

## Milestone 1 – Checking the findings ✔ (15.12.2026)
Result in `docs/BEFUNDE.md`. Key corrections to the concept:
- The settings key is `SIMPLE_JWT`. `refresh` checks neither user nor policy itself, so the middleware has to.
- No auth-plugin slot in `invitation-register-form`, so the plugin must hide it itself.
- Rollout: denylist all refresh tokens instead of emptying the table.
- Resource note: the lab host has 2 CPUs / 4 GB RAM. The full lab (Taiga + 2× Tine + Playwright) is tight.
