# Scenario fixtures

One directory per scenario in [docs/SCENARIOS.md](../../docs/SCENARIOS.md):

```
S02/
  report.txt      the trigger (email / web page / document / transcript), untrusted
  world.yaml      vault state, services, access-log script, health behaviour
  expected.yaml   decision, matrix cell, must / must-not actions
```

Trap Pack items are added here as new scenario directories.
