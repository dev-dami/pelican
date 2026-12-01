# Architecture decision records

One file per decision that is costly to reverse. Each record states the context, the options with
their evidence, the decision and its consequences. Records are not edited after acceptance except
to mark them superseded; a new decision gets a new number.

| # | decision | status |
|---|---|---|
| [0001](0001-agent-density.md) | Agent density: per-turn exec, CPU+RAM admission, freeze parks | accepted (v0.2) |
| [0002](0002-programmable-runtime.md) | Programmable runtime: instances as environments, harness adapters, lifecycle, profiles, scheduler, networking, limits, secrets, plugs | accepted (design gate v0.3–v0.5) |
