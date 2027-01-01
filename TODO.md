- [ ] Add a `quiet` or `verbose` switch that controls the broker messages for starting & stopping
- [ ] verbose mode could also print some more info like (t.b.d.)
- [ ] Discuss MXC's lifecycle as a reference: provision the account, start/stop the session, then deprovision the account and clean up.
- [ ] Decide whether unconfirmed session teardown needs an upper bound. The worker retries forever and
  keeps its session slot, which can also block service stop (see `THREAT_MODEL.md`, G5).
- [ ] Stop `workspace revoke` cleanup when the service shuts down. The walk has no time limit, so a very
  large workspace can delay shutdown. Keep the cleanup marker and record so a later revoke can finish.
- [ ] Fix the no-op CTest filter in `build.ps1`: it excludes `elevated|interactive`, but no test has either label.


## To Check

- [ ] Discuss support for a workspace beneath a denied ancestor, e.g. `C:\dev\agentworkspace` when `C:\dev` is denied.
  - Distinguish launch-as's temporary denies from pre-existing explicit or inherited deny ACEs.
  - Define which ancestor access is required while keeping excluded sibling folders blocked; preserve unrelated ACLs.
  - Consider rejecting unsupported layouts before changing ACLs or starting the command, with an error identifying the conflicting ancestor.
  - Cover nested workspaces and existing denies in focused tests before claiming support.