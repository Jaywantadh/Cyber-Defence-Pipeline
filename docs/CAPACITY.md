# Simulator & Single-Worker Capacity Report (Phase 2D)

## Observed Load Test Results
- **20 events/s x 120 s**:
  - Steady-state throughput (last 60 s): `1107` events / `60 s` = **18.45 events/s** (`92.2%` of target, < 95%).
  - Backlog depth grew from `7` (t=5s) to `179` (t=120s), `errors=0`, `drain_seconds=0.000`.
  - Cause: single-worker serialized `process_event` (`~18-33 ms` including SQLite WAL commit + hash chain + correlation) plus Windows `time.sleep` timer granularity (`~15.6 ms` tick) yields a `~54 ms` effective cycle period (`~18.5 events/s` ceiling).
- **10 events/s x 60 s**:
  - Processed `579 / 600` (`96.5%`), `max_depth=21` (`<= 20` through t=55s), `errors=0`, `drain_seconds=0.015`.

## Configured Limit
- `SIMULATOR_MAX_RATE = 8.0` events/s (`80%` of the `10 events/s` sustainable rate) enforced in `config.py` and `api.simulator.ReplayConfig`.
