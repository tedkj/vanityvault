-- Only explicit, versioned Maximum runs belong here. Older clients keep writing
-- their opportunistic tuning samples to speeds. Never mix the two in reports.
CREATE TABLE speed_benchmarks (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  card TEXT NOT NULL,
  driver TEXT NOT NULL,
  app TEXT NOT NULL,
  choice TEXT NOT NULL,
  benchmark_version INTEGER NOT NULL,
  benchmark_rate INTEGER NOT NULL
);
CREATE INDEX speed_benchmarks_at ON speed_benchmarks (at);
