-- The app's random number for one benchmark run, from 0.4.3 on. An app that got no answer sends
-- the same run again, and the index keeps it to one row. Rows from 0.4.2 have none.
ALTER TABLE speed_benchmarks ADD COLUMN run TEXT;
CREATE UNIQUE INDEX speed_benchmarks_run ON speed_benchmarks (run);
