-- Card speeds that users chose to share from the app's Engine window, for the "expected speed"
-- table on the site. No account and no sender address: a row says which card and driver ran how
-- fast under which app version, and nothing about who sent it.

CREATE TABLE speeds (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  card TEXT NOT NULL,
  driver TEXT NOT NULL,
  app TEXT NOT NULL,
  choice TEXT NOT NULL,
  stock_rate INTEGER NOT NULL,
  alt_rate INTEGER NOT NULL,
  best_rate INTEGER NOT NULL
);
CREATE INDEX speeds_at ON speeds (at);
