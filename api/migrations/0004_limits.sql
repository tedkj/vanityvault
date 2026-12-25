-- For the daily limit on new accounts, which counts the newest ones.
CREATE INDEX accounts_created ON accounts (created);

-- `throttle` now names its rows by a keyed hash of what is counted (a username and the network
-- the tries came from), so it holds neither. The rows named by username alone are of no use.
DELETE FROM throttle;
