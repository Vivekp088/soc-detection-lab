-- Open the generated database in SQLite CLI or DB Browser for SQLite.
SELECT source,kind,COUNT(*) AS events FROM evidence GROUP BY source,kind;
SELECT rule,COUNT(*) AS reviews FROM alert GROUP BY rule;
SELECT a.alert_id,a.rule,e.event_id,e.utc_time,e.kind
FROM alert a JOIN alert_evidence x ON a.alert_id=x.alert_id
JOIN evidence e ON x.event_id=e.event_id ORDER BY a.alert_id,e.utc_time,e.event_id;
SELECT reason,COUNT(*) AS affected FROM quality GROUP BY reason;
SELECT host,kind,utc_time,COUNT(*) OVER(PARTITION BY host ORDER BY utc_time,event_id ROWS UNBOUNDED PRECEDING) AS observed_so_far
FROM evidence ORDER BY host,utc_time,event_id;
