-- Payment totals per UTC day and method, for the dashboards: counts only, no account, no
-- reference. `refunds` is always 0: a refund (`debit --reference`) takes days off the account
-- and does not mark the credit, so nothing records it. The role that reads this view is made
-- by the provisioning, not here.
CREATE VIEW stats_daily_payments AS
SELECT created_on          AS day,
       method,
       count(*)            AS payments,
       sum(days)::bigint   AS days_credited,
       0::bigint           AS refunds
FROM credits
GROUP BY created_on, method;
