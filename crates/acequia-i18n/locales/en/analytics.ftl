## Organization analytics (docs/analytics.md): Q01 to Q04, Q13, Q14 for
## administrators, Q20 to Q24 for members.

analytics-title = Analytics
analytics-dns = DNS
analytics-blocked-domains = Blocked domains
analytics-filters = Filters and lists
analytics-export = Export
analytics-settings = Analytics settings
analytics-privacy = Network privacy
analytics-organization = Whole organization
analytics-other = Other
analytics-yes = Yes
analytics-no = No
analytics-days = { $days ->
    [one] 1 day
   *[other] { $days } days
}
analytics-date-hour = { $date } at { $time } UTC

analytics-level-off = Off
analytics-level-counts = Counts
analytics-level-domains = Counts and blocked domains
analytics-level-off-short = Off
analytics-level-counts-short = Counts
analytics-level-domains-short = And domains
analytics-level-off-hint = Devices send nothing.
analytics-level-counts-hint = Every hour: how many lookups there were and how many each list blocked. No domain names.
analytics-level-domains-hint = Also the domains the lists blocked, only once enough people blocked them. Starts a day after members are told.

analytics-coverage = { $reporting } of { $expected } devices reported; { $dropped ->
    [0] no hours missing
    [one] 1 hour missing
   *[other] { $dropped } hours missing
}
analytics-range-day = 24 h
analytics-range-week = 7 days
analytics-range-month = 30 days
analytics-range-quarter = 90 days
analytics-axis-max = Peak { $max }
analytics-see-table = See as a table
analytics-see-chart = See as a chart
analytics-allowed = Allowed

analytics-blocked-today = Blocked today
analytics-share-blocked = Filtered today
analytics-reads-audited = Every read goes to the audit log. Read { $reads ->
    [one] once
   *[other] { $reads } times
} in the last 30 days.
analytics-off-title = Analytics is off
analytics-off-body-owner = Choose what the organization collects and why. Members see it before it starts.
analytics-off-body-other = Ask an owner of the organization.
analytics-turn-on = Turn on
analytics-no-data-title = No data yet
analytics-no-data-body = Devices report every hour.
analytics-starts-body = Members hear of it before anything is collected. From then on, devices report every hour.
analytics-few-title = Too few people to show this
analytics-few-body = There is data, but from fewer than { $k } people. An owner can lower the minimum in Analytics settings.
analytics-no-devices-title = No device reported in this range
analytics-no-devices-body = Try a longer range.

analytics-queries-and-blocked = Lookups and blocked
analytics-blocked-by-list = Blocked by list
analytics-lists-by-blocks = Lists by blocks
analytics-blocked-by-group = Blocked by group
analytics-groups-too-small = No group reaches { $k } people in this range.
analytics-suppressed = { $cells ->
    [one] 1 group with fewer than { $k } people
   *[other] { $cells } groups with fewer than { $k } people
} go to Other or are not shown.
analytics-heatmap = Blocks by day and hour
analytics-heatmap-hint = Hours in UTC. Darker means more blocks.
analytics-mon = Mon
analytics-tue = Tue
analytics-wed = Wed
analytics-thu = Thu
analytics-fri = Fri
analytics-sat = Sat
analytics-sun = Sun
analytics-overrides = Allowed domains that avoided a block
analytics-col-allowed-domain = Allowed domain
analytics-col-hits = Times
analytics-col-time = Hour
analytics-col-queries = Lookups
analytics-col-blocked = Blocked
analytics-col-forwarded = Forwarded
analytics-col-domain = Domain
analytics-col-people = People

analytics-domains-banner-title = Only domains blocked by at least { $k } people are shown
analytics-domains-banner-body = The rest are in Other. Domains that were not blocked are never collected.
analytics-top-domains = Most blocked domains, 30 days
analytics-no-domains-title = No domains to show yet
analytics-no-domains-body = A domain shows once at least { $k } people blocked it.

analytics-list-versions = List versions by group, 30 days
analytics-list-versions-hint = From { $from } to { $to }: each band is a version of a list while it was pinned.
analytics-no-pins-title = No group has pinned lists
analytics-no-pins-body = Assign a DNS profile to a group to filter its lookups.

analytics-per-device = Per-device data
analytics-retention = Keep
analytics-retention-hint = Days, 7 to 400. Per-device data and domains, 90 at most.
analytics-k = Minimum people per figure
analytics-k-hint = 1 to 50. A group, list or domain with fewer people is not shown; the organization's totals always are.
analytics-few-warning-title = Figures will point at one person
analytics-few-warning-body = With a minimum under 3, whoever reads analytics can tell what one person does. Members are told. Meant for networks of one person or a household.
analytics-shows-few = Figures of one or two people
analytics-purpose = Purpose
analytics-purpose-hint = Members will see it. Required to collect anything; up to 280 characters.
analytics-monitoring-title = This is monitoring people
analytics-monitoring-body = Blocked domains and per-device data count as monitoring in most countries. Run an impact assessment and, where it applies, agree on it with employee representatives before turning it on.
analytics-members-see = What members will see
analytics-notice-preview = Your organization collects: { $what }. Purpose: { $purpose }
analytics-domains-delay = Domains start being collected a day after saving, so every member is told first.
analytics-only-owners = Only owners change analytics.
analytics-save = Save
analytics-saved = Analytics saved
analytics-requested = Asked { $approver }: it applies once approved.
analytics-error-purpose = Say why the data is collected.
analytics-error-no-change = You changed nothing.
analytics-error-domains-off = The organization does not collect domains.

analytics-dataset-queries = Lookups
analytics-dataset-lists = Lists
analytics-dataset-domains = Domains
analytics-download-csv = Download CSV
analytics-no-exports-title = No days to export yet
analytics-no-exports-body = Each day is ready once it ends, in UTC.
analytics-exported = File ready
analytics-export-failed = Could not export: { $e }
analytics-api = API for your data team
analytics-api-body = With an API token holding analytics:read and analytics:export, every day is a CSV file:
analytics-export-audited = Every export goes to the audit log.

analytics-card-title = Your organization receives DNS statistics
analytics-card-body-counts = How many lookups are blocked each hour, by list. Not which domains.
analytics-card-body-domains = How many lookups are blocked each hour, by list, and which blocked domains.
analytics-card-retention = Kept { $days } days; network admins and auditors read them.
analytics-see-sent = See what is sent
analytics-sent-lead = This is exactly what this device sends your organization, once an hour; zeros are not shown. Domains that were not blocked and the addresses you connect to are never sent.
analytics-open-hour = This hour, still open
analytics-buffered = Hours ready to send
analytics-hour = { $when }
analytics-list-n = List { $n }
analytics-nothing-sent-title = Nothing waiting to be sent
analytics-nothing-sent-body = Your organization collects nothing from this device now.
analytics-nothing-collected-title = Nothing is collected
analytics-nothing-collected-body = This network collects no statistics from this device.
analytics-what-is-collected = What is collected
analytics-readers = Who reads it
analytics-readers-value = Admins and auditors
analytics-never = Domains that were not blocked, the content and destinations of your traffic, your addresses and which devices you talk to are never collected.
analytics-join-line = This network collects statistics from this device: { $what }.
analytics-see-collected = See what is collected

analytics-notice-title = Your organization will collect more statistics
analytics-notice-body = From { $when }: { $what }.
analytics-notice-action = See what
