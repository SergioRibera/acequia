dns-required-by-policy = Your organization keeps it on
dns-policy = { $policy_group } policy
dns-1-list-lists = { $lists ->
        [one] 1 list
       *[other] { $lists } lists
    }
dns-paused-your-lookups-aren-t-filtered = Paused: your lookups aren't filtered
dns-dns-filter = DNS filter
dns-dns-filter-paused = DNS filter paused
dns-dns-filter-on = DNS filter on
dns-couldn-t-change-filter = Couldn't change the filter: { $e }
dns-blocked-24-h = blocked, 24 h
dns-lookups-and-filtering-since-filter-started = Lookups and filtering since the filter started.
dns-can-t-pause-it = Can't pause it
dns-your-organization-requires-filter-on-devices = Your organization keeps the connection on, and the filter with it.
dns-nothing-blocked-in-24-h = Nothing blocked in 24 h
dns-domains-your-dns-policy-filters-show = Domains your DNS policy filters show up here.
dns-recently-blocked = Recently blocked
dns-something-stopped-working-tap-domain-to = Something stopped working? Tap a domain to ask for it to be allowed.
dns-something-stopped-working-ask-whoever-runs = Something stopped working? Ask whoever runs the network to allow the domain.
dns-ask-for-it-to-be-allowed = { $domain }, { $detail }. Ask for it to be allowed
dns-lookups = lookups
dns-filtered = filtered
dns-history-hidden = Only this device's administrators see which names were blocked.
dns-history-off-hint = Which names were blocked isn't kept. Turn on Keep blocked names to see them here.
dns-history-empty-title = Nothing blocked yet
dns-history-empty-body = What your organization's lists block shows up here.
dns-history-see-all = See all
dns-history-times = { $n ->
        [one] once
       *[other] { $n } times
    }
dns-history-local-rule = local rule
dns-history-save = Keep blocked names
dns-history-only-here = Kept on this device only: never sent to your organization or anyone else.
dns-history-saving-on = Blocked names are kept
dns-history-saving-off = Blocked names are no longer kept
dns-history-couldn-t-change = Couldn't change it: { $e }
dns-history-clear = Clear history
dns-history-clear-title = Clear blocked names?
dns-history-clear-body = The blocked names kept on this device are deleted. The filter keeps working.
dns-history-clear-confirm = Clear
dns-history-cleared = History cleared
dns-history-couldn-t-clear = Couldn't clear it: { $e }
dns-history-title = Blocked names
dns-history-search = Search domains
dns-history-no-match = Nothing matches { $q }
dns-history-try-another = Try another part of the name.
dns-history-count = { $shown } of { $total }
dns-history-show-more = Show more
dns-notice-blocked = Your organization blocks { $domain }
dns-notice-list = Reason: { $list }.
dns-notice-ask = Ask to unblock
dns-allowed-for-you = Allowed for you
dns-only-the-machine-s-administrator = Your organization does not allow turning the filter off.
