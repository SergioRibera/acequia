# What the organization collects from this device, by area (Q20, Q22 to Q24).

# Inside a sentence: "This network collects statistics: DNS filter (counts) and traffic".
collected-name-dns = DNS filter (counts)
collected-name-dns-domains = DNS filter (counts and blocked domains)
collected-name-connectivity = connectivity
collected-name-traffic = traffic (counts)
collected-name-traffic-groups = traffic (counts and between groups)
collected-name-policy = access rules
collected-name-exit = exit nodes
collected-name-inventory = device details

collected-title-dns = DNS filter
collected-title-connectivity = Connectivity
collected-title-traffic = Traffic
collected-title-policy = Access rules
collected-title-exit = Exit nodes
collected-title-inventory = Device details

collected-detail-dns = How many lookups there were and how many each list blocked. Not which domains.
collected-detail-dns-domains = How many lookups there were, how many each list blocked, and which blocked domains were looked up. Never the ones that were not blocked.
collected-detail-connectivity = How long you are online, reconnections, how many devices you reach directly or through a relay, and how long they take to answer.
collected-detail-traffic = How much data you send and receive, by kind, and which ports of this device receive connections. Not with whom or what.
collected-detail-traffic-groups = How much data you send and receive, by kind, which ports of this device receive connections, and how much data goes to each group. Never to which device or what it holds.
collected-detail-policy = How many connections each rule let in, and the devices this one turned away, up to 16 an hour. The coordinator looks for the reason and discards which they were.
collected-detail-exit = Which exit node you use, for how long and with how much data. Never where to. If this device is an exit node, how much it forwards in total.
collected-detail-inventory = System and its major version, kind of device, processor, acequia's version, and how often it started or crashed. Never the model, name or serial number.

collected-since = Since { $when }.
collected-starts = Starts { $when }.
collected-per-device = They are also kept per device.
collected-shows-few = Figures of one or two people are shown.

# What is sent (Q22): every value of the report.
sent-col-value = Value
sent-nothing-yet = Nothing to count in this hour yet.
sent-seconds = { $secs } s
sent-title-exit-serving = As an exit node
sent-title-stability = Starts and crashes
sent-dns-mesh = Names of the network
sent-dns-cache = Answered from memory
sent-dns-doh = Blocked by local rules
sent-dns-canary = Firefox check lookups
sent-dns-failures = No answer from the DNS server
sent-dns-limited = Refused for excess
sent-dns-exit = Answered as an exit node
sent-dns-override = Allowed: { $domain }
sent-up = Time with the VPN on
sent-session = Time with the coordinator
sent-minutes-direct = Minutes per device, direct
sent-minutes-relayed = Minutes per device, relayed
sent-dials-direct = Direct connections
sent-dials-relayed = Relayed connections
sent-dials-failed = Failed connections
sent-rtt-under = Answers in under { $ms } ms
sent-rtt-over = Answers in { $ms } ms or more
sent-offline-under = Gaps under { $secs } s
sent-offline-over = Gaps of { $secs } s or more
sent-locked = Time with the connection locked
sent-locked-down = Of that time, disconnected
sent-switched-in = Switches to this network
sent-switched-out = Switches to another network
sent-scope-mesh = Network
sent-scope-exit-use = Through an exit node
sent-scope-exit-serve = As an exit node
sent-volume-in = { $scope }, { $protocol } received
sent-volume-out = { $scope }, { $protocol } sent
sent-volume = { $size }, { $packets } pkts
sent-gate-peak = Most held waiting
sent-group = Group { $id }
sent-group-traffic = { $size }, { $flows } conns
sent-rule = Rule { $id }
sent-rule-untagged = No rule identified
sent-refused-device = Refused { $id }, { $protocol } { $port }
sent-packets = Packets
sent-exit-serving = Time active
sent-exit-served-out = Sent to the internet
sent-exit-served-in = Received from the internet
sent-exit-used = Exit node { $id }, time
sent-exit-used-out = Exit node { $id }, sent
sent-exit-used-in = Exit node { $id }, received
sent-os = System
sent-form = Kind of device
sent-arch = Processor
sent-product = Product
sent-product-mobile = acequia for phones
sent-starts = Times started
sent-crashes = Crashes, { $component }
