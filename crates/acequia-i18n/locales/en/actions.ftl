# What the person reads of an action another program asked for.
actions-done = { $action }: done
actions-waits = { $action }: waiting for { $who } to approve it
actions-nothing = Nothing to show
actions-dns-on =
    The DNS filter is on: { $blocked ->
        [one] 1 name
       *[other] { $blocked } names
    } blocked in the last day
actions-dns-off = The DNS filter is off
actions-organization = People: { $people }. Groups: { $groups }. Access rules: { $rules }. Devices waiting for approval: { $devices }.
actions-settings = What a device reports about its requirements is good for { $hours } h, changes wait up to { $days } days for approval, and devices sign in again every { $again } days
actions-closing = acequia is closing
actions-cancelled = Cancelled; what had already been sent may still apply
actions-invitation-copied = The invitation is in the clipboard for 2 minutes
actions-no-clipboard = There's no private clipboard here, so no invitation was made; create it in the app
actions-in-the-app = Continue in acequia's window
actions-no-answer = { $device } didn't answer
